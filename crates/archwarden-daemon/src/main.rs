//! `archwardend`: real-time protection using Linux fanotify.
//!
//! For every watched mount the daemon:
//! - blocks execution of files that match a signature (`FAN_OPEN_EXEC_PERM`);
//! - scans files after they are written (`FAN_CLOSE_WRITE`) and reports, or
//!   quarantines with `--quarantine`.
//!
//! Requires CAP_SYS_ADMIN. If a scan fails, access is allowed (fail-open) so a
//! scanner fault cannot lock up the system.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use archwarden_core::{Quarantine, Scanner, Verdict, DEFAULT_DB_PATH, DEFAULT_QUARANTINE_DIR};
use clap::Parser;
use libc::{fanotify_event_metadata, fanotify_response};

#[derive(Parser)]
#[command(
    name = "archwardend",
    version,
    about = "archwarden real-time protection daemon"
)]
struct Args {
    /// Mount points to watch (the whole mount containing each path is watched).
    #[arg(default_value = "/")]
    mounts: Vec<PathBuf>,
    /// Signature database.
    #[arg(long, env = "ARCHWARDEN_DB", default_value = DEFAULT_DB_PATH)]
    db: PathBuf,
    /// YARA rules file or directory [default: /usr/share/archwarden/rules if present].
    #[arg(long, env = "ARCHWARDEN_RULES")]
    rules: Option<PathBuf>,
    /// Quarantine files detected after being written.
    #[arg(long)]
    quarantine: bool,
    /// Quarantine directory.
    #[arg(long, env = "ARCHWARDEN_QUARANTINE", default_value = DEFAULT_QUARANTINE_DIR)]
    quarantine_dir: PathBuf,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let scanner = archwarden_core::load_scanner(&args.db, args.rules.as_deref())
        .map_err(|e| anyhow::anyhow!("loading signatures: {e}"))?;
    eprintln!(
        "archwardend: loaded {} hash, {} pattern and {} YARA signatures",
        scanner.db().hash_count(),
        scanner.db().pattern_count(),
        scanner.yara_rule_count()
    );
    let mut cache = CleanCache::default();
    let quarantine = args
        .quarantine
        .then(|| Quarantine::new(&args.quarantine_dir));

    let fan = fanotify_init().context("fanotify_init failed (CAP_SYS_ADMIN is required)")?;
    for mount in &args.mounts {
        fanotify_mark_mount(&fan, mount)
            .with_context(|| format!("watching {}", mount.display()))?;
        eprintln!("archwardend: watching mount {}", mount.display());
    }

    // The kernel requires event reads to be aligned; a buffer of metadata
    // structs guarantees that.
    let mut buf = vec![unsafe { std::mem::zeroed::<fanotify_event_metadata>() }; 256];
    let buf_bytes = buf.len() * size_of::<fanotify_event_metadata>();
    let own_pid = std::process::id() as i32;
    loop {
        let n = unsafe { libc::read(fan.as_raw_fd(), buf.as_mut_ptr().cast(), buf_bytes) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err).context("reading fanotify events");
        }
        let mut offset = 0usize;
        while offset + size_of::<fanotify_event_metadata>() <= n as usize {
            // SAFETY: the kernel wrote a complete, aligned event at this offset.
            let event = unsafe {
                buf.as_ptr()
                    .cast::<u8>()
                    .add(offset)
                    .cast::<fanotify_event_metadata>()
                    .read()
            };
            if event.vers != libc::FANOTIFY_METADATA_VERSION {
                bail!("unsupported fanotify metadata version {}", event.vers);
            }
            offset += event.event_len as usize;
            if event.fd >= 0 {
                // SAFETY: the kernel handed us this descriptor; we own it.
                let file = File::from(unsafe { OwnedFd::from_raw_fd(event.fd) });
                handle_event(
                    &fan,
                    &scanner,
                    &mut cache,
                    quarantine.as_ref(),
                    own_pid,
                    &event,
                    file,
                );
            }
        }
    }
}

fn handle_event(
    fan: &OwnedFd,
    scanner: &Scanner,
    cache: &mut CleanCache,
    quarantine: Option<&Quarantine>,
    own_pid: i32,
    event: &fanotify_event_metadata,
    mut file: File,
) {
    let is_perm = event.mask & libc::FAN_OPEN_EXEC_PERM != 0;
    let mut allow = true;
    // Never scan our own activity (e.g. quarantining a file).
    let key = CacheKey::of(&file);
    if event.pid != own_pid && !key.is_some_and(|k| cache.contains(&k)) {
        let path = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .unwrap_or_else(|_| PathBuf::from("<unknown>"));
        match scanner.scan_open_file(&mut file) {
            Ok(Verdict::Clean) => {
                if let Some(k) = key {
                    cache.insert(k);
                }
            }
            Ok(Verdict::Infected { signature, sha256 }) => {
                if is_perm {
                    allow = false;
                    eprintln!(
                        "archwardend: BLOCKED exec of {}: {signature}",
                        path.display()
                    );
                } else {
                    eprintln!("archwardend: DETECTED {}: {signature}", path.display());
                    if let Some(q) = quarantine {
                        match q.quarantine(&path, &signature, &sha256) {
                            Ok(e) => {
                                eprintln!("archwardend: quarantined {} as {}", path.display(), e.id)
                            }
                            Err(e) => eprintln!(
                                "archwardend: quarantine of {} failed: {e}",
                                path.display()
                            ),
                        }
                    }
                }
            }
            Err(e) => eprintln!("archwardend: scan of {} failed: {e}", path.display()),
        }
    }
    if is_perm {
        let response = fanotify_response {
            fd: file.as_raw_fd(),
            response: if allow {
                libc::FAN_ALLOW
            } else {
                libc::FAN_DENY
            },
        };
        let written = unsafe {
            libc::write(
                fan.as_raw_fd(),
                (&raw const response).cast(),
                size_of::<fanotify_response>(),
            )
        };
        if written < 0 {
            eprintln!(
                "archwardend: fanotify response failed: {}",
                io::Error::last_os_error()
            );
        }
    }
}

/// Identifies one version of a file's contents. Any write or metadata change
/// updates ctime, which (unlike mtime) cannot be set back by a process.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct CacheKey {
    dev: u64,
    ino: u64,
    size: u64,
    ctime: (i64, i64),
}

impl CacheKey {
    fn of(file: &File) -> Option<Self> {
        let m = file.metadata().ok()?;
        Some(Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            ctime: (m.ctime(), m.ctime_nsec()),
        })
    }
}

/// Files already scanned and found clean, so repeated executions of the same
/// unchanged binary are not rescanned. Lives only as long as the loaded
/// signatures, since the daemon must be restarted to pick up new ones.
#[derive(Default)]
struct CleanCache(HashSet<CacheKey>);

impl CleanCache {
    const MAX_ENTRIES: usize = 100_000;

    fn contains(&self, key: &CacheKey) -> bool {
        self.0.contains(key)
    }

    fn insert(&mut self, key: CacheKey) {
        if self.0.len() >= Self::MAX_ENTRIES {
            self.0.clear();
        }
        self.0.insert(key);
    }
}

fn fanotify_init() -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::fanotify_init(
            libc::FAN_CLOEXEC | libc::FAN_CLASS_CONTENT,
            (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC) as u32,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fanotify_init returned a new descriptor that we now own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fanotify_mark_mount(fan: &OwnedFd, mount: &Path) -> io::Result<()> {
    let path = CString::new(mount.as_os_str().as_bytes())?;
    let rc = unsafe {
        libc::fanotify_mark(
            fan.as_raw_fd(),
            libc::FAN_MARK_ADD | libc::FAN_MARK_MOUNT,
            libc::FAN_OPEN_EXEC_PERM | libc::FAN_CLOSE_WRITE,
            libc::AT_FDCWD,
            path.as_ptr(),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
