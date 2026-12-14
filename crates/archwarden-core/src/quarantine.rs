//! Quarantine: move detected files out of the way, with enough metadata to
//! restore them.
//!
//! Each entry is two files in the quarantine directory: `<id>.bin` (the
//! payload, read-only and never executable) and `<id>.json` (metadata).

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub signature: String,
    pub sha256: String,
    /// Seconds since the Unix epoch.
    pub quarantined_at: u64,
    /// Original permission bits, reapplied on restore.
    pub mode: u32,
}

pub struct Quarantine {
    dir: PathBuf,
}

impl Quarantine {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn payload_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bin"))
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Move `path` into quarantine and remove it from its original location.
    pub fn quarantine(
        &self,
        path: &Path,
        signature: &str,
        sha256: &str,
    ) -> io::Result<QuarantineEntry> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)?;
        let original_path = fs::canonicalize(path)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        let entry = QuarantineEntry {
            id: format!("{}-{:x}", &sha256[..sha256.len().min(16)], now.as_nanos()),
            mode: fs::metadata(&original_path)?.permissions().mode() & 0o7777,
            original_path,
            signature: signature.to_owned(),
            sha256: sha256.to_owned(),
            quarantined_at: now.as_secs(),
        };

        let payload = self.payload_path(&entry.id);
        let mut dest = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&payload)?;
        let stored = io::copy(&mut File::open(&entry.original_path)?, &mut dest)
            .and_then(|_| dest.sync_all())
            .and_then(|()| {
                fs::write(
                    self.meta_path(&entry.id),
                    serde_json::to_vec_pretty(&entry)?,
                )
            });
        if let Err(e) = stored.and_then(|()| fs::remove_file(&entry.original_path)) {
            // Leave the original in place and no partial entry behind.
            let _ = fs::remove_file(&payload);
            let _ = fs::remove_file(self.meta_path(&entry.id));
            return Err(e);
        }
        Ok(entry)
    }

    /// All entries, oldest first. A missing quarantine directory is empty.
    pub fn list(&self) -> io::Result<Vec<QuarantineEntry>> {
        let dir = match fs::read_dir(&self.dir) {
            Ok(dir) => dir,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut entries = Vec::new();
        for file in dir {
            let path = file?.path();
            if path.extension().is_some_and(|ext| ext == "json") {
                entries.push(serde_json::from_slice::<QuarantineEntry>(&fs::read(
                    &path,
                )?)?);
            }
        }
        entries.sort_by(|a, b| (a.quarantined_at, &a.id).cmp(&(b.quarantined_at, &b.id)));
        Ok(entries)
    }

    /// Restore an entry to its original path (or `dest`), refusing to
    /// overwrite an existing file. Returns the path restored to.
    pub fn restore(&self, id: &str, dest: Option<&Path>) -> io::Result<PathBuf> {
        if id.is_empty() || id.contains(['/', '.']) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid quarantine id",
            ));
        }
        let entry: QuarantineEntry = serde_json::from_slice(&fs::read(self.meta_path(id))?)?;
        let target = dest.map_or(entry.original_path, Path::to_path_buf);
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target)?;
        io::copy(&mut File::open(self.payload_path(id))?, &mut out)?;
        out.sync_all()?;
        fs::set_permissions(&target, fs::Permissions::from_mode(entry.mode))?;
        fs::remove_file(self.payload_path(id))?;
        fs::remove_file(self.meta_path(id))?;
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_list_restore_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let victim = tmp.path().join("bad.sh");
        fs::write(&victim, b"payload").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o755)).unwrap();

        let q = Quarantine::new(tmp.path().join("q"));
        assert!(q.list().unwrap().is_empty());

        let entry = q.quarantine(&victim, "Test.Sig", &"ab".repeat(32)).unwrap();
        assert!(!victim.exists());
        assert_eq!(q.list().unwrap(), vec![entry.clone()]);
        let stored = fs::metadata(q.payload_path(&entry.id))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(stored & 0o777, 0o400);

        // Restore refuses to clobber a file that reappeared at the original path.
        fs::write(&victim, b"new").unwrap();
        assert!(q.restore(&entry.id, None).is_err());
        fs::remove_file(&victim).unwrap();

        assert_eq!(
            q.restore(&entry.id, None).unwrap(),
            fs::canonicalize(&victim).unwrap()
        );
        assert_eq!(fs::read(&victim).unwrap(), b"payload");
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(q.list().unwrap().is_empty());
    }

    #[test]
    fn restore_rejects_path_traversal_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let q = Quarantine::new(tmp.path());
        let err = q.restore("../etc/passwd", None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
