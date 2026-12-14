//! `archwarden`: on-demand scanner and quarantine management.
//!
//! Exit status: 0 = nothing found, 1 = at least one detection, 2 = error.

mod virustotal;

use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use archwarden_core::{Quarantine, ScanSummary, Verdict, DEFAULT_DB_PATH, DEFAULT_QUARANTINE_DIR};
use clap::{Parser, Subcommand};
use serde_json::json;
use virustotal::{Lookup, VirusTotal};

#[derive(Parser)]
#[command(
    name = "archwarden",
    version,
    about = "Open-source antivirus for Arch Linux"
)]
struct Cli {
    /// Quarantine directory.
    #[arg(long, global = true, env = "ARCHWARDEN_QUARANTINE", default_value = DEFAULT_QUARANTINE_DIR)]
    quarantine_dir: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan files and directories.
    Scan {
        /// Paths to scan.
        paths: Vec<PathBuf>,
        /// Signature database.
        #[arg(long, env = "ARCHWARDEN_DB", default_value = DEFAULT_DB_PATH)]
        db: PathBuf,
        /// YARA rules file or directory [default: /usr/share/archwarden/rules if present].
        #[arg(long, env = "ARCHWARDEN_RULES")]
        rules: Option<PathBuf>,
        /// Also read newline-separated paths from stdin (used by the pacman hook).
        #[arg(long)]
        stdin_paths: bool,
        /// Directory that relative paths are resolved against.
        #[arg(long)]
        root: Option<PathBuf>,
        /// Move detected files into quarantine.
        #[arg(long)]
        quarantine: bool,
        /// Print one JSON object per line instead of text.
        #[arg(long)]
        json: bool,
        /// Look up each detection's hash on VirusTotal as a second opinion
        /// (needs VIRUSTOTAL_API_KEY; only the hash is sent, never the file).
        #[arg(long)]
        virustotal: bool,
    },
    /// Look up files on VirusTotal by hash (needs VIRUSTOTAL_API_KEY; files
    /// are never uploaded).
    Lookup {
        /// Files to look up.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Print one JSON object per line instead of text.
        #[arg(long)]
        json: bool,
    },
    /// Manage quarantined files.
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// List quarantined files.
    List,
    /// Restore a quarantined file.
    Restore {
        id: String,
        /// Restore here instead of the original path.
        #[arg(long)]
        to: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("archwarden: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let quarantine = Quarantine::new(cli.quarantine_dir);
    match cli.command {
        Command::Scan {
            mut paths,
            db,
            rules,
            stdin_paths,
            root,
            quarantine: do_quarantine,
            json,
            virustotal,
        } => {
            if stdin_paths {
                for line in io::stdin().lock().lines() {
                    paths.push(line?.into());
                }
            }
            anyhow::ensure!(!paths.is_empty(), "no paths to scan");
            let scanner = archwarden_core::load_scanner(&db, rules.as_deref())
                .map_err(|e| anyhow::anyhow!("loading signatures: {e}"))?;
            let quarantine = do_quarantine.then_some(&quarantine);
            let vt = virustotal.then(vt_client).transpose()?;

            let mut total = ScanSummary::default();
            for path in paths {
                let path = root.as_ref().map_or(path.clone(), |r| r.join(&path));
                let s =
                    scanner.scan_path(&path, |p, r| report(p, r, quarantine, vt.as_ref(), json));
                total.scanned += s.scanned;
                total.infected += s.infected;
                total.errors += s.errors;
            }
            if json {
                println!("{}", json!({ "summary": total }));
            } else {
                println!(
                    "Scanned {} files: {} infected, {} errors",
                    total.scanned, total.infected, total.errors
                );
            }
            Ok(ExitCode::from(match total {
                ScanSummary { infected: 1.., .. } => 1,
                ScanSummary { errors: 1.., .. } => 2,
                _ => 0,
            }))
        }
        Command::Lookup { files, json } => {
            let vt = vt_client()?;
            let mut flagged = false;
            for file in files {
                let sha256 = archwarden_core::sha256_file(&file)
                    .with_context(|| format!("reading {}", file.display()))?;
                let result = vt.lookup(&sha256)?;
                flagged |= matches!(result, Lookup::Found(s) if s.malicious > 0);
                if json {
                    println!(
                        "{}",
                        json!({ "path": file, "sha256": sha256, "virustotal": vt_json(&Ok(result)) })
                    );
                } else {
                    println!("{}: {}", file.display(), vt_text(&Ok(result), &sha256));
                }
            }
            Ok(ExitCode::from(u8::from(flagged)))
        }
        Command::Quarantine {
            action: QuarantineAction::List,
        } => {
            for e in quarantine.list()? {
                println!("{}  {}  {}", e.id, e.signature, e.original_path.display());
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Quarantine {
            action: QuarantineAction::Restore { id, to },
        } => {
            let path = quarantine
                .restore(&id, to.as_deref())
                .context("restore failed")?;
            println!("Restored {}", path.display());
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn vt_client() -> Result<VirusTotal> {
    let key = std::env::var(virustotal::API_KEY_ENV)
        .ok()
        .filter(|k| !k.trim().is_empty())
        .with_context(|| format!("{} is not set", virustotal::API_KEY_ENV))?;
    let key = key.trim().to_owned();
    // The base URL is overridable so the integration can be tested offline.
    Ok(match std::env::var("ARCHWARDEN_VT_URL") {
        Ok(url) => VirusTotal::with_base_url(key, url),
        Err(_) => VirusTotal::new(key),
    })
}

fn vt_text(result: &Result<Lookup, virustotal::VtError>, sha256: &str) -> String {
    match result {
        Ok(Lookup::Found(s)) => format!(
            "VirusTotal: {} of {} engines flag this file as malicious, {} as suspicious ({})",
            s.malicious,
            s.engines(),
            s.suspicious,
            virustotal::report_url(sha256)
        ),
        Ok(Lookup::Unknown) => "VirusTotal: hash not known".to_owned(),
        Err(e) => format!("VirusTotal lookup failed: {e}"),
    }
}

fn vt_json(result: &Result<Lookup, virustotal::VtError>) -> serde_json::Value {
    match result {
        Ok(Lookup::Found(stats)) => json!({ "status": "found", "stats": stats }),
        Ok(Lookup::Unknown) => json!({ "status": "unknown" }),
        Err(e) => json!({ "status": "error", "error": e.to_string() }),
    }
}

fn report(
    path: &Path,
    result: &io::Result<Verdict>,
    quarantine: Option<&Quarantine>,
    vt: Option<&VirusTotal>,
    json: bool,
) {
    match result {
        Ok(Verdict::Clean) => {}
        Ok(Verdict::Infected { signature, sha256 }) => {
            let vt_result = vt.map(|vt| vt.lookup(sha256));
            let quarantined = quarantine.map(|q| q.quarantine(path, signature, sha256));
            if json {
                let (id, error) = match &quarantined {
                    Some(Ok(e)) => (Some(e.id.clone()), None),
                    Some(Err(e)) => (None, Some(e.to_string())),
                    None => (None, None),
                };
                println!(
                    "{}",
                    json!({
                        "path": path, "status": "infected", "signature": signature,
                        "sha256": sha256, "quarantine_id": id, "quarantine_error": error,
                        "virustotal": vt_result.as_ref().map(vt_json),
                    })
                );
            } else {
                println!("{}: {signature} FOUND", path.display());
                if let Some(r) = &vt_result {
                    println!("{}: {}", path.display(), vt_text(r, sha256));
                }
                match quarantined {
                    Some(Ok(e)) => println!("{}: quarantined as {}", path.display(), e.id),
                    Some(Err(e)) => eprintln!("{}: quarantine failed: {e}", path.display()),
                    None => {}
                }
            }
        }
        Err(e) if json => {
            println!(
                "{}",
                json!({ "path": path, "status": "error", "error": e.to_string() })
            );
        }
        Err(e) => eprintln!("{}: {e}", path.display()),
    }
}
