//! Core library for archwarden: signature database, scan engine, quarantine.

pub mod quarantine;
pub mod scanner;
pub mod signatures;
pub mod yara;

pub use quarantine::{Quarantine, QuarantineEntry};
pub use scanner::{sha256_file, ScanSummary, Scanner, Verdict};
pub use signatures::{SignatureDb, SignatureError};
pub use yara::{YaraError, YaraRules};

/// Default location of the compiled signature database.
pub const DEFAULT_DB_PATH: &str = "/usr/share/archwarden/signatures.json";
/// Default quarantine directory.
pub const DEFAULT_QUARANTINE_DIR: &str = "/var/lib/archwarden/quarantine";
/// Default directory of YARA rules.
pub const DEFAULT_RULES_DIR: &str = "/usr/share/archwarden/rules";

/// Build a scanner from a signature database and, optionally, YARA rules.
///
/// With `rules` unset, the default rules directory is used if it exists; an
/// explicitly given path must exist.
pub fn load_scanner(
    db: &std::path::Path,
    rules: Option<&std::path::Path>,
) -> Result<Scanner, Box<dyn std::error::Error + Send + Sync>> {
    let db = SignatureDb::load(db).map_err(|e| format!("{}: {e}", db.display()))?;
    let scanner = Scanner::new(db);
    let default = std::path::Path::new(DEFAULT_RULES_DIR);
    match rules.or_else(|| default.exists().then_some(default)) {
        Some(dir) => Ok(scanner.with_yara(YaraRules::load(dir)?)),
        None => Ok(scanner),
    }
}
