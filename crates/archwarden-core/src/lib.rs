//! Core library for archwarden: signature database, scan engine, quarantine.

pub mod quarantine;
pub mod scanner;
pub mod signatures;

pub use quarantine::{Quarantine, QuarantineEntry};
pub use scanner::{ScanSummary, Scanner, Verdict};
pub use signatures::{SignatureDb, SignatureError};

/// Default location of the compiled signature database.
pub const DEFAULT_DB_PATH: &str = "/usr/share/archwarden/signatures.json";
/// Default quarantine directory.
pub const DEFAULT_QUARANTINE_DIR: &str = "/var/lib/archwarden/quarantine";
