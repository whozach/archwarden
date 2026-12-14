//! Signature database: SHA-256 hashes of known-bad files plus byte patterns.
//!
//! The on-disk format is JSON, produced by `tools/archwarden_tools/sigtool.py`:
//!
//! ```json
//! {
//!   "version": 1,
//!   "sha256": { "<64 hex chars>": "Signature.Name" },
//!   "patterns": [ { "name": "Signature.Name", "hex": "<hex bytes>" } ]
//! }
//! ```

use std::collections::HashMap;
use std::path::Path;

use memchr::memmem::Finder;
use serde::Deserialize;

pub const FORMAT_VERSION: u32 = 1;
/// Patterns shorter than this match far too often to be useful.
pub const MIN_PATTERN_LEN: usize = 8;

#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
    #[error("cannot read signature database: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed signature database: {0}")]
    Json(#[from] serde_json::Error),
    #[error("unsupported signature database version {0} (expected {FORMAT_VERSION})")]
    Version(u32),
    #[error("invalid SHA-256 for signature {name:?}")]
    BadHash { name: String },
    #[error("invalid pattern for signature {name:?}: {reason}")]
    BadPattern { name: String, reason: &'static str },
}

#[derive(Deserialize)]
struct RawDb {
    version: u32,
    #[serde(default)]
    sha256: HashMap<String, String>,
    #[serde(default)]
    patterns: Vec<RawPattern>,
}

#[derive(Deserialize)]
struct RawPattern {
    name: String,
    hex: String,
}

struct Pattern {
    name: String,
    finder: Finder<'static>,
}

/// An in-memory, validated signature database.
#[derive(Default)]
pub struct SignatureDb {
    hashes: HashMap<[u8; 32], String>,
    patterns: Vec<Pattern>,
}

impl SignatureDb {
    pub fn load(path: &Path) -> Result<Self, SignatureError> {
        Self::from_json(&std::fs::read(path)?)
    }

    pub fn from_json(data: &[u8]) -> Result<Self, SignatureError> {
        let raw: RawDb = serde_json::from_slice(data)?;
        if raw.version != FORMAT_VERSION {
            return Err(SignatureError::Version(raw.version));
        }
        let mut db = Self::default();
        for (hash, name) in raw.sha256 {
            let mut digest = [0u8; 32];
            if hex::decode_to_slice(&hash, &mut digest).is_err() {
                return Err(SignatureError::BadHash { name });
            }
            db.hashes.insert(digest, name);
        }
        for RawPattern { name, hex } in raw.patterns {
            let Ok(bytes) = hex::decode(&hex) else {
                return Err(SignatureError::BadPattern {
                    name,
                    reason: "not valid hex",
                });
            };
            if bytes.len() < MIN_PATTERN_LEN {
                return Err(SignatureError::BadPattern {
                    name,
                    reason: "pattern too short",
                });
            }
            db.patterns.push(Pattern {
                name,
                finder: Finder::new(&bytes).into_owned(),
            });
        }
        Ok(db)
    }

    pub fn hash_count(&self) -> usize {
        self.hashes.len()
    }

    pub fn pattern_count(&self) -> usize {
        self.patterns.len()
    }

    /// Name of the signature matching this SHA-256 digest, if any.
    pub fn match_hash(&self, digest: &[u8; 32]) -> Option<&str> {
        self.hashes.get(digest).map(String::as_str)
    }

    /// Name of the first byte pattern found in `data`, if any.
    pub fn match_patterns(&self, data: &[u8]) -> Option<&str> {
        self.patterns
            .iter()
            .find(|p| p.finder.find(data).is_some())
            .map(|p| p.name.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_input() {
        assert!(matches!(
            SignatureDb::from_json(br#"{"version": 2}"#),
            Err(SignatureError::Version(2))
        ));
        assert!(matches!(
            SignatureDb::from_json(br#"{"version": 1, "sha256": {"abcd": "X"}}"#),
            Err(SignatureError::BadHash { .. })
        ));
        assert!(matches!(
            SignatureDb::from_json(
                br#"{"version": 1, "patterns": [{"name": "X", "hex": "00ff"}]}"#
            ),
            Err(SignatureError::BadPattern { .. })
        ));
    }

    #[test]
    fn matches_patterns() {
        let db = SignatureDb::from_json(
            br#"{"version": 1, "patterns": [{"name": "Test.Pattern", "hex": "6d616c6963696f7573"}]}"#,
        )
        .unwrap();
        assert_eq!(
            db.match_patterns(b"some malicious bytes"),
            Some("Test.Pattern")
        );
        assert_eq!(db.match_patterns(b"some harmless bytes"), None);
    }
}
