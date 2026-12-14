//! On-demand scan engine.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use serde::Serialize;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::signatures::SignatureDb;
use crate::yara::YaraRules;

/// Files larger than this are matched by hash only, not searched for patterns.
pub const DEFAULT_MAX_PATTERN_SCAN_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Verdict {
    Clean,
    Infected { signature: String, sha256: String },
}

impl Verdict {
    pub fn is_infected(&self) -> bool {
        matches!(self, Verdict::Infected { .. })
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ScanSummary {
    pub scanned: u64,
    pub infected: u64,
    pub errors: u64,
}

pub struct Scanner {
    db: SignatureDb,
    yara: Option<YaraRules>,
    max_pattern_scan_size: u64,
}

impl Scanner {
    pub fn new(db: SignatureDb) -> Self {
        Self {
            db,
            yara: None,
            max_pattern_scan_size: DEFAULT_MAX_PATTERN_SCAN_SIZE,
        }
    }

    pub fn with_max_pattern_scan_size(mut self, bytes: u64) -> Self {
        self.max_pattern_scan_size = bytes;
        self
    }

    pub fn db(&self) -> &SignatureDb {
        &self.db
    }

    /// Also match files against these YARA rules.
    pub fn with_yara(mut self, rules: YaraRules) -> Self {
        self.yara = Some(rules);
        self
    }

    pub fn yara_rule_count(&self) -> usize {
        self.yara.as_ref().map_or(0, YaraRules::rule_count)
    }

    /// Scan a buffer: hash signatures first, then byte patterns, then YARA.
    pub fn scan_bytes(&self, data: &[u8]) -> io::Result<Verdict> {
        let digest: [u8; 32] = Sha256::digest(data).into();
        if let Some(name) = self
            .db
            .match_hash(&digest)
            .or_else(|| self.db.match_patterns(data))
        {
            return Ok(infected(name, &digest));
        }
        if let Some(yara) = &self.yara {
            if let Some(rule) = yara.match_data(data).map_err(io::Error::other)? {
                return Ok(infected(&format!("YARA.{rule}"), &digest));
            }
        }
        Ok(Verdict::Clean)
    }

    /// Scan an already-open file from its current position.
    pub fn scan_open_file(&self, file: &mut File) -> io::Result<Verdict> {
        if file.metadata()?.len() <= self.max_pattern_scan_size {
            let mut data = Vec::new();
            file.read_to_end(&mut data)?;
            return self.scan_bytes(&data);
        }
        // Large file: stream it through the hasher without buffering it.
        let mut hasher = Sha256::new();
        io::copy(file, &mut hasher)?;
        let digest: [u8; 32] = hasher.finalize().into();
        Ok(match self.db.match_hash(&digest) {
            Some(name) => infected(name, &digest),
            None => Verdict::Clean,
        })
    }

    pub fn scan_file(&self, path: &Path) -> io::Result<Verdict> {
        self.scan_open_file(&mut File::open(path)?)
    }

    /// Scan a file, or every regular file under a directory. Symlinks are not
    /// followed. `on_result` is called once per file scanned or failed.
    pub fn scan_path(
        &self,
        root: &Path,
        mut on_result: impl FnMut(&Path, &io::Result<Verdict>),
    ) -> ScanSummary {
        let mut summary = ScanSummary::default();
        for entry in WalkDir::new(root).follow_links(false) {
            let (path, result) = match entry {
                Ok(e) if e.file_type().is_file() => {
                    let result = self.scan_file(e.path());
                    (e.into_path(), result)
                }
                Ok(_) => continue,
                Err(e) => {
                    let path = e.path().unwrap_or(root).to_path_buf();
                    (path, Err(io::Error::from(e)))
                }
            };
            match &result {
                Ok(v) => {
                    summary.scanned += 1;
                    summary.infected += u64::from(v.is_infected());
                }
                Err(_) => summary.errors += 1,
            }
            on_result(&path, &result);
        }
        summary
    }
}

/// SHA-256 of a file's contents, as lowercase hex.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut hasher = Sha256::new();
    io::copy(&mut File::open(path)?, &mut hasher)?;
    Ok(hex::encode(hasher.finalize()))
}

fn infected(name: &str, digest: &[u8; 32]) -> Verdict {
    Verdict::Infected {
        signature: name.to_owned(),
        sha256: hex::encode(digest),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The standard EICAR antivirus test file: a harmless string every scanner
    /// is expected to detect. Split so this source file is not itself flagged.
    pub(crate) fn eicar() -> Vec<u8> {
        [
            r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
            "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        ]
        .concat()
        .into_bytes()
    }

    fn scanner() -> Scanner {
        let json = include_bytes!("../../../signatures/signatures.json");
        Scanner::new(SignatureDb::from_json(json).unwrap())
    }

    #[test]
    fn detects_eicar_and_passes_clean_data() {
        let s = scanner();
        assert!(matches!(
            s.scan_bytes(&eicar()).unwrap(),
            Verdict::Infected { signature, .. } if signature == "EICAR.Test.File"
        ));
        assert_eq!(s.scan_bytes(b"hello world").unwrap(), Verdict::Clean);
    }

    #[test]
    fn yara_matches_are_reported_with_a_prefix() {
        let rules = YaraRules::from_source(
            r#"rule Demo_Rule { strings: $a = "archwarden-yara-demo" condition: $a }"#,
        )
        .unwrap();
        let s = Scanner::new(SignatureDb::default()).with_yara(rules);
        assert_eq!(s.yara_rule_count(), 1);
        assert!(matches!(
            s.scan_bytes(b"xx archwarden-yara-demo xx").unwrap(),
            Verdict::Infected { signature, .. } if signature == "YARA.Demo_Rule"
        ));
        assert_eq!(s.scan_bytes(b"nothing here").unwrap(), Verdict::Clean);
    }

    #[test]
    fn large_files_are_still_matched_by_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eicar.com");
        std::fs::write(&path, eicar()).unwrap();
        let s = scanner().with_max_pattern_scan_size(4);
        assert!(s.scan_file(&path).unwrap().is_infected());
    }

    #[test]
    fn walks_directories_without_following_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(dir.path().join("clean.txt"), b"fine").unwrap();
        std::fs::write(sub.join("eicar.com"), eicar()).unwrap();
        std::os::unix::fs::symlink(sub.join("eicar.com"), dir.path().join("link")).unwrap();

        let mut hits = Vec::new();
        let summary = scanner().scan_path(dir.path(), |p, r| {
            if r.as_ref().is_ok_and(Verdict::is_infected) {
                hits.push(p.to_path_buf());
            }
        });
        assert_eq!(
            summary,
            ScanSummary {
                scanned: 2,
                infected: 1,
                errors: 0
            }
        );
        assert_eq!(hits, vec![sub.join("eicar.com")]);
    }
}
