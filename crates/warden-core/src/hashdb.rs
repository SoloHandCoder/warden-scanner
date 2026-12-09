//! Database of known-malware SHA-256 hashes.
//!
//! Stored as a sorted array of raw 32-byte hashes (encoded on disk), and
//! searched with binary search: ~1 million hashes take 32 MB and a lookup is
//! about 20 comparisons.

use crate::hashing::{parse_hex, Sha256Hash};
use crate::obfuscate;
use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Default, Clone)]
pub struct HashDb {
    hashes: Vec<Sha256Hash>,
}

impl HashDb {
    /// Hashes that ship inside Warden: the EICAR antivirus test file (in its
    /// common variants), so a fresh install can prove detection works.
    pub fn builtin() -> Self {
        let mut db = HashDb::default();
        for h in [
            // EICAR test file, 68 bytes (no trailing newline).
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
            // EICAR test file with a trailing CRLF, then with a trailing LF.
            "8b3f191819931d1f2cef7289239b5f77c00b079847b9c2636e56854d1e5eff71",
            "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
        ] {
            db.hashes.push(parse_hex(h).expect("valid builtin hash"));
        }
        db.finish();
        db
    }

    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    pub fn contains(&self, hash: &Sha256Hash) -> bool {
        self.hashes.binary_search(hash).is_ok()
    }

    /// Add every valid SHA-256 found in a text list (one per line, `#` comments,
    /// optional quotes or CSV columns: the first 64-hex field on the line counts).
    pub fn extend_from_text(&mut self, text: &str) -> usize {
        let before = self.hashes.len();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let found = line
                .split(|c: char| !c.is_ascii_hexdigit())
                .find_map(parse_hex);
            if let Some(h) = found {
                self.hashes.push(h);
            }
        }
        self.hashes.len() - before
    }

    pub fn merge(&mut self, other: &HashDb) {
        self.hashes.extend_from_slice(&other.hashes);
        self.finish();
    }

    /// Sort and deduplicate. Must be called after adding hashes.
    pub fn finish(&mut self) {
        self.hashes.sort_unstable();
        self.hashes.dedup();
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let raw: Vec<u8> = self.hashes.iter().flatten().copied().collect();
        crate::paths::write_atomic(path, &obfuscate::encode(&raw))
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let raw = obfuscate::decode(&fs::read(path)?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if raw.len() % 32 != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "hash database is truncated"));
        }
        let mut db = HashDb {
            hashes: raw
                .chunks_exact(32)
                .map(|c| c.try_into().expect("chunk is 32 bytes"))
                .collect(),
        };
        db.finish();
        Ok(db)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_malwarebazaar_style_text() {
        let text = "################\n# MalwareBazaar recent\n\
            # sha256_hash\n\
            0000000000000000000000000000000000000000000000000000000000000001\n\
            \"0000000000000000000000000000000000000000000000000000000000000002\", \"x\"\n\
            not a hash\n";
        let mut db = HashDb::default();
        assert_eq!(db.extend_from_text(text), 2);
        db.finish();
        let mut h = [0u8; 32];
        h[31] = 2;
        assert!(db.contains(&h));
    }

    #[test]
    fn save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("h.db");
        let db = HashDb::builtin();
        db.save(&p).unwrap();
        let loaded = HashDb::load(&p).unwrap();
        assert_eq!(loaded.len(), db.len());
    }
}
