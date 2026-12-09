//! File hashing.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

pub type Sha256Hash = [u8; 32];

pub fn sha256_bytes(data: &[u8]) -> Sha256Hash {
    Sha256::digest(data).into()
}

/// Stream a file through SHA-256 without loading it all into memory.
pub fn sha256_file(path: &Path) -> io::Result<Sha256Hash> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

/// Parse a 64-character hex SHA-256 string.
pub fn parse_hex(s: &str) -> Option<Sha256Hash> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}
