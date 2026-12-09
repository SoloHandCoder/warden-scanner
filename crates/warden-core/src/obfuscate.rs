//! Encoding for Warden's own data files (rules, hash lists, quarantine metadata).
//!
//! YARA rules and hash lists describe malware, so antivirus products (including
//! Windows Defender) can flag the files that hold them. Warden never keeps them
//! in plain text on disk: data is optionally compressed, then XOR-encoded, and
//! only decoded in memory. This is about *not looking like malware*, not secrecy.

use flate2::{read::DeflateDecoder, write::DeflateEncoder, Compression};
use std::io::{Read, Write};

const MAGIC: &[u8; 4] = b"WDN1";
const FLAG_RAW: u8 = 0;
const FLAG_DEFLATE: u8 = 1;
/// Fixed key. Must stay in sync with `build.rs`.
pub const KEY: &[u8; 16] = b"Warden-Encode-K1";

/// XOR `data` in place with the rolling key. Applying it twice restores the input.
pub fn xor_in_place(data: &mut [u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= KEY[i % KEY.len()] ^ (i as u8).wrapping_mul(31);
    }
}

/// Compress and encode `data` for storage.
pub fn encode(data: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).expect("writing to a Vec cannot fail");
    let mut body = enc.finish().expect("writing to a Vec cannot fail");
    xor_in_place(&mut body);
    let mut out = Vec::with_capacity(body.len() + 5);
    out.extend_from_slice(MAGIC);
    out.push(FLAG_DEFLATE);
    out.extend_from_slice(&body);
    out
}

/// Decode data produced by [`encode`] (or by `build.rs`, which skips compression).
pub fn decode(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 5 || &data[..4] != MAGIC {
        return Err("not a Warden data file".into());
    }
    let mut body = data[5..].to_vec();
    xor_in_place(&mut body);
    match data[4] {
        FLAG_RAW => Ok(body),
        FLAG_DEFLATE => {
            let mut out = Vec::new();
            DeflateDecoder::new(&body[..])
                .read_to_end(&mut out)
                .map_err(|e| format!("corrupt Warden data file: {e}"))?;
            Ok(out)
        }
        f => Err(format!("unknown Warden data format {f}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let data = b"rule test { condition: true }".repeat(50);
        let enc = encode(&data);
        assert!(!enc.windows(4).any(|w| w == b"rule"), "plain text leaked");
        assert_eq!(decode(&enc).unwrap(), data);
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode(b"hello world").is_err());
    }
}
