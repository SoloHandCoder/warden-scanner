//! Encodes the built-in YARA rules so they never appear as plain text inside
//! the Warden binary (antivirus products flag files containing rule text).
//! The encoding must match `src/obfuscate.rs` (format flag 0 = raw + XOR).

use std::{env, fs, path::PathBuf};

const KEY: &[u8; 16] = b"Warden-Encode-K1";

fn main() {
    println!("cargo:rerun-if-changed=assets/builtin.yar");
    let mut data = fs::read("assets/builtin.yar").expect("read assets/builtin.yar");
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= KEY[i % KEY.len()] ^ (i as u8).wrapping_mul(31);
    }
    let mut out = b"WDN1\0".to_vec();
    out.extend_from_slice(&data);
    let dest = PathBuf::from(env::var("OUT_DIR").unwrap()).join("builtin.yar.enc");
    fs::write(dest, out).expect("write encoded rules");
}
