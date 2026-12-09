//! Tests that exercise the real Windows APIs. They only run on Windows (in CI
//! on a GitHub-hosted Windows runner, or locally with `cargo test`).

use crate::signature::{self, SignatureStatus};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

fn system32(name: &str) -> PathBuf {
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    PathBuf::from(windir).join("System32").join(name)
}

#[test]
fn windows_programs_are_signed_by_microsoft() {
    for name in ["notepad.exe", "kernel32.dll", "svchost.exe"] {
        let status = signature::verify(&system32(name));
        println!("{name}: {status:?}");
        assert!(status.is_signed(), "{name} should be signed, got {status:?}");
        assert!(
            signature::is_trusted_publisher(&status),
            "{name} should be from a trusted publisher, got {status:?}"
        );
    }
}

#[test]
fn unsigned_file_is_unsigned() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("plain.exe");
    std::fs::write(&p, b"MZ not a real program").unwrap();
    assert_eq!(signature::verify(&p), SignatureStatus::Unsigned);
}

#[test]
fn drives_and_elevation() {
    let drives = crate::winutil::fixed_drives();
    println!("fixed drives: {drives:?}, elevated: {}", crate::winutil::is_elevated());
    assert!(drives.iter().any(|d| d.to_string_lossy().eq_ignore_ascii_case(r"C:\")));
}

#[test]
fn startup_entries_are_found() {
    let entries = crate::startup::enumerate();
    println!("{} startup entries", entries.len());
    assert!(entries.iter().any(|e| e.kind == crate::startup::StartupKind::Service));
    assert!(entries.iter().any(|e| e.kind == crate::startup::StartupKind::Winlogon));
    // Every service binary Warden resolves should exist on a clean machine
    // for most entries (some services point at removed software).
    let resolved = entries
        .iter()
        .filter(|e| e.kind == crate::startup::StartupKind::Service)
        .filter(|e| {
            crate::startup::command_targets(&e.command, &|p| p.is_file())
                .first()
                .is_some_and(|p| p.is_file())
        })
        .count();
    println!("{resolved} service binaries resolved");
    assert!(resolved > 20);
    // A clean Windows install has no suspicious Winlogon settings.
    for e in entries
        .iter()
        .filter(|e| e.kind == crate::startup::StartupKind::Winlogon)
    {
        assert!(crate::startup::check_entry(e).is_empty(), "unexpected hit for {e:?}");
    }
}

#[test]
fn processes_and_memory_scan_run() {
    assert!(crate::processes::list().len() > 5);
    let cancel = AtomicBool::new(false);
    let (hits, stats) = crate::memory::scan(false, &cancel, &|_| {}, &|_| Vec::new());
    println!("memory: {stats:?}");
    for h in &hits {
        println!("memory hit: {} {} {}", h.process, h.name, h.detail);
    }
    assert!(stats.processes_scanned > 0);
}

#[test]
fn quick_scan_targets_exist() {
    let targets = crate::paths::quick_scan_targets();
    println!("{targets:?}");
    assert!(!targets.is_empty());
}
