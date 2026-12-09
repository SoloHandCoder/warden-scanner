//! Quarantine: moves threats into an encrypted vault where they cannot run,
//! and lets the user restore or permanently delete them.
//!
//! Each item is stored as `<id>.wqf` (encrypted contents) and `<id>.json`
//! (metadata). The encryption only neutralises the file (it is no longer a
//! valid program and antivirus will not re-detect it); the key sits next to
//! the data, so this is not meant to keep secrets.

use crate::hashing::sha256_bytes;
use crate::model::{Finding, Severity};
use crate::paths;
use crate::startup::{self, StartupEntry};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 4] = b"WQF1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: Option<PathBuf>,
    pub threat_name: String,
    pub severity: Severity,
    pub sha256: Option<String>,
    pub size: u64,
    pub quarantined_at: DateTime<Utc>,
    /// Startup entry removed along with the file, so it can be put back.
    pub startup: Option<StartupEntry>,
    /// The file could not be deleted (in use) and will be removed at restart.
    pub pending_reboot: bool,
}

/// What happened when handling a finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionResult {
    pub finding_id: String,
    pub ok: bool,
    pub message: String,
    pub item: Option<QuarantineItem>,
}

/// XOR the data with a SHA-256 keystream derived from `key`.
fn keystream_xor(key: &[u8; 32], data: &mut [u8]) {
    for (block, chunk) in data.chunks_mut(32).enumerate() {
        let mut h = Sha256::new();
        h.update(key);
        h.update((block as u64).to_le_bytes());
        let ks = h.finalize();
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
    }
}

fn item_paths(dir: &Path, id: &str) -> (PathBuf, PathBuf) {
    (dir.join(format!("{id}.wqf")), dir.join(format!("{id}.json")))
}

/// Encrypt a file into quarantine and delete the original.
pub fn quarantine_file(path: &Path, threat_name: &str, severity: Severity) -> Result<QuarantineItem, String> {
    quarantine_file_in(&paths::quarantine_dir(), path, threat_name, severity)
}

pub fn quarantine_file_in(
    dir: &Path,
    path: &Path,
    threat_name: &str,
    severity: Severity,
) -> Result<QuarantineItem, String> {
    if is_protected_system_file(path) {
        return Err(format!(
            "{} is a Windows system program; Warden will not remove it",
            path.display()
        ));
    }
    fs::create_dir_all(dir).map_err(|e| format!("cannot create quarantine folder: {e}"))?;
    let mut data = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let sha = hex::encode(sha256_bytes(&data));
    let size = data.len() as u64;

    let mut key = [0u8; 32];
    rand::fill(&mut key);
    keystream_xor(&key, &mut data);
    let mut blob = MAGIC.to_vec();
    blob.extend_from_slice(&key);
    blob.extend_from_slice(&data);

    let id = uuid::Uuid::new_v4().to_string();
    let (blob_path, meta_path) = item_paths(dir, &id);
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut item = QuarantineItem {
        id,
        original_path: Some(path.to_path_buf()),
        threat_name: threat_name.to_string(),
        severity,
        sha256: Some(sha),
        size,
        quarantined_at: Utc::now(),
        startup: None,
        pending_reboot: false,
    };

    // Write and flush both the encrypted copy and its metadata *before* the
    // original is touched, so a failure can never lose the file.
    let cleanup = || {
        let _ = fs::remove_file(&blob_path);
        let _ = fs::remove_file(&meta_path);
    };
    if let Err(e) = write_synced(&blob_path, &blob) {
        cleanup();
        return Err(format!("cannot write quarantine file: {e}"));
    }
    if let Err(e) = save_meta(&meta_path, &item) {
        cleanup();
        return Err(e);
    }

    // Malware often marks itself read-only, which blocks deletion.
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }

    if let Err(e) = fs::remove_file(path) {
        // Usually the file is in use. Ask Windows to delete it at restart.
        #[cfg(windows)]
        {
            if crate::winutil::delete_on_reboot(path).is_ok() {
                item.pending_reboot = true;
                save_meta(&meta_path, &item)?;
                return Ok(item);
            }
        }
        cleanup();
        return Err(format!("cannot delete {} (is it running?): {e}", path.display()));
    }
    Ok(item)
}

fn write_synced(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = fs::File::create(path)?;
    f.write_all(data)?;
    f.sync_all()
}

fn save_meta(path: &Path, item: &QuarantineItem) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(item).map_err(|e| e.to_string())?;
    write_synced(path, &json).map_err(|e| format!("cannot write quarantine metadata: {e}"))
}

/// Windows' own programs (and the script/DLL launchers malware abuses) must
/// never be quarantined: removing them can break Windows. Files in the
/// Windows Temp folder are not protected, since malware is often dropped there.
pub fn is_protected_system_file(path: &Path) -> bool {
    let p = path.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
    let windir = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".into())
        .to_ascii_lowercase();
    let in_windows = p.starts_with(&format!("{windir}\\"));
    let in_temp = p.starts_with(&format!("{windir}\\temp\\"));
    let name = p.rsplit('\\').next().unwrap_or("");
    (in_windows && !in_temp) || startup::is_launcher_name(name)
}

/// Handle a finding the way the user expects from "Quarantine":
/// - file / process / startup findings: end the matching processes, quarantine
///   the file, then remove the startup entry (if any);
/// - memory findings: end the process only (the program file itself is often a
///   legitimate Windows program that was hijacked);
/// - hosts findings: nothing is quarantined; the user should edit the hosts file.
pub fn handle_finding(f: &Finding) -> ActionResult {
    handle_finding_in(&paths::quarantine_dir(), f)
}

/// End every running process whose program is `exe`. Processes are looked up
/// now, not taken from the scan, so a reused process id can never end the
/// wrong program.
fn end_processes(exe: &Path, notes: &mut Vec<String>) {
    let same = |p: &Path| {
        if cfg!(windows) {
            p.to_string_lossy().eq_ignore_ascii_case(&exe.to_string_lossy())
        } else {
            p == exe
        }
    };
    for proc in crate::processes::list() {
        if proc.exe.as_deref().is_some_and(same) {
            match crate::processes::terminate(proc.pid) {
                Ok(()) => notes.push(format!("ended {} (PID {})", proc.name, proc.pid)),
                Err(e) => notes.push(format!("could not end PID {}: {e}", proc.pid)),
            }
        }
    }
}

pub fn handle_finding_in(dir: &Path, f: &Finding) -> ActionResult {
    use crate::model::Category;
    let mut notes = Vec::new();
    let result = |ok: bool, message: String, item: Option<QuarantineItem>| ActionResult {
        finding_id: f.id.clone(),
        ok,
        message,
        item,
    };

    match f.category {
        Category::Memory => {
            // End only the exact process, and only if that PID still runs the
            // same program it did during the scan.
            let Some(pid) = f.pid else {
                return result(false, "no process to end".into(), None);
            };
            let current = crate::processes::list().into_iter().find(|p| p.pid == pid);
            let still_same = match (&current, &f.path) {
                (Some(p), Some(path)) => p.exe.as_deref() == Some(path.as_path()),
                (Some(_), None) => true,
                (None, _) => false,
            };
            if !still_same {
                return result(true, format!("process {pid} has already exited"), None);
            }
            return match crate::processes::terminate(pid) {
                Ok(()) => result(true, format!("ended process {pid}"), None),
                Err(e) => result(false, format!("could not end process {pid}: {e}"), None),
            };
        }
        Category::Hosts => {
            return result(
                false,
                format!(
                    "Edit {} and remove the line by hand",
                    crate::hosts::hosts_path().display()
                ),
                None,
            );
        }
        _ => {}
    }

    let mut item = None;
    let mut file_ok = true;
    if let Some(path) = &f.path {
        if is_protected_system_file(path) {
            notes.push(format!(
                "{} is a Windows system program and was left alone",
                path.display()
            ));
        } else {
            end_processes(path, &mut notes);
            if !path.exists() {
                notes.push("file is already gone".into());
            } else {
                match quarantine_file_in(dir, path, &f.name, f.severity) {
                    Ok(i) => {
                        notes.insert(
                            0,
                            if i.pending_reboot {
                                "quarantined (finishes at restart)".to_string()
                            } else {
                                "quarantined".to_string()
                            },
                        );
                        item = Some(i);
                    }
                    Err(e) => {
                        file_ok = false;
                        notes.push(e);
                    }
                }
            }
        }
    }

    // Remove the startup entry only after the file was dealt with, and record
    // it in the quarantine item so a restore can put it back.
    let mut entry_ok = true;
    if let (Some(entry), true) = (&f.startup, file_ok) {
        match startup::remove(entry) {
            Ok(()) => {
                notes.push("removed startup entry".into());
                if let Some(i) = item.as_mut() {
                    i.startup = Some(entry.clone());
                    let (_, meta) = item_paths(dir, &i.id);
                    let _ = save_meta(&meta, i);
                }
            }
            Err(e) => {
                entry_ok = false;
                notes.push(format!("startup entry not removed: {e}"));
            }
        }
    }

    let ok = file_ok && (entry_ok || item.is_some());
    result(ok, notes.join("; "), item)
}

/// All quarantined items, newest first.
pub fn list() -> Vec<QuarantineItem> {
    list_in(&paths::quarantine_dir())
}

pub fn list_in(dir: &Path) -> Vec<QuarantineItem> {
    let mut items: Vec<QuarantineItem> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| serde_json::from_slice(&fs::read(e.path()).ok()?).ok())
        .collect();
    items.sort_by_key(|i| std::cmp::Reverse(i.quarantined_at));
    items
}

fn load_item(dir: &Path, id: &str) -> Result<QuarantineItem, String> {
    if !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return Err("invalid quarantine id".into());
    }
    let (_, meta) = item_paths(dir, id);
    let bytes = fs::read(&meta).map_err(|_| format!("no quarantine item {id}"))?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

/// Decrypt an item back to its original location (or next to it if a file
/// with that name now exists). Returns the path written.
pub fn restore(id: &str) -> Result<PathBuf, String> {
    restore_in(&paths::quarantine_dir(), id)
}

pub fn restore_in(dir: &Path, id: &str) -> Result<PathBuf, String> {
    let item = load_item(dir, id)?;
    let (blob_path, meta_path) = item_paths(dir, id);
    let blob = fs::read(&blob_path).map_err(|e| format!("cannot read quarantine file: {e}"))?;
    if blob.len() < 36 || &blob[..4] != MAGIC {
        return Err("quarantine file is damaged".into());
    }
    let key: [u8; 32] = blob[4..36].try_into().unwrap();
    let mut data = blob[36..].to_vec();
    keystream_xor(&key, &mut data);

    let original = item.original_path.clone().ok_or("original location unknown")?;
    if item.pending_reboot && original.exists() {
        return Err("Windows will finish removing this file at the next restart. Restart, then restore it.".into());
    }
    if let Some(parent) = original.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // Never overwrite an existing file: try "name.ext", then "name (restored).ext",
    // "name (restored 2).ext", ...
    let stem = original.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let ext = original
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let mut target = original.clone();
    let mut n = 1;
    let mut file = loop {
        match fs::OpenOptions::new().write(true).create_new(true).open(&target) {
            Ok(f) => break f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 1000 => {
                let suffix = if n == 1 {
                    " (restored)".to_string()
                } else {
                    format!(" (restored {n})")
                };
                target = original.with_file_name(format!("{stem}{suffix}{ext}"));
                n += 1;
            }
            Err(e) => return Err(format!("cannot write {}: {e}", target.display())),
        }
    };
    {
        use std::io::Write;
        file.write_all(&data)
            .and_then(|_| file.sync_all())
            .map_err(|e| format!("cannot write {}: {e}", target.display()))?;
    }
    if let Some(entry) = &item.startup {
        let _ = startup::restore(entry);
    }
    let _ = fs::remove_file(&blob_path);
    let _ = fs::remove_file(&meta_path);
    Ok(target)
}

/// Permanently delete a quarantined item.
pub fn delete(id: &str) -> Result<(), String> {
    delete_in(&paths::quarantine_dir(), id)
}

pub fn delete_in(dir: &Path, id: &str) -> Result<(), String> {
    load_item(dir, id)?;
    let (blob_path, meta_path) = item_paths(dir, id);
    fs::remove_file(&blob_path).map_err(|e| e.to_string())?;
    fs::remove_file(&meta_path).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_restore_delete() {
        let work = tempfile::tempdir().unwrap();
        let qdir = work.path().join("q");
        let file = work.path().join("evil.exe");
        let content = b"MZ pretend malware \x00\x01\x02".repeat(100);
        fs::write(&file, &content).unwrap();

        let item = quarantine_file_in(&qdir, &file, "Test.Threat", Severity::Malware).unwrap();
        assert!(!file.exists());
        let stored = fs::read(qdir.join(format!("{}.wqf", item.id))).unwrap();
        assert!(!stored.windows(18).any(|w| w == b"pretend malware \x00\x01"));
        assert_eq!(list_in(&qdir).len(), 1);

        let restored = restore_in(&qdir, &item.id).unwrap();
        assert_eq!(restored, file);
        assert_eq!(fs::read(&file).unwrap(), content);
        assert!(list_in(&qdir).is_empty());

        let item = quarantine_file_in(&qdir, &file, "Test.Threat", Severity::Malware).unwrap();
        delete_in(&qdir, &item.id).unwrap();
        assert!(list_in(&qdir).is_empty());
        assert!(!file.exists());
    }

    #[test]
    fn restore_does_not_overwrite() {
        let work = tempfile::tempdir().unwrap();
        let qdir = work.path().join("q");
        let file = work.path().join("a.txt");
        fs::write(&file, b"old").unwrap();
        let item = quarantine_file_in(&qdir, &file, "T", Severity::Suspicious).unwrap();
        fs::write(&file, b"new").unwrap();
        let restored = restore_in(&qdir, &item.id).unwrap();
        assert_eq!(restored, work.path().join("a (restored).txt"));
        assert_eq!(fs::read(&file).unwrap(), b"new");

        // A second restore of the same name must not overwrite the first.
        let item = quarantine_file_in(&qdir, &file, "T", Severity::Suspicious).unwrap();
        fs::write(&file, b"newer").unwrap();
        let restored = restore_in(&qdir, &item.id).unwrap();
        assert_eq!(restored, work.path().join("a (restored 2).txt"));
        assert_eq!(fs::read(work.path().join("a (restored).txt")).unwrap(), b"old");
    }

    #[test]
    fn readonly_file_is_quarantined() {
        let work = tempfile::tempdir().unwrap();
        let qdir = work.path().join("q");
        let file = work.path().join("ro.exe");
        fs::write(&file, b"MZ").unwrap();
        let mut perms = fs::metadata(&file).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&file, perms).unwrap();
        quarantine_file_in(&qdir, &file, "T", Severity::Malware).unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn system_launchers_are_protected() {
        assert!(is_protected_system_file(Path::new(r"C:\Windows\System32\rundll32.exe")));
        assert!(is_protected_system_file(Path::new(r"D:\tools\powershell.exe")));
        assert!(!is_protected_system_file(Path::new(r"C:\Windows\Temp\dropper.exe")));
        assert!(!is_protected_system_file(Path::new(
            r"C:\Users\x\AppData\Roaming\evil.exe"
        )));
    }

    #[test]
    fn rejects_path_traversal_ids() {
        assert!(restore_in(Path::new("/tmp"), "../../etc/passwd").is_err());
    }
}
