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
    fs::write(&blob_path, &blob).map_err(|e| format!("cannot write quarantine file: {e}"))?;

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

    if let Err(e) = fs::remove_file(path) {
        // Usually the file is in use. Ask Windows to delete it at restart.
        #[cfg(windows)]
        {
            if crate::winutil::delete_on_reboot(path).is_ok() {
                item.pending_reboot = true;
            } else {
                let _ = fs::remove_file(&blob_path);
                return Err(format!("cannot delete {} (is it running?): {e}", path.display()));
            }
        }
        #[cfg(not(windows))]
        {
            let _ = fs::remove_file(&blob_path);
            return Err(format!("cannot delete {}: {e}", path.display()));
        }
    }
    save_meta(&meta_path, &item)?;
    Ok(item)
}

fn save_meta(path: &Path, item: &QuarantineItem) -> Result<(), String> {
    let json = serde_json::to_vec_pretty(item).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| format!("cannot write quarantine metadata: {e}"))
}

/// Handle a finding the way the user expects from "Quarantine":
/// - file / process / startup findings: end the process (if any), remove the
///   startup entry (if any), and quarantine the file;
/// - memory findings: end the process only (the program file itself is often a
///   legitimate Windows program that was hijacked);
/// - hosts findings: nothing is quarantined; the user should edit the hosts file.
pub fn handle_finding(f: &Finding) -> ActionResult {
    handle_finding_in(&paths::quarantine_dir(), f)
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

    if let Some(pid) = f.pid {
        match crate::processes::terminate(pid) {
            Ok(()) => notes.push(format!("ended process {pid}")),
            Err(e) => notes.push(format!("could not end process {pid}: {e}")),
        }
    }
    match f.category {
        Category::Memory => {
            let ok = notes.iter().any(|n| n.starts_with("ended"));
            return result(ok, notes.join("; "), None);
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

    let mut removed_entry = None;
    if let Some(entry) = &f.startup {
        match startup::remove(entry) {
            Ok(()) => {
                notes.push("removed startup entry".into());
                removed_entry = Some(entry.clone());
            }
            Err(e) => notes.push(format!("startup entry not removed: {e}")),
        }
    }

    let Some(path) = &f.path else {
        return result(removed_entry.is_some(), notes.join("; "), None);
    };
    if !path.exists() {
        notes.push("file is already gone".into());
        return result(true, notes.join("; "), None);
    }
    match quarantine_file_in(dir, path, &f.name, f.severity) {
        Ok(mut item) => {
            if removed_entry.is_some() {
                item.startup = removed_entry;
                let (_, meta) = item_paths(dir, &item.id);
                let _ = save_meta(&meta, &item);
            }
            notes.insert(
                0,
                if item.pending_reboot {
                    "quarantined (finishes at restart)".into()
                } else {
                    "quarantined".to_string()
                },
            );
            result(true, notes.join("; "), Some(item))
        }
        Err(e) => {
            notes.push(e);
            result(false, notes.join("; "), None)
        }
    }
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
    let mut target = original.clone();
    if target.exists() {
        let stem = original.file_stem().unwrap_or_default().to_string_lossy();
        let ext = original
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy()))
            .unwrap_or_default();
        target = original.with_file_name(format!("{stem} (restored){ext}"));
    }
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&target, &data).map_err(|e| format!("cannot write {}: {e}", target.display()))?;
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
    }

    #[test]
    fn rejects_path_traversal_ids() {
        assert!(restore_in(Path::new("/tmp"), "../../etc/passwd").is_err());
    }
}
