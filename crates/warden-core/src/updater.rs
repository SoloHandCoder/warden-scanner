//! Downloads fresh threat data:
//! - known-malware hashes from MalwareBazaar (abuse.ch): the full list weekly,
//!   and the last 48 hours of new samples daily;
//! - the YARA-Forge "core" rule package, compiled together with Warden's
//!   built-in rules.

use crate::hashdb::HashDb;
use crate::paths;
use crate::rules::{self, RuleSet};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Cursor, Read};
use std::path::PathBuf;

pub const MALWAREBAZAAR_FULL: &str = "https://bazaar.abuse.ch/export/txt/sha256/full/";
pub const MALWAREBAZAAR_RECENT: &str = "https://bazaar.abuse.ch/export/txt/sha256/recent/";
pub const YARA_FORGE_CORE: &str =
    "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";

/// User settings that affect updates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// Download new threat data automatically once a day.
    #[serde(default = "yes")]
    pub auto_update: bool,
    /// Optional abuse.ch Auth-Key (free at auth.abuse.ch), sent with
    /// MalwareBazaar requests.
    #[serde(default)]
    pub abuse_ch_auth_key: Option<String>,
}

fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            auto_update: true,
            abuse_ch_auth_key: None,
        }
    }
}

impl Settings {
    fn path() -> PathBuf {
        paths::data_dir().join("settings.json")
    }

    pub fn load() -> Self {
        fs::read(Self::path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        paths::write_atomic(&Self::path(), &serde_json::to_vec_pretty(self).unwrap())
    }
}

/// What the last update did.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateState {
    pub last_update: Option<DateTime<Utc>>,
    pub last_full_hash_update: Option<DateTime<Utc>>,
    pub hash_count: usize,
    pub rule_count: usize,
    pub rules_skipped: usize,
    /// Problems from the last attempt, if any.
    pub errors: Vec<String>,
}

impl UpdateState {
    fn path() -> PathBuf {
        paths::data_dir().join("update-state.json")
    }

    pub fn load() -> Self {
        fs::read(Self::path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self) -> std::io::Result<()> {
        paths::write_atomic(&Self::path(), &serde_json::to_vec_pretty(self).unwrap())
    }

    /// True if threat data is missing or more than a day old.
    pub fn is_stale(&self) -> bool {
        self.last_update.is_none_or(|t| Utc::now() - t > Duration::hours(24))
    }
}

fn agent() -> ureq::Agent {
    // Trust the operating system's certificate store (on Windows, the same one
    // the browser uses), so downloads also work behind HTTPS-inspecting proxies.
    let tls = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(std::time::Duration::from_secs(600)))
        .user_agent(concat!("Warden-Scanner/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

fn download(url: &str, auth_key: Option<&str>) -> Result<Vec<u8>, String> {
    let mut req = agent().get(url);
    if let Some(k) = auth_key.filter(|k| !k.trim().is_empty()) {
        req = req.header("Auth-Key", k.trim());
    }
    let mut resp = req.call().map_err(|e| format!("{url}: {e}"))?;
    resp.body_mut()
        .with_config()
        .limit(1024 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| format!("{url}: {e}"))
}

/// If `data` is a zip, return the contents of every file in it whose name ends
/// with one of `exts`; otherwise return `data` unchanged.
pub fn unzip_matching(data: Vec<u8>, exts: &[&str]) -> Result<Vec<Vec<u8>>, String> {
    if !data.starts_with(b"PK") {
        return Ok(vec![data]);
    }
    let mut zip = zip::ZipArchive::new(Cursor::new(data)).map_err(|e| format!("bad zip: {e}"))?;
    let mut out = Vec::new();
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|e| e.to_string())?;
        let name = f.name().to_ascii_lowercase();
        if f.is_file() && exts.iter().any(|e| name.ends_with(e)) {
            let mut buf = Vec::new();
            f.read_to_end(&mut buf).map_err(|e| e.to_string())?;
            out.push(buf);
        }
    }
    if out.is_empty() {
        return Err("zip did not contain the expected files".into());
    }
    Ok(out)
}

/// Download all threat data. `status` receives short progress messages.
/// Partial failures are recorded in [`UpdateState::errors`]; the call only
/// fails if nothing at all could be updated.
pub fn update(status: &dyn Fn(&str)) -> Result<UpdateState, String> {
    let settings = Settings::load();
    let key = settings.abuse_ch_auth_key.as_deref();
    let dir = paths::signatures_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut state = UpdateState::load();
    state.errors.clear();
    let mut any_ok = false;

    // --- Hashes ---
    let hash_path = dir.join("hashes.db");
    let existing = HashDb::load(&hash_path).ok();
    let need_full = existing.is_none()
        || state
            .last_full_hash_update
            .is_none_or(|t| Utc::now() - t > Duration::days(7));
    let hash_result = (|| -> Result<HashDb, String> {
        let mut db = if need_full {
            status("Downloading the full MalwareBazaar hash list (this can take a few minutes)...");
            let data = download(MALWAREBAZAAR_FULL, key)?;
            status("Reading hash list...");
            let mut db = HashDb::default();
            for file in unzip_matching(data, &[".txt", ".csv"])? {
                db.extend_from_text(&String::from_utf8_lossy(&file));
            }
            db
        } else {
            existing.clone().unwrap_or_default()
        };
        status("Downloading new malware hashes from the last 48 hours...");
        match download(MALWAREBAZAAR_RECENT, key).and_then(|d| unzip_matching(d, &[".txt", ".csv"])) {
            Ok(files) => {
                for file in files {
                    db.extend_from_text(&String::from_utf8_lossy(&file));
                }
            }
            Err(e) if !need_full => return Err(e),
            Err(_) => {} // the full list already covers it
        }
        db.finish();
        if db.len() < 1000 {
            return Err(format!(
                "hash list looks wrong ({} hashes); keeping the old one",
                db.len()
            ));
        }
        Ok(db)
    })();
    match hash_result {
        Ok(db) => {
            db.save(&hash_path).map_err(|e| e.to_string())?;
            state.hash_count = db.len();
            if need_full {
                state.last_full_hash_update = Some(Utc::now());
            }
            any_ok = true;
        }
        Err(e) => {
            state.errors.push(format!(
                "Malware hashes: {e}{}",
                if key.is_none() {
                    " (abuse.ch may require a free Auth-Key; add one in Settings)"
                } else {
                    ""
                }
            ));
            state.hash_count = existing.map(|d| d.len()).unwrap_or(0);
        }
    }

    // --- YARA rules ---
    status("Downloading YARA-Forge rules...");
    let rules_result = download(YARA_FORGE_CORE, None).and_then(|data| {
        status("Compiling rules (this takes a minute)...");
        compile_rule_package(data)
    });
    match rules_result {
        Ok((set, skipped)) => {
            set.save(&dir.join("rules.db")).map_err(|e| e.to_string())?;
            state.rule_count = set.count;
            state.rules_skipped = skipped;
            any_ok = true;
        }
        Err(e) => state.errors.push(format!("YARA rules: {e}")),
    }

    if any_ok {
        state.last_update = Some(Utc::now());
    }
    state.save().map_err(|e| e.to_string())?;
    status("Update finished.");
    if any_ok {
        Ok(state)
    } else {
        Err(state.errors.join("; "))
    }
}

/// Compile a rule package (a `.yar` file or a zip of them) together with the
/// built-in rules. Returns the rule set and how many rules were skipped.
pub fn compile_rule_package(data: Vec<u8>) -> Result<(RuleSet, usize), String> {
    let files = unzip_matching(data, &[".yar", ".yara"])?;
    let mut sources = vec![rules::builtin_source()];
    sources.extend(files.into_iter().map(|f| String::from_utf8_lossy(&f).into_owned()));
    let (compiled, stats) = rules::compile_sources(&sources);
    if stats.compiled < 10 {
        return Err("rule package compiled to almost nothing; keeping the old rules".into());
    }
    Ok((
        RuleSet {
            rules: compiled,
            count: stats.compiled,
        },
        stats.skipped,
    ))
}

/// Install rules from a local file instead of downloading them. The file can be
/// a `.yar`/`.yara` file or a zip of them. Replaces the downloaded rule set.
pub fn import_rules(path: &std::path::Path) -> Result<UpdateState, String> {
    let data = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let (set, skipped) = compile_rule_package(data)?;
    set.save(&paths::signatures_dir().join("rules.db"))
        .map_err(|e| e.to_string())?;
    let mut state = UpdateState::load();
    state.rule_count = set.count;
    state.rules_skipped = skipped;
    state.save().map_err(|e| e.to_string())?;
    Ok(state)
}

/// Add hashes from a local text file (or a zip of text files), one SHA-256 per
/// line, to the hash database.
pub fn import_hashes(path: &std::path::Path) -> Result<UpdateState, String> {
    let data = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let db_path = paths::signatures_dir().join("hashes.db");
    let mut db = HashDb::load(&db_path).unwrap_or_default();
    let mut added = 0;
    for file in unzip_matching(data, &[".txt", ".csv"])? {
        added += db.extend_from_text(&String::from_utf8_lossy(&file));
    }
    if added == 0 {
        return Err("no SHA-256 hashes found in the file".into());
    }
    db.finish();
    db.save(&db_path).map_err(|e| e.to_string())?;
    let mut state = UpdateState::load();
    state.hash_count = db.len();
    state.save().map_err(|e| e.to_string())?;
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn unzip_finds_txt() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            z.start_file("full_sha256.txt", zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(b"# header\nabc\n").unwrap();
            z.start_file("readme.md", zip::write::SimpleFileOptions::default())
                .unwrap();
            z.write_all(b"x").unwrap();
            z.finish().unwrap();
        }
        let files = unzip_matching(buf.into_inner(), &[".txt"]).unwrap();
        assert_eq!(files, vec![b"# header\nabc\n".to_vec()]);
        assert_eq!(
            unzip_matching(b"plain".to_vec(), &[".txt"]).unwrap(),
            vec![b"plain".to_vec()]
        );
    }

    #[test]
    fn stale_check() {
        assert!(UpdateState::default().is_stale());
        let s = UpdateState {
            last_update: Some(Utc::now()),
            ..Default::default()
        };
        assert!(!s.is_stale());
    }
}
