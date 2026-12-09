//! Locations Warden reads and writes, and the places each scan type covers.

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Warden's data folder: `%LOCALAPPDATA%\Warden` on Windows.
/// Set `WARDEN_DATA_DIR` to override (used by tests).
pub fn data_dir() -> PathBuf {
    if let Some(dir) = env::var_os("WARDEN_DATA_DIR") {
        return PathBuf::from(dir);
    }
    dirs::data_local_dir().unwrap_or_else(env::temp_dir).join("Warden")
}

pub fn signatures_dir() -> PathBuf {
    data_dir().join("signatures")
}

pub fn quarantine_dir() -> PathBuf {
    data_dir().join("quarantine")
}

/// Write a file via a temporary file and rename, so a crash never leaves
/// a half-written database behind.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// A folder to scan, and how deep to go into it.
#[derive(Debug, Clone)]
pub struct ScanTarget {
    pub path: PathBuf,
    pub max_depth: usize,
}

fn target(path: impl Into<PathBuf>, max_depth: usize) -> Option<ScanTarget> {
    let path = path.into();
    path.exists().then_some(ScanTarget { path, max_depth })
}

/// Places malware usually lands, for the quick scan.
pub fn quick_scan_targets() -> Vec<ScanTarget> {
    let mut out = Vec::new();
    let mut push = |t: Option<ScanTarget>| {
        if let Some(t) = t {
            if !out.iter().any(|o: &ScanTarget| o.path == t.path) {
                out.push(t);
            }
        }
    };

    push(dirs::download_dir().and_then(|p| target(p, 4)));
    push(dirs::desktop_dir().and_then(|p| target(p, 3)));
    push(target(env::temp_dir(), 4));

    #[cfg(windows)]
    {
        if let Some(p) = env::var_os("APPDATA") {
            push(target(p, 4));
        }
        if let Some(p) = env::var_os("LOCALAPPDATA") {
            push(target(PathBuf::from(&p), 3));
            push(target(PathBuf::from(&p).join("Temp"), 4));
        }
        if let Some(p) = env::var_os("ProgramData") {
            push(target(p, 3));
        }
        if let Some(p) = env::var_os("PUBLIC") {
            push(target(p, 3));
        }
        if let Some(p) = env::var_os("SystemRoot") {
            push(target(PathBuf::from(&p).join("Temp"), 3));
        }
        for p in startup_folders() {
            push(target(p, 2));
        }
    }
    out
}

/// The per-user and all-users Startup folders.
pub fn startup_folders() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = env::var_os("APPDATA") {
        out.push(PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
    }
    if let Some(p) = env::var_os("ProgramData") {
        out.push(PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
    }
    out
}

/// Roots for a full scan: every fixed (non-removable, non-network) drive.
pub fn full_scan_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        crate::winutil::fixed_drives()
    }
    #[cfg(not(windows))]
    {
        vec![PathBuf::from("/")]
    }
}

/// Folders inside app-data where well-known developer tools install unsigned
/// programs on purpose (for example Python builds managed by uv).
pub fn is_known_tool_location(path: &Path) -> bool {
    let p = path.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
    const MARKERS: &[&str] = &["\\appdata\\roaming\\uv\\python\\", "\\appdata\\local\\uv\\python\\"];
    MARKERS.iter().any(|m| p.contains(m))
}

/// Folders that legitimate installed software rarely runs from. An unsigned
/// program running from here is a classic malware pattern.
pub fn is_risky_location(path: &Path) -> bool {
    let p = path.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
    const MARKERS: &[&str] = &[
        "\\appdata\\local\\temp\\",
        "\\appdata\\roaming\\",
        "\\windows\\temp\\",
        "\\users\\public\\",
        "\\programdata\\",
        "\\downloads\\",
        "\\$recycle.bin\\",
    ];
    MARKERS.iter().any(|m| p.contains(m))
        || p.starts_with(
            &env::temp_dir()
                .to_string_lossy()
                .to_ascii_lowercase()
                .replace('/', "\\"),
        )
}

/// Folders a full scan should skip: Warden's own data (quarantine holds
/// neutralised malware) and system folders that only cause noise.
pub fn is_excluded_dir(path: &Path) -> bool {
    let p = path.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
    if path.starts_with(data_dir()) {
        return true;
    }
    #[cfg(not(windows))]
    {
        if ["/proc", "/sys", "/dev", "/run"].iter().any(|d| path.starts_with(d)) {
            return true;
        }
    }
    p.ends_with("\\system volume information")
        || p.ends_with("\\windows\\winsxs")
        || p.ends_with("\\windows\\installer")
        || p.ends_with("\\windows\\softwaredistribution")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risky_locations() {
        assert!(is_risky_location(Path::new(r"C:\Users\bob\AppData\Roaming\x\evil.exe")));
        assert!(is_risky_location(Path::new(r"C:\Users\bob\Downloads\setup.exe")));
        assert!(!is_risky_location(Path::new(r"C:\Program Files\App\app.exe")));
        assert!(is_known_tool_location(Path::new(
            r"C:\Users\bob\AppData\Roaming\uv\python\cpython-3.12.11-windows-x86_64-none\python.exe"
        )));
        assert!(!is_known_tool_location(Path::new(
            r"C:\Users\bob\AppData\Roaming\x\python.exe"
        )));
    }
}
