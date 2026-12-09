//! Startup / persistence entries: everything that makes a program run
//! automatically when Windows starts or a user logs in.

use crate::heuristics::{self, Hit};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Where a startup entry lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StartupKind {
    /// A value under a `...\CurrentVersion\Run` or `RunOnce` registry key.
    RunKey,
    Service,
    ScheduledTask,
    Winlogon,
    /// Image File Execution Options `Debugger`: hijacks another program's launch.
    Ifeo,
    AppInitDlls,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    pub kind: StartupKind,
    /// Full location, e.g. `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
    pub location: String,
    /// Value, service or task name.
    pub name: String,
    /// The command that runs.
    pub command: String,
}

impl StartupEntry {
    pub fn describe(&self) -> String {
        format!("{} \u{2192} {} = {}", self.location, self.name, self.command)
    }
}

/// Collect every startup entry Warden knows how to read.
pub fn enumerate() -> Vec<StartupEntry> {
    #[cfg(windows)]
    {
        win::enumerate()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Checks on the entry itself (not the program it points to).
pub fn check_entry(entry: &StartupEntry) -> Vec<Hit> {
    let mut hits = heuristics::analyze_command(&entry.command);
    let suspicious = |d: String| Hit {
        severity: crate::model::Severity::Suspicious,
        check: "startup",
        detail: d,
    };
    match entry.kind {
        StartupKind::Winlogon => {
            let cmd = entry.command.trim().trim_end_matches(',').to_ascii_lowercase();
            let normal = match entry.name.to_ascii_lowercase().as_str() {
                "shell" => cmd == "explorer.exe" || cmd.ends_with("\\explorer.exe"),
                "userinit" => cmd.ends_with("\\userinit.exe") || cmd == "userinit.exe",
                _ => true,
            };
            if !normal {
                hits.push(suspicious(format!(
                    "Windows logon '{}' setting was changed to run: {}",
                    entry.name, entry.command
                )));
            }
        }
        StartupKind::Ifeo => {
            let cmd = entry.command.to_ascii_lowercase();
            // Visual Studio's JIT debugger is the one common legitimate use.
            if !cmd.contains("vsjitdebugger") {
                hits.push(suspicious(format!(
                    "Launching '{}' is hijacked to run: {}",
                    entry.name, entry.command
                )));
            }
        }
        StartupKind::AppInitDlls if !entry.command.trim().is_empty() => {
            hits.push(suspicious(format!(
                "DLLs are injected into every program: {}",
                entry.command
            )));
        }
        _ => {}
    }
    hits
}

const LAUNCHERS: &[&str] = &[
    "rundll32.exe",
    "regsvr32.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "conhost.exe",
];

/// True for Windows programs that only launch other code (`rundll32.exe`,
/// `powershell.exe`, ...). The code they load is the threat, not them.
pub fn is_launcher_name(file_name: &str) -> bool {
    LAUNCHERS.iter().any(|l| l.eq_ignore_ascii_case(file_name))
}

/// Work out which files a command line will run. For launchers such as
/// `rundll32` or `wscript`, the DLL or script they load is included too.
pub fn command_targets(command: &str, exists: &dyn Fn(&std::path::Path) -> bool) -> Vec<PathBuf> {
    let cmd = normalize(&expand_env(command));
    let mut out = Vec::new();
    let (first, rest) = split_first_path(&cmd, exists);
    if let Some(first) = first {
        // Split on both separators so Windows paths work on every platform.
        let file_name = first
            .to_string_lossy()
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let launcher = LAUNCHERS.contains(&file_name.as_str());
        out.push(first);
        if launcher {
            // Look for the first argument that is an existing file.
            for token in tokenize(rest) {
                let token = token.split(',').next().unwrap_or("").trim();
                if token.starts_with('/') || token.starts_with('-') || token.is_empty() {
                    continue;
                }
                let p = PathBuf::from(normalize(token));
                if exists(&p) {
                    out.push(p);
                    break;
                }
            }
        }
    }
    out
}

/// Expand `%VAR%` environment variables.
pub fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// Turn NT-style paths used by services into normal ones.
fn normalize(s: &str) -> String {
    let s = s.trim();
    let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let lower = s.to_ascii_lowercase();
    if let Some(r) = s.strip_prefix(r"\??\") {
        return r.to_string();
    }
    if lower.starts_with(r"\systemroot\") {
        return format!("{windir}{}", &s[r"\systemroot".len()..]);
    }
    if lower.starts_with(r"system32\") || lower.starts_with(r"syswow64\") {
        return format!("{windir}\\{s}");
    }
    s.to_string()
}

/// Split off the program path. Handles quoted paths and unquoted paths that
/// contain spaces (`C:\Program Files\App\app.exe -arg`).
fn split_first_path<'a>(cmd: &'a str, exists: &dyn Fn(&std::path::Path) -> bool) -> (Option<PathBuf>, &'a str) {
    let cmd = cmd.trim();
    if let Some(inner) = cmd.strip_prefix('"') {
        return match inner.find('"') {
            Some(end) => (Some(PathBuf::from(&inner[..end])), &inner[end + 1..]),
            None => (Some(PathBuf::from(inner)), ""),
        };
    }
    // Grow the candidate one space-separated piece at a time.
    let mut idx = 0;
    let mut last_exe: Option<usize> = None;
    loop {
        let next = cmd[idx..].find(' ').map(|i| idx + i).unwrap_or(cmd.len());
        let candidate = &cmd[..next];
        let p = PathBuf::from(candidate);
        if exists(&p) {
            return (Some(p), &cmd[next..]);
        }
        let lower = candidate.to_ascii_lowercase();
        if last_exe.is_none()
            && [".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js"]
                .iter()
                .any(|e| lower.ends_with(e))
        {
            last_exe = Some(next);
        }
        if next >= cmd.len() {
            break;
        }
        idx = next + 1;
    }
    match last_exe {
        Some(end) => {
            let mut p = PathBuf::from(&cmd[..end]);
            // Bare program names like "rundll32.exe" live in System32.
            if p.components().count() == 1 {
                let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
                let full = PathBuf::from(format!("{windir}\\System32\\{}", &cmd[..end]));
                if exists(&full) {
                    p = full;
                }
            }
            (Some(p), &cmd[end..])
        }
        None => {
            let first = cmd.split(' ').next().unwrap_or("");
            ((!first.is_empty()).then(|| PathBuf::from(first)), &cmd[first.len()..])
        }
    }
}

fn tokenize(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        if let Some(inner) = rest.strip_prefix('"') {
            let end = inner.find('"').unwrap_or(inner.len());
            out.push(&inner[..end]);
            rest = inner.get(end + 1..).unwrap_or("").trim_start();
        } else {
            let end = rest.find(' ').unwrap_or(rest.len());
            out.push(&rest[..end]);
            rest = rest[end..].trim_start();
        }
    }
    out
}

/// Remove a startup entry. Supported for Run keys and scheduled tasks; other
/// kinds return an explanation instead, because removing them blindly can
/// break Windows.
pub fn remove(entry: &StartupEntry) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::remove(entry)
    }
    #[cfg(not(windows))]
    {
        let _ = entry;
        Err("Removing startup entries is only supported on Windows".into())
    }
}

/// Put back a Run-key entry that Warden removed.
pub fn restore(entry: &StartupEntry) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::restore(entry)
    }
    #[cfg(not(windows))]
    {
        let _ = entry;
        Err("Restoring startup entries is only supported on Windows".into())
    }
}

#[cfg(windows)]
mod win {
    use super::{StartupEntry, StartupKind};
    use std::path::Path;
    use winreg::enums::*;
    use winreg::RegKey;

    const RUN_KEYS: &[&str] = &[
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    ];

    fn root(location: &str) -> Option<(RegKey, &str)> {
        if let Some(rest) = location.strip_prefix(r"HKLM\") {
            Some((RegKey::predef(HKEY_LOCAL_MACHINE), rest))
        } else {
            location
                .strip_prefix(r"HKCU\")
                .map(|rest| (RegKey::predef(HKEY_CURRENT_USER), rest))
        }
    }

    pub fn enumerate() -> Vec<StartupEntry> {
        let mut out = Vec::new();
        for (hive, hive_name) in [(HKEY_CURRENT_USER, "HKCU"), (HKEY_LOCAL_MACHINE, "HKLM")] {
            let h = RegKey::predef(hive);
            for path in RUN_KEYS {
                if let Ok(key) = h.open_subkey_with_flags(path, KEY_READ) {
                    for (name, _) in key.enum_values().flatten() {
                        if let Ok(cmd) = key.get_value::<String, _>(&name) {
                            out.push(StartupEntry {
                                kind: StartupKind::RunKey,
                                location: format!(r"{hive_name}\{path}"),
                                name,
                                command: cmd,
                            });
                        }
                    }
                }
            }
        }

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let winlogon = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
        if let Ok(key) = hklm.open_subkey_with_flags(winlogon, KEY_READ) {
            for name in ["Shell", "Userinit"] {
                if let Ok(cmd) = key.get_value::<String, _>(name) {
                    out.push(StartupEntry {
                        kind: StartupKind::Winlogon,
                        location: format!(r"HKLM\{winlogon}"),
                        name: name.into(),
                        command: cmd,
                    });
                }
            }
        }

        let ifeo = r"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
        if let Ok(key) = hklm.open_subkey_with_flags(ifeo, KEY_READ) {
            for sub in key.enum_keys().flatten() {
                if let Ok(k) = key.open_subkey_with_flags(&sub, KEY_READ) {
                    if let Ok(dbg) = k.get_value::<String, _>("Debugger") {
                        out.push(StartupEntry {
                            kind: StartupKind::Ifeo,
                            location: format!(r"HKLM\{ifeo}\{sub}"),
                            name: sub.clone(),
                            command: dbg,
                        });
                    }
                }
            }
        }

        for path in [
            r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
            r"Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
        ] {
            if let Ok(key) = hklm.open_subkey_with_flags(path, KEY_READ) {
                let enabled = key.get_value::<u32, _>("LoadAppInit_DLLs").unwrap_or(0) != 0;
                if let Ok(dlls) = key.get_value::<String, _>("AppInit_DLLs") {
                    if enabled && !dlls.trim().is_empty() {
                        out.push(StartupEntry {
                            kind: StartupKind::AppInitDlls,
                            location: format!(r"HKLM\{path}"),
                            name: "AppInit_DLLs".into(),
                            command: dlls,
                        });
                    }
                }
            }
        }

        let services = r"SYSTEM\CurrentControlSet\Services";
        if let Ok(key) = hklm.open_subkey_with_flags(services, KEY_READ) {
            for name in key.enum_keys().flatten() {
                let Ok(svc) = key.open_subkey_with_flags(&name, KEY_READ) else {
                    continue;
                };
                // Only Win32 services (own process 0x10 / shared 0x20); drivers are out of scope for v1.
                let ty: u32 = svc.get_value("Type").unwrap_or(0);
                if ty & 0x30 == 0 {
                    continue;
                }
                let start: u32 = svc.get_value("Start").unwrap_or(4);
                if start == 4 {
                    continue; // disabled
                }
                let image = svc.get_value::<String, _>("ImagePath").unwrap_or_default();
                let dll = svc
                    .open_subkey_with_flags("Parameters", KEY_READ)
                    .and_then(|p| p.get_value::<String, _>("ServiceDll"))
                    .ok();
                let command = dll.unwrap_or(image);
                if !command.is_empty() {
                    out.push(StartupEntry {
                        kind: StartupKind::Service,
                        location: format!(r"HKLM\{services}\{name}"),
                        name,
                        command,
                    });
                }
            }
        }

        out.extend(scheduled_tasks());
        out
    }

    /// Read task definitions from `C:\Windows\System32\Tasks` (XML files).
    /// Reading all of them requires administrator rights.
    fn scheduled_tasks() -> Vec<StartupEntry> {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let root = Path::new(&windir).join(r"System32\Tasks");
        let mut out = Vec::new();
        for entry in walkdir::WalkDir::new(&root).max_depth(6).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(bytes) = std::fs::read(entry.path()) else {
                continue;
            };
            let text = decode_xml(&bytes);
            let task_name = entry
                .path()
                .strip_prefix(&root)
                .map(|p| format!("\\{}", p.display()))
                .unwrap_or_default();
            for exec in text.split("<Exec>").skip(1) {
                let exec = exec.split("</Exec>").next().unwrap_or("");
                let Some(command) = xml_value(exec, "Command") else {
                    continue;
                };
                let args = xml_value(exec, "Arguments").unwrap_or_default();
                let full = if command.contains(' ') && !command.starts_with('"') {
                    format!("\"{command}\" {args}")
                } else {
                    format!("{command} {args}")
                };
                out.push(StartupEntry {
                    kind: StartupKind::ScheduledTask,
                    location: "Task Scheduler".into(),
                    name: task_name.clone(),
                    command: full.trim().to_string(),
                });
            }
        }
        out
    }

    fn decode_xml(bytes: &[u8]) -> String {
        if let Some(body) = bytes.strip_prefix(&[0xFF, 0xFE]) {
            let units: Vec<u16> = body.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(bytes).into_owned()
        }
    }

    fn xml_value(xml: &str, tag: &str) -> Option<String> {
        let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
        let end = xml[start..].find(&format!("</{tag}>"))? + start;
        Some(
            xml[start..end]
                .replace("&quot;", "\"")
                .replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&apos;", "'"),
        )
    }

    pub fn remove(entry: &StartupEntry) -> Result<(), String> {
        match entry.kind {
            StartupKind::RunKey => {
                let (hive, path) = root(&entry.location).ok_or("unknown registry hive")?;
                let key = hive
                    .open_subkey_with_flags(path, KEY_SET_VALUE | KEY_QUERY_VALUE)
                    .map_err(|e| e.to_string())?;
                // Only delete the value if it still runs what Warden scanned;
                // a program may have re-registered the same name since.
                let current: String = key.get_value(&entry.name).map_err(|e| e.to_string())?;
                if current != entry.command {
                    return Err("the startup entry changed since the scan; scan again".into());
                }
                key.delete_value(&entry.name).map_err(|e| e.to_string())
            }
            StartupKind::ScheduledTask => {
                let status = std::process::Command::new("schtasks.exe")
                    .args(["/Delete", "/TN", &entry.name, "/F"])
                    .status()
                    .map_err(|e| e.to_string())?;
                if status.success() {
                    Ok(())
                } else {
                    Err("schtasks could not delete the task".into())
                }
            }
            StartupKind::Ifeo => {
                let (hive, path) = root(&entry.location).ok_or("unknown registry hive")?;
                let key = hive
                    .open_subkey_with_flags(path, KEY_SET_VALUE)
                    .map_err(|e| e.to_string())?;
                key.delete_value("Debugger").map_err(|e| e.to_string())
            }
            _ => Err("This kind of startup entry must be fixed manually".into()),
        }
    }

    pub fn restore(entry: &StartupEntry) -> Result<(), String> {
        match entry.kind {
            StartupKind::RunKey => {
                let (hive, path) = root(&entry.location).ok_or("unknown registry hive")?;
                let (key, _) = hive.create_subkey(path).map_err(|e| e.to_string())?;
                key.set_value(&entry.name, &entry.command).map_err(|e| e.to_string())
            }
            StartupKind::Ifeo => {
                let (hive, path) = root(&entry.location).ok_or("unknown registry hive")?;
                let (key, _) = hive.create_subkey(path).map_err(|e| e.to_string())?;
                key.set_value("Debugger", &entry.command).map_err(|e| e.to_string())
            }
            _ => Err("This kind of startup entry cannot be restored automatically".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn exists_in(list: &'static [&'static str]) -> impl Fn(&Path) -> bool {
        move |p: &Path| list.iter().any(|x| Path::new(x) == p)
    }

    #[test]
    fn quoted_path() {
        let t = command_targets(r#""C:\Program Files\App\app.exe" --minimized"#, &|_| false);
        assert_eq!(t, vec![PathBuf::from(r"C:\Program Files\App\app.exe")]);
    }

    #[test]
    fn unquoted_path_with_spaces() {
        let ex = exists_in(&[r"C:\Program Files\App Dir\app.exe"]);
        let t = command_targets(r"C:\Program Files\App Dir\app.exe /background", &ex);
        assert_eq!(t, vec![PathBuf::from(r"C:\Program Files\App Dir\app.exe")]);
    }

    #[test]
    fn launcher_argument_is_included() {
        let ex = exists_in(&[
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Users\x\AppData\Roaming\evil.dll",
        ]);
        let t = command_targets(
            r"C:\Windows\System32\rundll32.exe C:\Users\x\AppData\Roaming\evil.dll,Start",
            &ex,
        );
        assert_eq!(t.len(), 2);
        assert_eq!(t[1], PathBuf::from(r"C:\Users\x\AppData\Roaming\evil.dll"));
    }

    #[test]
    fn nt_paths() {
        let t = command_targets(r"\??\C:\Drivers\x.exe", &|_| false);
        assert_eq!(t[0], PathBuf::from(r"C:\Drivers\x.exe"));
    }

    #[test]
    fn winlogon_shell_check() {
        let ok = StartupEntry {
            kind: StartupKind::Winlogon,
            location: "x".into(),
            name: "Shell".into(),
            command: "explorer.exe".into(),
        };
        assert!(check_entry(&ok).is_empty());
        let bad = StartupEntry {
            command: "explorer.exe, C:\\Users\\Public\\x.exe".into(),
            ..ok
        };
        assert_eq!(check_entry(&bad).len(), 1);
    }

    #[test]
    fn env_expansion_keeps_unknown_vars() {
        assert_eq!(
            expand_env("%WARDEN_SURELY_UNSET_VAR%\\a"),
            "%WARDEN_SURELY_UNSET_VAR%\\a"
        );
    }
}
