//! Running processes.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe: Option<PathBuf>,
    /// When the process started, in seconds since the Unix epoch.
    pub start_time: u64,
}

pub fn list() -> Vec<ProcessInfo> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let Ok(mut sys) = System::new() else {
        return Vec::new();
    };
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    let me = std::process::id();
    let mut out: Vec<ProcessInfo> = sys
        .processes()
        .values()
        .filter(|p| p.pid().as_u32() != me && p.pid().as_u32() > 4)
        .map(|p| ProcessInfo {
            pid: p.pid().as_u32(),
            name: p.name().to_string_lossy().into_owned(),
            exe: p.exe().map(|e| e.to_path_buf()),
            start_time: p.start_time(),
        })
        .collect();
    out.sort_by_key(|p| p.pid);
    out
}

/// End a process by id.
pub fn terminate(pid: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        crate::winutil::terminate_process(pid)
    }
    #[cfg(not(windows))]
    {
        let status = std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status()
            .map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("could not end process {pid}"))
        }
    }
}
