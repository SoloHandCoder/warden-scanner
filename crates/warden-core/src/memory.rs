//! Memory scanning: looks inside running processes for code that does not
//! come from any file on disk (injected code) and for programs whose code was
//! swapped out after starting (process hollowing). Needs administrator rights
//! to see most processes; Windows' protected processes are always off-limits.

use crate::model::Severity;
use serde::{Deserialize, Serialize};

/// One suspicious memory region or process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryHit {
    pub pid: u32,
    pub process: String,
    pub address: u64,
    pub size: u64,
    pub severity: Severity,
    pub name: String,
    pub detail: String,
}

/// A YARA match: (severity, rule name, description).
pub type RuleHit = (Severity, String, String);

/// Statistics for the scan report.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct MemoryStats {
    pub processes_scanned: u64,
    pub processes_denied: u64,
    pub regions_scanned: u64,
    pub bytes_scanned: u64,
}

/// Programs that legitimately create executable memory at runtime (JIT
/// compilers). Without a YARA match, their unbacked code is not reported.
const JIT_PROCESSES: &[&str] = &[
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "msedgewebview2.exe",
    "java.exe",
    "javaw.exe",
    "node.exe",
    "code.exe",
    "discord.exe",
    "slack.exe",
    "teams.exe",
    "ms-teams.exe",
    "spotify.exe",
    "steamwebhelper.exe",
    "electron.exe",
    "dotnet.exe",
    "unity.exe",
    "devenv.exe",
];

/// DLLs that mean a process hosts a JIT runtime (.NET, Java, Chromium/V8).
const JIT_MODULES: &[&str] = &[
    "clr.dll",
    "coreclr.dll",
    "jvm.dll",
    "libcef.dll",
    "v8.dll",
    "mono-2.0-bdwgc.dll",
];

pub fn is_jit_process(name: &str) -> bool {
    JIT_PROCESSES.iter().any(|p| name.eq_ignore_ascii_case(p))
}

pub fn is_jit_module(name: &str) -> bool {
    JIT_MODULES.iter().any(|m| name.eq_ignore_ascii_case(m))
}

/// Scan all processes' memory. `scan_bytes` runs YARA over a region and returns
/// matching (severity, rule name, description) triples.
pub fn scan(
    deep: bool,
    cancel: &std::sync::atomic::AtomicBool,
    on_process: &dyn Fn(&str),
    scan_bytes: &dyn Fn(&[u8]) -> Vec<RuleHit>,
) -> (Vec<MemoryHit>, MemoryStats) {
    #[cfg(windows)]
    {
        win::scan(deep, cancel, on_process, scan_bytes)
    }
    #[cfg(not(windows))]
    {
        let _ = (deep, cancel, on_process, scan_bytes);
        (Vec::new(), MemoryStats::default())
    }
}

/// Compare the PE header of a program in memory with the file on disk.
/// Returns a description of the mismatch, if any.
pub fn compare_headers(memory: &[u8], disk: &[u8]) -> Option<String> {
    use goblin::pe::header::Header;
    let mem = Header::parse(memory).ok()?;
    let file = Header::parse(disk).ok()?;
    let (mo, fo) = (mem.optional_header?, file.optional_header?);
    let mut diffs = Vec::new();
    if mo.standard_fields.address_of_entry_point != fo.standard_fields.address_of_entry_point {
        diffs.push("entry point");
    }
    if mo.windows_fields.size_of_image != fo.windows_fields.size_of_image {
        diffs.push("image size");
    }
    if mem.coff_header.time_date_stamp != file.coff_header.time_date_stamp {
        diffs.push("build timestamp");
    }
    if mem.coff_header.number_of_sections != file.coff_header.number_of_sections {
        diffs.push("section count");
    }
    (!diffs.is_empty()).then(|| {
        format!(
            "Program in memory does not match its file on disk ({})",
            diffs.join(", ")
        )
    })
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::winutil::OwnedHandle;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows::Win32::System::Memory::*;
    use windows::Win32::System::ProcessStatus::*;
    use windows::Win32::System::Threading::*;

    const MAX_REGION: usize = 16 * 1024 * 1024;

    fn is_executable(p: PAGE_PROTECTION_FLAGS) -> bool {
        let base = p.0 & 0xFF;
        base & (PAGE_EXECUTE.0 | PAGE_EXECUTE_READ.0 | PAGE_EXECUTE_READWRITE.0 | PAGE_EXECUTE_WRITECOPY.0) != 0
            && p.0 & PAGE_GUARD.0 == 0
    }

    fn read(h: windows::Win32::Foundation::HANDLE, addr: usize, len: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; len];
        let mut n = 0usize;
        unsafe { ReadProcessMemory(h, addr as *const _, buf.as_mut_ptr() as *mut _, len, Some(&mut n)).ok()? };
        buf.truncate(n);
        (!buf.is_empty()).then_some(buf)
    }

    /// The first 4 KB of a file (enough for the PE headers).
    fn read_head(path: &std::path::Path) -> Option<Vec<u8>> {
        use std::io::Read;
        let mut buf = vec![0u8; 4096];
        let n = std::fs::File::open(path).ok()?.read(&mut buf).ok()?;
        buf.truncate(n);
        Some(buf)
    }

    fn modules(h: windows::Win32::Foundation::HANDLE) -> Vec<HMODULE> {
        let mut mods = vec![HMODULE::default(); 1024];
        let mut needed = 0u32;
        let ok = unsafe {
            K32EnumProcessModulesEx(
                h,
                mods.as_mut_ptr(),
                (mods.len() * size_of::<HMODULE>()) as u32,
                &mut needed,
                LIST_MODULES_ALL.0,
            )
        };
        if !ok.as_bool() {
            return Vec::new();
        }
        mods.truncate((needed as usize / size_of::<HMODULE>()).min(mods.len()));
        mods
    }

    fn module_name(h: windows::Win32::Foundation::HANDLE, m: HMODULE) -> String {
        let mut buf = [0u16; 260];
        let n = unsafe { K32GetModuleBaseNameW(h, Some(m), &mut buf) };
        String::from_utf16_lossy(&buf[..n as usize])
    }

    pub fn scan(
        deep: bool,
        cancel: &AtomicBool,
        on_process: &dyn Fn(&str),
        scan_bytes: &dyn Fn(&[u8]) -> Vec<RuleHit>,
    ) -> (Vec<MemoryHit>, MemoryStats) {
        crate::winutil::enable_debug_privilege();
        let mut hits = Vec::new();
        let mut stats = MemoryStats::default();

        for proc in crate::processes::list() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            on_process(&proc.name);
            let Ok(h) = (unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, proc.pid) }) else {
                stats.processes_denied += 1;
                continue;
            };
            let h = OwnedHandle(h);
            stats.processes_scanned += 1;

            let mods = modules(h.0);
            let jit = is_jit_process(&proc.name) || mods.iter().any(|m| is_jit_module(&module_name(h.0, *m)));

            // Process hollowing: compare the main module's header with the file.
            if let (Some(main), Some(exe)) = (mods.first(), proc.exe.as_ref()) {
                let mut info = MODULEINFO::default();
                let ok = unsafe { K32GetModuleInformation(h.0, *main, &mut info, size_of::<MODULEINFO>() as u32) };
                if ok.as_bool() {
                    // Programs that update themselves replace their file while
                    // running; only compare if the file is older than the process.
                    let replaced = std::fs::metadata(exe)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .is_none_or(|t| t.as_secs() + 2 >= proc.start_time);
                    let disk = if replaced { None } else { read_head(exe) };
                    if let (Some(mem), Some(disk_head)) = (read(h.0, info.lpBaseOfDll as usize, 4096), disk) {
                        if mem.len() == 4096 {
                            if let Some(detail) = compare_headers(&mem, &disk_head) {
                                hits.push(MemoryHit {
                                    pid: proc.pid,
                                    process: proc.name.clone(),
                                    address: info.lpBaseOfDll as u64,
                                    size: info.SizeOfImage as u64,
                                    severity: Severity::Suspicious,
                                    name: "Memory.ProcessHollowing".into(),
                                    detail,
                                });
                            }
                        }
                    }
                }
            }

            // Walk the address space.
            let mut addr: usize = 0;
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            loop {
                let got = unsafe {
                    VirtualQueryEx(
                        h.0,
                        Some(addr as *const _),
                        &mut mbi,
                        size_of::<MEMORY_BASIC_INFORMATION>(),
                    )
                };
                if got == 0 {
                    break;
                }
                let base = mbi.BaseAddress as usize;
                let size = mbi.RegionSize;
                let next = base.saturating_add(size);
                if next <= addr {
                    break;
                }
                addr = next;

                if mbi.State != MEM_COMMIT || !is_executable(mbi.Protect) {
                    continue;
                }
                let unbacked = mbi.Type == MEM_PRIVATE;
                // Quick mode looks only at executable memory not backed by a file.
                if !unbacked && !deep {
                    continue;
                }
                let Some(data) = read(h.0, base, size.min(MAX_REGION)) else {
                    continue;
                };
                // JIT runtimes (browsers, .NET, Java) create lots of unbacked
                // code. Rule-scanning all of it would make the quick scan very
                // slow, so in those processes only whole injected programs are
                // examined.
                if jit && unbacked && !data.starts_with(b"MZ") {
                    continue;
                }
                stats.regions_scanned += 1;
                stats.bytes_scanned += data.len() as u64;

                let matches = scan_bytes(&data);
                if let Some((sev, rule, desc)) = matches.into_iter().max_by_key(|m| m.0) {
                    hits.push(MemoryHit {
                        pid: proc.pid,
                        process: proc.name.clone(),
                        address: base as u64,
                        size: size as u64,
                        severity: sev,
                        name: rule,
                        detail: desc,
                    });
                    continue;
                }
                if unbacked && !jit {
                    let rwx = mbi.Protect.0 & 0xFF == PAGE_EXECUTE_READWRITE.0;
                    if data.starts_with(b"MZ") {
                        hits.push(MemoryHit {
                            pid: proc.pid,
                            process: proc.name.clone(),
                            address: base as u64,
                            size: size as u64,
                            severity: Severity::Suspicious,
                            name: "Memory.InjectedPE".into(),
                            detail: "A whole program was loaded into memory without a file on disk (code injection)"
                                .into(),
                        });
                    } else if rwx {
                        hits.push(MemoryHit {
                            pid: proc.pid,
                            process: proc.name.clone(),
                            address: base as u64,
                            size: size as u64,
                            severity: Severity::Suspicious,
                            name: "Memory.RWXCode".into(),
                            detail: "Writable and executable memory not backed by any file (common with injected code)"
                                .into(),
                        });
                    }
                }
            }
        }
        (hits, stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jit_lists() {
        assert!(is_jit_process("Chrome.exe"));
        assert!(!is_jit_process("notepad.exe"));
        assert!(is_jit_module("CLR.DLL"));
    }
}
