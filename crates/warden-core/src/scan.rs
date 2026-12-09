//! Runs a whole scan: memory, processes, startup entries, hosts file and files.

use crate::engine::{Engine, FileOutcome};
use crate::heuristics::Origin;
use crate::model::*;
use crate::paths::{self, ScanTarget};
use crate::{hosts, memory, processes, startup};
use chrono::Utc;
use rayon::prelude::*;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// Receives updates while a scan runs. Both methods may be called from
/// several threads at once.
pub trait ScanObserver: Sync {
    fn progress(&self, _p: &Progress) {}
    fn finding(&self, _f: &Finding) {}
}

/// Observer that ignores everything.
pub struct NoObserver;
impl ScanObserver for NoObserver {}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Scan process memory (quick and full scans only).
    pub memory: bool,
    /// Worker threads for file scanning (0 = all cores).
    pub threads: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            memory: true,
            threads: 0,
        }
    }
}

struct State<'a> {
    engine: &'a Engine,
    observer: &'a dyn ScanObserver,
    cancel: &'a AtomicBool,
    phase: Mutex<Phase>,
    files: AtomicU64,
    bytes: AtomicU64,
    skipped_signed: AtomicU64,
    errors: AtomicU64,
    findings: Mutex<Vec<Finding>>,
    seen: Mutex<HashSet<String>>,
    last_progress: Mutex<Instant>,
}

impl State<'_> {
    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    fn set_phase(&self, phase: Phase) {
        *self.phase.lock().unwrap() = phase;
        self.report(None, true);
    }

    fn report(&self, current: Option<String>, force: bool) {
        {
            let mut last = self.last_progress.lock().unwrap();
            if !force && last.elapsed().as_millis() < 100 {
                return;
            }
            *last = Instant::now();
        }
        self.observer.progress(&Progress {
            phase: *self.phase.lock().unwrap(),
            files_scanned: self.files.load(Ordering::Relaxed),
            bytes_scanned: self.bytes.load(Ordering::Relaxed),
            findings: self.findings.lock().unwrap().len() as u64,
            current,
        });
    }

    fn add(&self, f: Finding) {
        self.observer.finding(&f);
        self.findings.lock().unwrap().push(f);
    }

    /// Returns false if this path was already scanned in this scan.
    fn first_visit(&self, path: &Path) -> bool {
        let key = if cfg!(windows) {
            path.to_string_lossy().to_lowercase()
        } else {
            path.to_string_lossy().into_owned()
        };
        self.seen.lock().unwrap().insert(key)
    }

    fn count(&self, out: &FileOutcome) {
        if !out.not_interesting {
            self.files.fetch_add(1, Ordering::Relaxed);
        }
        self.bytes.fetch_add(out.bytes, Ordering::Relaxed);
        if out.skipped_signed {
            self.skipped_signed.fetch_add(1, Ordering::Relaxed);
        }
        if out.error {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Run a scan to completion (or until `cancel` is set).
pub fn run_scan(
    engine: &Engine,
    kind: ScanKind,
    options: &ScanOptions,
    observer: &dyn ScanObserver,
    cancel: &AtomicBool,
) -> ScanReport {
    let started = Utc::now();
    let state = State {
        engine,
        observer,
        cancel,
        phase: Mutex::new(Phase::Preparing),
        files: AtomicU64::new(0),
        bytes: AtomicU64::new(0),
        skipped_signed: AtomicU64::new(0),
        errors: AtomicU64::new(0),
        findings: Mutex::new(Vec::new()),
        seen: Mutex::new(HashSet::new()),
        last_progress: Mutex::new(Instant::now()),
    };
    let mut notes = Vec::new();
    state.set_phase(Phase::Preparing);

    #[cfg(windows)]
    let elevated = crate::winutil::is_elevated();
    #[cfg(not(windows))]
    let elevated = true;
    if !elevated && !matches!(kind, ScanKind::Custom { .. }) {
        notes.push(
            "Warden is not running as administrator, so some processes, memory and scheduled tasks could not be checked."
                .to_string(),
        );
    }

    let system_checks = !matches!(kind, ScanKind::Custom { .. });
    if system_checks {
        if options.memory && !state.cancelled() {
            state.set_phase(Phase::Memory);
            scan_memory(&state, &mut notes);
        }
        if !state.cancelled() {
            state.set_phase(Phase::Processes);
            scan_processes(&state);
        }
        if !state.cancelled() {
            state.set_phase(Phase::Startup);
            scan_startup(&state);
        }
        if !state.cancelled() {
            state.set_phase(Phase::Hosts);
            for h in hosts::scan() {
                let mut f = Finding::new(h.severity, Category::Hosts, "Suspicious.HostsFile");
                f.path = Some(hosts::hosts_path());
                f.details.push(h.detail);
                f.detections.push(Detection::Heuristic { check: h.check.into() });
                state.add(f);
            }
        }
    }

    let targets: Vec<ScanTarget> = match &kind {
        ScanKind::Quick => paths::quick_scan_targets(),
        ScanKind::Full => paths::full_scan_roots()
            .into_iter()
            .map(|path| ScanTarget {
                path,
                max_depth: usize::MAX,
            })
            .collect(),
        ScanKind::Custom { paths } => paths
            .iter()
            .map(|p| ScanTarget {
                path: p.clone(),
                max_depth: usize::MAX,
            })
            .collect(),
    };
    if !state.cancelled() {
        state.set_phase(Phase::Files);
        scan_files(&state, &targets, options.threads);
    }

    let cancelled = state.cancelled();
    state.set_phase(Phase::Done);
    let mut findings = state.findings.into_inner().unwrap();
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    ScanReport {
        kind,
        started,
        finished: Utc::now(),
        cancelled,
        files_scanned: state.files.load(Ordering::Relaxed),
        bytes_scanned: state.bytes.load(Ordering::Relaxed),
        skipped_signed: state.skipped_signed.load(Ordering::Relaxed),
        errors: state.errors.load(Ordering::Relaxed),
        findings,
        notes,
    }
}

fn scan_memory(state: &State, notes: &mut Vec<String>) {
    let scanner = RefCell::new(state.engine.new_scanner());
    let (hits, stats) = memory::scan(
        false,
        state.cancel,
        &|name| state.report(Some(name.to_string()), false),
        &|data| state.engine.yara_matches(&mut scanner.borrow_mut(), data),
    );
    state.bytes.fetch_add(stats.bytes_scanned, Ordering::Relaxed);
    if stats.processes_denied > 0 {
        notes.push(format!(
            "{} processes could not be opened for memory scanning (protected or needs administrator).",
            stats.processes_denied
        ));
    }
    for h in hits {
        let mut f = Finding::new(h.severity, Category::Memory, h.name.clone());
        f.pid = Some(h.pid);
        f.details.push(format!(
            "{} (PID {}) at 0x{:X}, {} KB",
            h.process,
            h.pid,
            h.address,
            h.size / 1024
        ));
        f.details.push(h.detail);
        f.detections.push(if h.name.starts_with("Memory.") {
            Detection::Heuristic {
                check: h.name.trim_start_matches("Memory.").to_lowercase(),
            }
        } else {
            Detection::Yara { rule: h.name }
        });
        if let Some(p) = processes::list()
            .into_iter()
            .find(|p| p.pid == h.pid)
            .and_then(|p| p.exe)
        {
            f.path = Some(p);
        }
        state.add(f);
    }
}

fn scan_processes(state: &State) {
    let mut by_exe: HashMap<PathBuf, Vec<processes::ProcessInfo>> = HashMap::new();
    for p in processes::list() {
        if let Some(exe) = p.exe.clone() {
            by_exe.entry(exe).or_default().push(p);
        }
    }
    let mut scanner = state.engine.new_scanner();
    for (exe, procs) in by_exe {
        if state.cancelled() {
            return;
        }
        if !state.first_visit(&exe) {
            continue;
        }
        state.report(Some(exe.display().to_string()), false);
        let out = state.engine.scan_file(&mut scanner, &exe, Origin::Running);
        state.count(&out);
        if let Some(mut f) = out.finding {
            f.pid = Some(procs[0].pid);
            let pids: Vec<String> = procs.iter().map(|p| p.pid.to_string()).collect();
            f.details
                .insert(0, format!("Running as {} (PID {})", procs[0].name, pids.join(", ")));
            state.add(f);
        }
    }
}

fn scan_startup(state: &State) {
    let mut scanner = state.engine.new_scanner();
    let mut cache: HashMap<PathBuf, Option<Finding>> = HashMap::new();
    for entry in startup::enumerate() {
        if state.cancelled() {
            return;
        }
        state.report(Some(entry.name.clone()), false);
        let targets = startup::command_targets(&entry.command, &|p| p.is_file());
        let mut reported = false;
        for target in &targets {
            let result = cache.entry(target.clone()).or_insert_with(|| {
                state.first_visit(target);
                let out = state.engine.scan_file(&mut scanner, target, Origin::Startup);
                state.count(&out);
                out.finding
            });
            if let Some(f) = result.clone() {
                let mut f = Finding {
                    id: uuid::Uuid::new_v4().to_string(),
                    category: Category::Startup,
                    ..f
                };
                f.details
                    .insert(0, format!("Starts automatically: {}", entry.describe()));
                f.startup = Some(entry.clone());
                state.add(f);
                reported = true;
            }
        }
        if reported {
            continue;
        }
        let hits = startup::check_entry(&entry);
        if !hits.is_empty() {
            let mut f = Finding::new(Severity::Suspicious, Category::Startup, "Suspicious.StartupEntry");
            // Point at the code the entry runs, never at a Windows launcher
            // such as rundll32.exe or powershell.exe.
            f.path = targets
                .iter()
                .find(|t| !crate::quarantine::is_protected_system_file(t))
                .cloned();
            f.details.push(entry.describe());
            for h in hits {
                f.details.push(h.detail);
                f.detections.push(Detection::Heuristic { check: h.check.into() });
            }
            f.startup = Some(entry.clone());
            state.add(f);
        }
    }
}

fn scan_files(state: &State, targets: &[ScanTarget], threads: usize) {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build();
    let run = || {
        for t in targets {
            if state.cancelled() {
                return;
            }
            let walker = walkdir::WalkDir::new(&t.path)
                .max_depth(t.max_depth)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| !(e.file_type().is_dir() && paths::is_excluded_dir(e.path())));
            walker
                .par_bridge()
                .map_init(
                    || state.engine.new_scanner(),
                    |scanner, entry| {
                        if state.cancelled() {
                            return;
                        }
                        let Ok(entry) = entry else {
                            return;
                        };
                        if !entry.file_type().is_file() || !state.first_visit(entry.path()) {
                            return;
                        }
                        let out = state.engine.scan_file(scanner, entry.path(), Origin::File);
                        state.count(&out);
                        if !out.not_interesting {
                            state.report(Some(entry.path().display().to_string()), false);
                        }
                        if let Some(f) = out.finding {
                            state.add(f);
                        }
                    },
                )
                .for_each(drop);
        }
    };
    match pool {
        Ok(pool) => pool.install(run),
        Err(_) => run(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Collect(Mutex<Vec<Progress>>);
    impl ScanObserver for Collect {
        fn progress(&self, p: &Progress) {
            self.0.lock().unwrap().push(p.clone());
        }
    }

    #[test]
    fn custom_scan_finds_eicar_and_suspicious_script() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("sub/deeper")).unwrap();
        if !crate::testutil::write_eicar(&dir.path().join("sub/deeper/test.com")) {
            return;
        }
        std::fs::write(dir.path().join("invoice.pdf.exe"), b"MZ not really a program").unwrap();
        std::fs::write(dir.path().join("readme.txt"), b"hi").unwrap();

        let engine = Engine::builtin();
        let observer = Collect(Mutex::new(Vec::new()));
        let cancel = AtomicBool::new(false);
        let report = run_scan(
            &engine,
            ScanKind::Custom {
                paths: vec![dir.path().to_path_buf()],
            },
            &ScanOptions::default(),
            &observer,
            &cancel,
        );
        assert!(!report.cancelled);
        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.findings[0].severity, Severity::Malware);
        assert_eq!(report.findings[1].name, "Suspicious.DoubleExtension");
        let phases: Vec<Phase> = observer.0.lock().unwrap().iter().map(|p| p.phase).collect();
        assert_eq!(phases.first(), Some(&Phase::Preparing));
        assert_eq!(phases.last(), Some(&Phase::Done));
    }

    #[test]
    fn cancel_stops_scan() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::builtin();
        let cancel = AtomicBool::new(true);
        let report = run_scan(
            &engine,
            ScanKind::Custom {
                paths: vec![dir.path().to_path_buf()],
            },
            &ScanOptions::default(),
            &NoObserver,
            &cancel,
        );
        assert!(report.cancelled);
        assert_eq!(report.files_scanned, 0);
    }
}
