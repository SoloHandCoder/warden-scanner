//! Warden desktop app: a Tauri shell around `warden-core`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use warden_core::quarantine::{self, ActionResult, QuarantineItem};
use warden_core::updater::{self, Settings, UpdateState};
use warden_core::{paths, run_scan, Engine, Finding, Progress, ScanKind, ScanObserver, ScanOptions, ScanReport};

struct AppState {
    engine: RwLock<Arc<Engine>>,
    scanning: AtomicBool,
    cancel: Arc<AtomicBool>,
    updating: AtomicBool,
    last_report: Mutex<Option<ScanReport>>,
}

fn last_scan_path() -> PathBuf {
    paths::data_dir().join("last-scan.json")
}

fn load_last_report() -> Option<ScanReport> {
    serde_json::from_slice(&std::fs::read(last_scan_path()).ok()?).ok()
}

#[derive(Serialize)]
struct Status {
    hash_count: usize,
    rule_count: usize,
    last_update: Option<String>,
    stale: bool,
    update_errors: Vec<String>,
    updating: bool,
    scanning: bool,
    elevated: bool,
    quarantine_count: usize,
    last_scan: Option<LastScan>,
    data_dir: String,
    version: &'static str,
}

#[derive(Serialize)]
struct LastScan {
    kind: String,
    finished: String,
    files_scanned: u64,
    threats: usize,
    cancelled: bool,
}

fn kind_name(k: &ScanKind) -> String {
    match k {
        ScanKind::Quick => "Quick scan".into(),
        ScanKind::Full => "Full scan".into(),
        ScanKind::Custom { .. } => "Custom scan".into(),
    }
}

#[tauri::command]
fn get_status(state: State<'_, AppState>) -> Status {
    let engine = state.engine.read().unwrap().clone();
    let upd = UpdateState::load();
    let last = state.last_report.lock().unwrap();
    Status {
        hash_count: engine.hashes.len(),
        rule_count: engine.rules.count,
        last_update: upd.last_update.map(|t| t.to_rfc3339()),
        stale: upd.is_stale(),
        update_errors: upd.errors.clone(),
        updating: state.updating.load(Ordering::Relaxed),
        scanning: state.scanning.load(Ordering::Relaxed),
        elevated: warden_core::is_elevated(),
        quarantine_count: quarantine::list().len(),
        last_scan: last.as_ref().map(|r| LastScan {
            kind: kind_name(&r.kind),
            finished: r.finished.to_rfc3339(),
            files_scanned: r.files_scanned,
            threats: r.findings.len(),
            cancelled: r.cancelled,
        }),
        data_dir: paths::data_dir().display().to_string(),
        version: env!("CARGO_PKG_VERSION"),
    }
}

/// Sends scan events to the window.
struct Emit {
    app: AppHandle,
}

impl ScanObserver for Emit {
    fn progress(&self, p: &Progress) {
        let _ = self.app.emit("scan-progress", p);
    }
    fn finding(&self, f: &Finding) {
        let _ = self.app.emit("scan-finding", f);
    }
}

#[tauri::command]
fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    kind: String,
    paths: Vec<String>,
    memory: bool,
) -> Result<(), String> {
    let kind = match kind.as_str() {
        "quick" => ScanKind::Quick,
        "full" => ScanKind::Full,
        "custom" if !paths.is_empty() => ScanKind::Custom {
            paths: paths.into_iter().map(PathBuf::from).collect(),
        },
        "custom" => return Err("Choose at least one file or folder".into()),
        _ => return Err(format!("unknown scan type {kind}")),
    };
    if state.scanning.swap(true, Ordering::SeqCst) {
        return Err("A scan is already running".into());
    }
    state.cancel.store(false, Ordering::SeqCst);
    let engine = state.engine.read().unwrap().clone();
    let cancel = state.cancel.clone();
    std::thread::spawn(move || {
        let observer = Emit { app: app.clone() };
        let report = run_scan(&engine, kind, &ScanOptions { memory, threads: 0 }, &observer, &cancel);
        if let Ok(json) = serde_json::to_vec(&report) {
            let _ = paths::write_atomic(&last_scan_path(), &json);
        }
        let _ = app.emit("scan-done", &report);
        let st = app.state::<AppState>();
        *st.last_report.lock().unwrap() = Some(report);
        st.scanning.store(false, Ordering::SeqCst);
    });
    Ok(())
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>) {
    state.cancel.store(true, Ordering::SeqCst);
}

#[tauri::command]
fn last_report(state: State<'_, AppState>) -> Option<ScanReport> {
    state.last_report.lock().unwrap().clone()
}

/// Quarantine findings from the last scan. Findings are looked up by id in the
/// report Warden produced itself, so the window cannot ask it to quarantine
/// arbitrary files.
#[tauri::command]
async fn quarantine_findings(app: AppHandle, ids: Vec<String>) -> Result<Vec<ActionResult>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let findings: Vec<Finding> = {
            let report = state.last_report.lock().unwrap();
            let report = report.as_ref().ok_or("No scan results")?;
            report
                .findings
                .iter()
                .filter(|f| ids.contains(&f.id))
                .cloned()
                .collect()
        };
        let results: Vec<ActionResult> = findings.iter().map(quarantine::handle_finding).collect();
        // Drop handled findings from the stored report.
        let mut report = state.last_report.lock().unwrap();
        if let Some(r) = report.as_mut() {
            let done: Vec<&str> = results.iter().filter(|a| a.ok).map(|a| a.finding_id.as_str()).collect();
            r.findings.retain(|f| !done.contains(&f.id.as_str()));
            if let Ok(json) = serde_json::to_vec(&*r) {
                let _ = paths::write_atomic(&last_scan_path(), &json);
            }
        }
        Ok(results)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Hide findings the user decided to ignore from the stored results.
#[tauri::command]
fn ignore_findings(state: State<'_, AppState>, ids: Vec<String>) {
    let mut report = state.last_report.lock().unwrap();
    if let Some(r) = report.as_mut() {
        r.findings.retain(|f| !ids.contains(&f.id));
        if let Ok(json) = serde_json::to_vec(&*r) {
            let _ = paths::write_atomic(&last_scan_path(), &json);
        }
    }
}

#[tauri::command]
fn list_quarantine() -> Vec<QuarantineItem> {
    quarantine::list()
}

#[tauri::command]
fn restore_item(id: String) -> Result<String, String> {
    quarantine::restore(&id).map(|p| p.display().to_string())
}

#[tauri::command]
fn delete_item(id: String) -> Result<(), String> {
    quarantine::delete(&id)
}

fn spawn_update(app: AppHandle) -> Result<(), String> {
    let state = app.state::<AppState>();
    if state.updating.swap(true, Ordering::SeqCst) {
        return Err("An update is already running".into());
    }
    std::thread::spawn(move || {
        let result = updater::update(&|msg| {
            let _ = app.emit("update-status", msg);
        });
        let st = app.state::<AppState>();
        if result.is_ok() {
            *st.engine.write().unwrap() = Arc::new(Engine::load());
        }
        st.updating.store(false, Ordering::SeqCst);
        let _ = app.emit("update-done", result.map(|s: UpdateState| s.errors));
    });
    Ok(())
}

#[tauri::command]
fn run_update(app: AppHandle) -> Result<(), String> {
    spawn_update(app)
}

#[tauri::command]
fn get_settings() -> Settings {
    Settings::load()
}

#[tauri::command]
fn save_settings(settings: Settings) -> Result<(), String> {
    settings.save().map_err(|e| e.to_string())
}

#[tauri::command]
async fn pick_paths(app: AppHandle, folders: bool) -> Vec<String> {
    let picked = if folders {
        app.dialog()
            .file()
            .set_title("Choose folders to scan")
            .blocking_pick_folders()
    } else {
        app.dialog()
            .file()
            .set_title("Choose files to scan")
            .blocking_pick_files()
    };
    picked
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| p.into_path().ok())
        .map(|p| p.display().to_string())
        .collect()
}

/// Restart Warden with administrator rights (shows the Windows UAC prompt).
#[tauri::command]
fn restart_as_admin(app: AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe = exe.display().to_string().replace('\'', "''");
        let status = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-WindowStyle",
                "Hidden",
                "-Command",
                &format!("Start-Process -FilePath '{exe}' -Verb RunAs"),
            ])
            .status()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err("Administrator permission was not granted".into());
        }
        app.exit(0);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        Err("Only supported on Windows".into())
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState {
            engine: RwLock::new(Arc::new(Engine::load())),
            scanning: AtomicBool::new(false),
            cancel: Arc::new(AtomicBool::new(false)),
            updating: AtomicBool::new(false),
            last_report: Mutex::new(load_last_report()),
        })
        .setup(|app| {
            // Keep threat data fresh: update in the background on launch if it is over a day old.
            if Settings::load().auto_update && UpdateState::load().is_stale() {
                let _ = spawn_update(app.handle().clone());
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            start_scan,
            cancel_scan,
            last_report,
            quarantine_findings,
            ignore_findings,
            list_quarantine,
            restore_item,
            delete_item,
            run_update,
            get_settings,
            save_settings,
            pick_paths,
            restart_as_admin,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Warden");
}
