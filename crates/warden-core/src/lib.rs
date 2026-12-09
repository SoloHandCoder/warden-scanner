//! Warden core: the scanning engine behind the Warden desktop app and CLI.
//!
//! ```no_run
//! use std::sync::atomic::AtomicBool;
//! use warden_core::{Engine, ScanKind, ScanOptions, NoObserver, run_scan};
//!
//! let engine = Engine::load();
//! let report = run_scan(&engine, ScanKind::Quick, &ScanOptions::default(), &NoObserver, &AtomicBool::new(false));
//! for f in &report.findings {
//!     println!("{:?} {} {:?}", f.severity, f.name, f.path);
//! }
//! ```

pub mod engine;
pub mod hashdb;
pub mod hashing;
pub mod heuristics;
pub mod hosts;
pub mod memory;
pub mod model;
pub mod obfuscate;
pub mod paths;
pub mod processes;
pub mod quarantine;
pub mod rules;
pub mod scan;
pub mod signature;
pub mod startup;
pub mod updater;
#[cfg(windows)]
pub mod winutil;

#[cfg(test)]
mod testutil;
#[cfg(all(test, windows))]
mod windows_tests;

pub use engine::Engine;
pub use model::*;
pub use scan::{run_scan, NoObserver, ScanObserver, ScanOptions};

/// True if the current process has administrator rights (always true off Windows).
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        winutil::is_elevated()
    }
    #[cfg(not(windows))]
    {
        true
    }
}
