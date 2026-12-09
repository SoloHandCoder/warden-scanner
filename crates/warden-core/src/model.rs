//! Shared data types: findings, scan options, progress and reports.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Looks odd but is not proven bad. Never quarantined automatically.
    Suspicious,
    /// Potentially unwanted program: adware, bundleware, hacking tools.
    Pup,
    /// Confirmed match against known malware (hash or high-confidence rule).
    Malware,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Malware => "Malware",
            Severity::Pup => "PUP",
            Severity::Suspicious => "Suspicious",
        }
    }

    /// Whether Warden recommends quarantining this finding by default.
    pub fn quarantine_by_default(self) -> bool {
        matches!(self, Severity::Malware | Severity::Pup)
    }
}

/// Where a finding came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Category {
    /// A file on disk.
    File,
    /// The executable behind a running process.
    Process,
    /// A region inside a running process's memory.
    Memory,
    /// A startup / persistence entry (Run key, service, task...).
    Startup,
    /// An entry in the Windows hosts file.
    Hosts,
}

/// How a threat was detected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Detection {
    /// SHA-256 matched the known-malware database.
    Hash,
    /// A YARA rule matched.
    Yara { rule: String },
    /// A heuristic check fired.
    Heuristic { check: String },
}

/// One thing Warden found.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub category: Category,
    /// Short name of the threat, e.g. `Trojan.Agent (hash)` or a YARA rule name.
    pub name: String,
    /// File the finding refers to (if any).
    pub path: Option<PathBuf>,
    /// Process id, for process and memory findings.
    pub pid: Option<u32>,
    /// Human-readable details, e.g. the startup entry or memory address.
    pub details: Vec<String>,
    pub detections: Vec<Detection>,
    pub sha256: Option<String>,
    /// For startup findings: the entry that launches the threat.
    pub startup: Option<crate::startup::StartupEntry>,
}

impl Finding {
    pub fn new(severity: Severity, category: Category, name: impl Into<String>) -> Self {
        Finding {
            id: uuid::Uuid::new_v4().to_string(),
            severity,
            category,
            name: name.into(),
            path: None,
            pid: None,
            details: Vec::new(),
            detections: Vec::new(),
            sha256: None,
            startup: None,
        }
    }
}

/// The type of scan to run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ScanKind {
    /// Common malware locations, running processes, startup entries, hosts file, memory.
    Quick,
    /// Every file on every fixed drive, plus everything the quick scan checks.
    Full,
    /// Only the given files or folders.
    Custom { paths: Vec<PathBuf> },
}

/// Which stage the scan is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Preparing,
    Memory,
    Processes,
    Startup,
    Hosts,
    Files,
    Done,
}

/// Progress update sent while a scan runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Progress {
    pub phase: Phase,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub findings: u64,
    /// The item currently being scanned (file path, process name...).
    pub current: Option<String>,
}

/// Final result of a scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub kind: ScanKind,
    pub started: DateTime<Utc>,
    pub finished: DateTime<Utc>,
    pub cancelled: bool,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub skipped_signed: u64,
    pub errors: u64,
    pub findings: Vec<Finding>,
    /// Notes for the user, e.g. "Run as administrator to scan memory of all processes".
    pub notes: Vec<String>,
}
