//! `warden`: command-line interface for the Warden malware scanner.

use clap::{Parser, Subcommand};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
use warden_core::{
    quarantine, run_scan, updater, Engine, Finding, Phase, Progress, ScanKind, ScanObserver, ScanOptions, Severity,
};

#[derive(Parser)]
#[command(name = "warden", version, about = "Warden malware scanner")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan for malware.
    Scan {
        #[command(subcommand)]
        kind: ScanCmd,
        /// Skip the process memory scan.
        #[arg(long, global = true)]
        no_memory: bool,
        /// Quarantine Malware and PUP findings automatically.
        #[arg(long, global = true)]
        quarantine: bool,
        /// Print the report as JSON.
        #[arg(long, global = true)]
        json: bool,
        /// Number of worker threads (default: all cores).
        #[arg(long, global = true, default_value_t = 0)]
        threads: usize,
    },
    /// Download the latest threat data.
    Update,
    /// Install YARA rules from a local .yar file or zip.
    ImportRules { file: PathBuf },
    /// Add SHA-256 hashes from a local text file or zip.
    ImportHashes { file: PathBuf },
    /// Manage quarantined files.
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCmd,
    },
    /// Show threat data status.
    Status,
}

#[derive(Subcommand)]
enum ScanCmd {
    /// Common malware locations, running programs, startup entries, hosts file and memory.
    Quick,
    /// Everything on every fixed drive, plus all quick-scan checks.
    Full,
    /// Only the given files or folders.
    Custom {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
}

#[derive(Subcommand)]
enum QuarantineCmd {
    /// List quarantined items.
    List,
    /// Put an item back where it came from.
    Restore { id: String },
    /// Permanently delete an item.
    Delete { id: String },
}

struct Console {
    tty: bool,
    quiet: bool,
    last_len: Mutex<usize>,
}

impl Console {
    fn clear_line(&self) {
        if self.tty {
            let mut last = self.last_len.lock().unwrap();
            eprint!("\r{}\r", " ".repeat(*last));
            *last = 0;
        }
    }
}

impl ScanObserver for Console {
    fn progress(&self, p: &Progress) {
        if self.quiet || !self.tty {
            return;
        }
        let phase = match p.phase {
            Phase::Preparing => "Preparing",
            Phase::Memory => "Memory",
            Phase::Processes => "Processes",
            Phase::Startup => "Startup",
            Phase::Hosts => "Hosts file",
            Phase::Files => "Files",
            Phase::Done => return self.clear_line(),
        };
        let cur = p.current.as_deref().unwrap_or("");
        let cur: String = if cur.chars().count() > 60 {
            format!(
                "...{}",
                cur.chars()
                    .rev()
                    .take(57)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<String>()
            )
        } else {
            cur.to_string()
        };
        let line = format!("[{phase}] {} files, {} threats  {cur}", p.files_scanned, p.findings);
        let mut last = self.last_len.lock().unwrap();
        let pad = last.saturating_sub(line.chars().count());
        eprint!("\r{line}{}", " ".repeat(pad));
        let _ = std::io::stderr().flush();
        *last = line.chars().count();
    }

    fn finding(&self, f: &Finding) {
        if self.quiet {
            return;
        }
        self.clear_line();
        eprintln!("  ! {} {}", tag(f.severity), describe(f));
    }
}

fn tag(s: Severity) -> &'static str {
    match s {
        Severity::Malware => "[MALWARE]   ",
        Severity::Pup => "[PUP]       ",
        Severity::Suspicious => "[SUSPICIOUS]",
    }
}

fn describe(f: &Finding) -> String {
    let target = f
        .path
        .as_ref()
        .map(|p| p.display().to_string())
        .or_else(|| f.pid.map(|p| format!("PID {p}")))
        .unwrap_or_default();
    format!("{}  {}", f.name, target)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Command::Scan {
            kind,
            no_memory,
            quarantine: auto_q,
            json,
            threads,
        } => {
            let kind = match kind {
                ScanCmd::Quick => ScanKind::Quick,
                ScanCmd::Full => ScanKind::Full,
                ScanCmd::Custom { paths } => ScanKind::Custom { paths },
            };
            let engine = Engine::load();
            if !json {
                eprintln!(
                    "Warden: {} known-malware hashes, {} YARA rules loaded",
                    engine.hashes.len(),
                    engine.rules.count
                );
                if updater::UpdateState::load().is_stale() {
                    eprintln!("Threat data is out of date. Run `warden update` for the best protection.");
                }
            }
            let console = Console {
                tty: std::io::stderr().is_terminal(),
                quiet: json,
                last_len: Mutex::new(0),
            };
            let options = ScanOptions {
                memory: !no_memory,
                threads,
            };
            let cancel = AtomicBool::new(false);
            let report = run_scan(&engine, kind, &options, &console, &cancel);

            let mut actions = Vec::new();
            if auto_q {
                for f in report.findings.iter().filter(|f| f.severity.quarantine_by_default()) {
                    actions.push(quarantine::handle_finding(f));
                }
            }

            if json {
                let out = serde_json::json!({ "report": report, "actions": actions });
                println!("{}", serde_json::to_string_pretty(&out).unwrap());
            } else {
                let secs = (report.finished - report.started).num_milliseconds() as f64 / 1000.0;
                println!();
                println!(
                    "Scanned {} files ({:.1} MB) in {secs:.1}s. {} signed by trusted publishers had deep checks skipped.",
                    report.files_scanned,
                    report.bytes_scanned as f64 / 1_048_576.0,
                    report.skipped_signed
                );
                if report.findings.is_empty() {
                    println!("No threats found.");
                } else {
                    println!("{} threat(s) found:", report.findings.len());
                    for f in &report.findings {
                        println!("  {} {}", tag(f.severity), describe(f));
                        for d in &f.details {
                            println!("                 {d}");
                        }
                    }
                    if !auto_q && report.findings.iter().any(|f| f.severity.quarantine_by_default()) {
                        println!("Run again with --quarantine to quarantine Malware and PUP findings.");
                    }
                }
                for a in &actions {
                    println!("  {} {}", if a.ok { "done:" } else { "FAILED:" }, a.message);
                }
                for n in &report.notes {
                    println!("Note: {n}");
                }
                if report.cancelled {
                    println!("Scan was cancelled.");
                }
            }
            Ok(if report.findings.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Command::Update => {
            let state = updater::update(&|msg| eprintln!("{msg}"))?;
            println!(
                "{} hashes, {} rules ({} skipped as incompatible).",
                state.hash_count, state.rule_count, state.rules_skipped
            );
            for e in &state.errors {
                println!("Warning: {e}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::ImportRules { file } => {
            eprintln!("Compiling rules...");
            let s = updater::import_rules(&file)?;
            println!(
                "Installed {} rules ({} skipped as incompatible).",
                s.rule_count, s.rules_skipped
            );
            Ok(ExitCode::SUCCESS)
        }
        Command::ImportHashes { file } => {
            let s = updater::import_hashes(&file)?;
            println!("Hash database now holds {} hashes.", s.hash_count);
            Ok(ExitCode::SUCCESS)
        }
        Command::Quarantine { action } => {
            match action {
                QuarantineCmd::List => {
                    let items = quarantine::list();
                    if items.is_empty() {
                        println!("Quarantine is empty.");
                    }
                    for i in items {
                        println!(
                            "{}  {}  {}  {}",
                            i.id,
                            i.quarantined_at.format("%Y-%m-%d %H:%M"),
                            i.threat_name,
                            i.original_path.map(|p| p.display().to_string()).unwrap_or_default()
                        );
                    }
                }
                QuarantineCmd::Restore { id } => println!("Restored to {}", quarantine::restore(&id)?.display()),
                QuarantineCmd::Delete { id } => {
                    quarantine::delete(&id)?;
                    println!("Deleted.");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Status => {
            let s = updater::UpdateState::load();
            let engine = Engine::load();
            println!("Data folder:     {}", warden_core::paths::data_dir().display());
            println!(
                "Last update:     {}",
                s.last_update
                    .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                    .unwrap_or("never".into())
            );
            println!("Malware hashes:  {}", engine.hashes.len());
            println!("YARA rules:      {}", engine.rules.count);
            println!("Quarantined:     {}", quarantine::list().len());
            println!(
                "Administrator:   {}",
                if warden_core::is_elevated() { "yes" } else { "no" }
            );
            for e in &s.errors {
                println!("Last error:      {e}");
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
