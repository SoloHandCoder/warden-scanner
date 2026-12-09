<p align="center">
  <img src="app/ui/assets/logo.svg" width="96" alt="Warden logo" />
</p>

<h1 align="center">Warden</h1>

<p align="center">
  A malware scanner for Windows, written in Rust.<br />
  Scans files, running programs, startup entries and memory, and quarantines what it finds.
</p>

<p align="center">
  <a href="https://github.com/SoloHandCoder/warden-scanner/releases/latest"><img src="https://img.shields.io/github/v/release/SoloHandCoder/warden-scanner" alt="Latest release" /></a>
  <a href="https://github.com/SoloHandCoder/warden-scanner/actions/workflows/ci.yml"><img src="https://github.com/SoloHandCoder/warden-scanner/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
</p>

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="Warden dashboard" width="820" />
</p>

## Screenshots

| Scan in progress | Scan results |
| --- | --- |
| ![Scan in progress](docs/screenshots/scanning.png) | ![Scan results](docs/screenshots/results.png) |
| **Quarantine** | **Settings** |
| ![Quarantine](docs/screenshots/quarantine.png) | ![Settings](docs/screenshots/settings.png) |

<sub>The screenshots show the real interface with sample data.</sub>

## Features

**Scan types**

- **Quick scan** checks the places malware usually lands: Downloads, Desktop, Temp, AppData, ProgramData and the Startup folders. It also checks running programs, startup entries, memory and the hosts file.
- **Full scan** checks every program, script and document on every fixed drive, plus everything in the quick scan.
- **Custom scan** checks only the files or folders you choose.

**Detection**

- **Known malware:** SHA-256 fingerprints matched against [MalwareBazaar](https://bazaar.abuse.ch/)'s database.
- **YARA rules:** around 5,000 rules from [YARA-Forge](https://yarahq.github.io/), run with [YARA-X](https://github.com/VirusTotal/yara-x), plus Warden's own built-in rules.
- **Heuristics:**
  - fake extensions such as `invoice.pdf.exe`, and the hidden character that reverses file names
  - packed or encrypted programs (UPX, Themida, VMProtect and others, or high-entropy code)
  - Office documents with macros that run automatically when opened
  - scripts and commands that download and run code, turn off Defender or delete backups
  - unsigned programs that run from Temp or AppData
- **Startup entries:**
  - registry Run and RunOnce keys
  - services
  - scheduled tasks
  - Winlogon `Shell`/`Userinit` hijacks
  - Image File Execution Options debugger hijacks
  - `AppInit_DLLs`
- **Memory:**
  - executable code that isn't backed by any file (injected code)
  - whole programs hidden in memory
  - hollowed processes, where the program in memory no longer matches its file on disk
- **Hosts file:** banking, update and security sites that have been redirected or blocked.
- **Code signing:** programs signed by trusted publishers (Microsoft, Google, Mozilla and others) skip the slow checks. That makes scans faster and cuts false alarms. Signed programs are still hash-checked.

**Handling threats**

- **Severity levels:** **Malware**, **PUP** (potentially unwanted programs, such as adware and hacking tools) and **Suspicious**. Only Malware and PUP findings are pre-selected for quarantine.
- **Quarantine:** Warden ends the program if it's running, removes its startup entry and encrypts the file so it can't run. You can restore or permanently delete anything in quarantine later.
- **Daily updates:** threat data is downloaded automatically once a day.

## Install

1. Go to the [latest release](https://github.com/SoloHandCoder/warden-scanner/releases/latest).
2. Under **Assets**, download `Warden_<version>_x64-setup.exe` (recommended) or the `.msi` installer.
3. Run it. The installers aren't code-signed yet, so Windows SmartScreen will warn you. Click **More info**, then **Run anyway**.

The command-line tool is attached to each release as `warden-cli_<version>_x64.exe`. Builds of the latest `main` are also available from the [Actions page](https://github.com/SoloHandCoder/warden-scanner/actions/workflows/ci.yml) (sign in to GitHub, open a successful run, and download `warden-windows-installers`).

Run Warden **as administrator** for full coverage. Without administrator rights it can't read the memory of every process or every scheduled task, and the app shows a button to restart with the right permissions.

On first launch Warden downloads its threat data automatically. You can also update it any time from **Settings → Update now**.

> [!NOTE]
> MalwareBazaar may require a free **Auth-Key** for downloads. If the hash update fails, get one at [auth.abuse.ch](https://auth.abuse.ch/) and paste it into **Settings**.

## Command line

The `warden` CLI uses the same engine as the app:

```
warden scan quick                  # quick scan
warden scan full                   # full scan
warden scan custom D:\ E:\Downloads
warden scan quick --quarantine     # also quarantine Malware and PUP findings
warden scan quick --json           # machine-readable report
warden update                      # download the latest threat data
warden quarantine list
warden quarantine restore <id>
warden quarantine delete <id>
warden import-rules my-rules.yar   # use your own YARA rules (or a .zip of them)
warden import-hashes hashes.txt    # add your own SHA-256 list
warden status
```

The exit code is `0` when nothing is found, `1` when threats are found and `2` on errors.

## Build from source

You need:
- [Rust](https://rustup.rs/), stable
- the WebView2 runtime, which is preinstalled on Windows 10 and 11

```powershell
git clone https://github.com/SoloHandCoder/warden-scanner
cd warden-scanner

# Command-line tool
cargo build --release -p warden-cli          # target\release\warden.exe

# Desktop app (development)
cargo run -p warden-app

# Desktop app installers
cargo install tauri-cli --version "^2" --locked
cd app\src-tauri
cargo tauri build                            # target\release\bundle\
```

Run the tests with `cargo test --workspace`. On Windows, extra tests exercise the real Windows APIs: code signatures, startup entries, drives and memory.

## Releasing

Releases are published automatically. To release a new version:

1. Raise the version in `Cargo.toml` (`[workspace.package]`), in both `warden-core` dependency lines, and in `app/src-tauri/tauri.conf.json`.
2. Describe the changes in `.github/release-notes.md`.
3. Push to `main`.

When the build passes, CI creates the `v<version>` tag and the GitHub Release and attaches the installers and the CLI. A push that doesn't change the version doesn't publish anything.

## How it works

```
crates/warden-core   Scanning engine (library)
  engine.rs          Per-file checks: hash, signature, YARA, heuristics
  scan.rs            Runs a scan: memory, processes, startup, hosts, files
  heuristics.rs      Suspicious-file checks, macro extraction, command patterns
  startup.rs         Run keys, services, scheduled tasks, Winlogon, IFEO
  memory.rs          Injected code and process hollowing detection
  signature.rs       Authenticode checks (embedded and catalog signatures)
  quarantine.rs      Encrypted quarantine, restore and delete
  updater.rs         Daily MalwareBazaar and YARA-Forge downloads
crates/warden-cli    The `warden` command-line tool
app/                 Tauri 2 desktop app (Rust backend + HTML/CSS/JS UI)
```

**Staying off Windows Defender's radar:** rule files and hash lists describe malware, so antivirus products can flag the files that store them. Warden never keeps them on disk as plain text. Downloaded data is compressed and encoded, the built-in rules are encoded at build time, and everything is decoded only in memory.

Warden's data lives in `%LOCALAPPDATA%\Warden`.

## Limitations

Warden is a second-opinion scanner, not a replacement for a full antivirus product. Keep Windows Defender turned on.

- **No kernel driver.** Warden can't see rootkits that hide inside the Windows kernel, and it can't stop ransomware as it happens.
- **Detection relies on public threat data.** That data is good, but smaller than what commercial vendors collect.
- **Some processes are off-limits.** Windows-protected processes, such as LSASS with credential protection and other security products, can't be read.
- **Not scanned yet:** archives, other than Office documents, and files larger than 100 MB.

## Roadmap

These items were planned for a later version:

- real-time folder monitoring
- a full memory scan option (version 1 checks only suspicious memory regions)
- browser extension checks
- a right-click **Scan with Warden** option in File Explorer
- vulnerable driver detection (LOLDrivers)
- checks on the command lines of running processes
- a Windows security health check (Defender, firewall, UAC, updates, RDP)
- exclusions
- ransomware decoy files
- alerts when startup entries change
- checks for network connections to known malware servers
- an optional VirusTotal lookup
- a system tray icon and scheduled scans

## Credits

- [MalwareBazaar](https://bazaar.abuse.ch/) by abuse.ch for malware hashes
- [YARA-Forge](https://github.com/YARAHQ/yara-forge) for curated YARA rule packages. The individual rules come from many authors, and their licenses are listed inside the package.
- [YARA-X](https://github.com/VirusTotal/yara-x) by VirusTotal
- [Tauri](https://tauri.app/)
