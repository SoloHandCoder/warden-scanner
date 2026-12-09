First release of Warden, a malware scanner for Windows.

## Downloads

| File | What it is |
| --- | --- |
| `Warden_*_x64-setup.exe` | Desktop app installer (recommended) |
| `Warden_*_x64_en-US.msi` | Desktop app, MSI installer |
| `warden-cli_*_x64.exe` | Command-line tool, no install needed |

The files aren't code-signed, so Windows SmartScreen will warn you. Click **More info**, then **Run anyway**. Run Warden as administrator for full coverage.

## What's included

- Quick, full and custom scans
- Detection by known-malware hashes (MalwareBazaar), YARA-X rules (YARA-Forge) and heuristics
- Memory scan of running processes for injected code and process hollowing
- Startup checks: Run keys, services, scheduled tasks, Winlogon and IFEO, plus the hosts file
- Encrypted quarantine with restore and delete
- Automatic daily threat-data updates

## Known limitations

- This is a second-opinion scanner, not a replacement for Windows Defender or another real-time antivirus.
- MalwareBazaar may need a free Auth-Key from auth.abuse.ch; paste it in **Settings** if the hash update fails.
