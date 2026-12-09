Fewer false alarms, based on a first real-world scan.

## Downloads

| File | What it is |
| --- | --- |
| `Warden_*_x64-setup.exe` | Desktop app installer (recommended) |
| `Warden_*_x64_en-US.msi` | Desktop app, MSI installer |
| `warden-cli_*_x64.exe` | Command-line tool, no install needed |

The files aren't code-signed, so Windows SmartScreen will warn you. Click **More info**, then **Run anyway**.

## Changes

- Apps installed with Squirrel (GitHub Desktop, Proton Mail, Discord and others) are no longer reported as HijackLoader malware.
- A rule match on a file with a valid digital signature is now reported as Suspicious instead of Malware. Known-malware hash matches still count as Malware.
- The memory scan no longer reports writable and executable memory on its own. Electron apps, game launchers, .NET and Bun all use it normally. Programs hidden in memory are still reported.
- "Broken signature" is now only reported when a file was changed after signing or its certificate was revoked, and the finding says which.
- Python builds installed by uv are no longer flagged for running from AppData.
