# Clovaya

### The review-first Windows cleaner built in Rust — see every byte before it deletes it.

**A local-first, CCleaner-class cleanup & maintenance suite for Windows 10/11.**  
Scan → inspect → exclude → confirm → clean. Every finding shows its rule, location, size, risk, and reason. Every destructive action is confirmed. Cleaned files can be restored from quarantine.


<img width="1914" height="1030" alt="image" src="https://github.com/user-attachments/assets/78d8ce44-6d9b-4e92-b72b-973086c45471" />



<p>
  <img alt="Rust" src="https://img.shields.io/badge/Rust-2024-orange?logo=rust&logoColor=white" />
  <img alt="Tauri" src="https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri&logoColor=white" />
  <img alt="React" src="https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black" />
  <img alt="Windows" src="https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows&logoColor=white" />
  <img alt="License" src="https://img.shields.io/badge/License-MIT-2ea44f" />
  <img alt="Privacy" src="https://img.shields.io/badge/Telemetry-none-6b7280" />
  <img alt="Local-first" src="https://img.shields.io/badge/Backend-none-6b7280" />
</p>

<p>
  <a href="#-what-makes-clovaya-different">Why Clovaya</a> •
  <a href="#-feature-showcase">Features</a> •
  <a href="#-quick-start">Quick Start</a> •
  <a href="#-cli--automation">CLI</a> •
  <a href="#-safety--trust">Safety</a> •
  <a href="#-project-layout">Project Layout</a> •
  <a href="#-license">License</a>
</p>

> **No telemetry. No account. No ads. No upsell. No Clovaya backend. No invented “PC health” score.**  
> If Clovaya saves you space — or saves you from deleting the wrong thing — a ⭐ helps more Windows users find a cleaner that respects their machine.

---

## ✨ What makes Clovaya different

| | |
|---|---|
| 🔎 **Review is the product** | There is no “optimize everything” button that bypasses evidence. You see the rule, path, size, risk, and reason before anything is touched. |
| 🦀 **Native Rust engine** | One memory-safe core (`clovaya-core`) powers the desktop app, CLI, and PowerShell module. Filesystem, registry, process, and update operations stay in Rust. |
| ↩️ **Recoverable by default** | Cleaned files go to Quarantine, registry fixes write `.reg` backups, hosts/proxy edits back up first, and advanced cleans can create a System Restore point. |
| 🔒 **Local by design** | Scanning, cleaning, registry maintenance, tools, and reporting work offline. Network access happens only for user-initiated update/catalogue actions. |
| 🧭 **Honest about limits** | The security review states what it does *not* check. Updaters report missing dependencies instead of inventing results. Optional/hidden driver offers are clearly labeled. |
| 🛡️ **Careful under the hood** | Hard safety denylist, reparse-point avoidance, locked-file reporting, bounded scans, cancellation, per-item progress, and a complete service log. |

---

## 🧰 Feature showcase

### Cleanup, review & recovery

| Capability | What it does |
|---|---|
| **Health Check** | Read-only overview with privacy, space, and advanced groups. Shows provenance (rules evaluated, read time, excluded paths), safety interlocks, and per-clean results; every candidate opens in the review drawer first. |
| **Custom Clean** | Pick exactly which categories to scan; search sections; `Recommended`, `All safe`, `All`, and `None` shortcuts; risk badges and per-section warnings. Driven by Clovaya’s clean-room INI-compatible rule format, with custom rule packs and user-supplied `winapp2.ini` loaded from the local Rules folder. |
| **Review drawer** | Shows rule, path/location, size, item count, risk, and “why safe” notes before anything is touched. Supports search, group filter, select shown/none, per-item exclusion, dry-run preview, confirmation, live progress, cancellation, and per-item results that distinguish removed, skipped, failed, and locked. |
| **Registry Review** | Fourteen read-only correctness scanners: application paths, shared DLLs, open-with entries, file extensions, font references, help files, MUI cache, sound events, ActiveX registrations, COM interfaces, service image paths, installer folders, uninstall locations, and startup commands. Issues are graded and reviewed; every fix writes a `.reg` backup first. |
| **Browser cleaning** | Chromium-family profiles (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX, Arc, and secure-browser forks) and Firefox-family profiles (Firefox, Thunderbird, LibreWolf, Waterfox, Zen), plus Internet Explorer. Covers cache, cookies, history, downloads, forms, sessions, recently typed URLs, website icons, Internet cookies, and SQLite database compaction, with an explicit kept-cookie allowlist. |
| **Quarantine & undo** | Files removed by a reviewed clean are moved into timestamped quarantine batches and can be restored from the Quarantine tool. Batches expire after 7 days and can be purged manually or automatically. Secure-wiped files are intentionally not quarantined. |
| **Secure deletion & drive wiping** | Optional secure file deletion with Simple (1 pass), Advanced (3), Complex (7), or Very complex (35) overwrite modes. The Drive Wiper overwrites free space on a chosen drive with 1/3/7 passes, a write cap, live progress, and cancellation. |
| **Safety rails** | Reparse points, junctions, symlinks, and mount points are never followed; a hard denylist protects Windows system folders and critical files; locked files are skipped and reported; a scan is never permission to delete — the reviewed set stays bound to its scan; elevation is requested per operation. |

### The full tool suite (23 tools)

| Tool | Capabilities |
|---|---|
| **Uninstaller** | Search, sort, and filter installed programs by publisher, path, orphan status, or older installs. Launch the vendor uninstaller (quiet when offered), batch-uninstall selected programs, scan for leftover folders/shortcuts, remove an orphaned uninstall listing, or force-uninstall with an explicit warning. |
| **Startup** | Review everything that starts with Windows, search and toggle entries on/off, or remove them with confirmation. Windows, security, and Clovaya startup entries are protected from changes. |
| **Disk Analyzer** | Read-only folder analysis: space by top-level folder, space by file type, and the largest files, with counts and truncation/error reporting. |
| **Duplicate Finder** | Finds identical files using size grouping → prefix hash → full BLAKE3 hash. Shows groups with wasted space, lets you pick which copy to keep, and deletes checked copies only after confirmation. |
| **Browser Plugins** | Read-only inventory of installed browser extensions and plugins with browser, profile, version, status, publisher, and location. Clovaya does not disable or delete extensions. |
| **Restore Points** | Lists existing Windows System Restore points, creates a named restore point, and deletes a selected point — read-only until you confirm. |
| **Drive Wiper** | Free-space overwrite on a selected drive with pass count, write cap, admin check, acknowledgement gate, live byte/pass progress, and cancellation. |
| **Software Updater** | Updates installed applications through the local `winget` package manager and offers Windows Update Agent software updates. Per-item progress, failures, and restart status are reported. |
| **Driver Updater** | Asks the Windows Update Agent for signed driver packages, including **Optional** and previously **Hidden** offers Windows normally leaves under optional updates. Read-only `pnputil /enum-drivers` inventory; opt-in, read-only LOLDrivers SHA-256 known-vulnerable driver check. No third-party installable-driver catalogue and no Clovaya backend. See [Driver updater details](#-driver-updater-details). |
| **Monitor** | Read-only background checks while Clovaya is open: browser/session traces and system leftovers on a chosen interval, plus watch-folder thresholds. Reports potential findings through the app and tray; it never deletes or changes anything. |
| **Cloud Cleaner** | Scans local cache folders for **OneDrive** and **Google Drive**, lists detected providers and cache areas, and removes only local cache copies after confirmation. Cloud-stored files and your sign-in are untouched. |
| **Process Manager** | Search running processes, inspect PID, memory, state, and memory-pressure estimate, see why protected processes cannot be suspended, and suspend/resume with confirmation. Tracks everything it suspends, offers Resume all, and resumes tracked processes on normal exit. |
| **Large Files** | Scans chosen roots for files above a minimum size and optional age threshold, returns the largest matches, and lets you delete checked files with a permanent-delete confirmation. |
| **Empty Folders** | Finds empty directories under chosen roots, optionally keeps hidden folders, and removes only explicitly selected empty folders. |
| **Portable Apps** | Detects executables in non-system folders that have no uninstaller entry. Informational only — nothing is removed. |
| **Maintenance** | Clean the Windows Update download cache, run DISM component-store (WinSxS) cleanup with live progress, cancellation, and optional ResetBase, check/rebuild the Windows Search index, and find/remove broken shortcuts. |
| **System Managers** | Read-only context-menu inventory, service start-type control (Automatic or Disabled — services are never deleted), and scheduled-task enable/disable — each change confirmed and elevated where required. |
| **Quarantine** | Lists batches with file counts and sizes; restore a batch to its original locations, purge a batch, or purge everything older than 7 days. |
| **System Health** | Read-only SMART/disk-health advisor, battery health report, minidump bug-check reader, hosts-file viewer/editor with backup-first save, startup-impact event log reader, and user-chosen diagnostics `.zip` export. Explicit repair actions: DNS flush, MUI cache clear, and common file-association reset with backup. |
| **Privacy** | Lists Windows privacy traces (recent documents, automatic/custom jump lists, Timeline/Activities, location history, Windows Search index, and thumbnail cache), shows every reachable browser profile, and imports/exports the kept-cookie allowlist as JSON. |
| **Security Scan** | Read-only indicator review across Defender status, startup/persistence, running processes, network activity, traffic redirection, and dropped files. Findings carry evidence and confidence; actions are confirmed, backed up where possible, and bulk-applicable; shared operations run once. See [Security scan details](#-security-scan-details). |
| **Scan History** | Keeps the newest 100 completed scan reports locally. View a report’s sections and totals, compare it with the previous report, export findings to CSV at a location you choose, or delete a saved report. |
| **Rule Authoring** | Paste an INI rule pack, validate it with the Rust parser, preview a dry run, then save the validated pack into the local Rules folder. Packs are loaded at startup and listed in Options → Rules. |

### Automation, updaters & power-user workflows

- **Software Updater** — local `winget` package updates plus Windows Update Agent software packages.
- **Driver Updater** — WUA driver offers (including optional and hidden ones), read-only `pnputil` inventory, and an explicit, cached LOLDrivers check. `pnputil /add-driver` and Clovaya-hosted driver catalogues are never used.
- **Windows Update & WinSxS maintenance** — purge the update download cache or run DISM component cleanup with progress, cancel, and optional ResetBase.
- **Task Scheduler automation** — create a `\Clovaya\ClovayaClean` Windows task with three routines: Safe defaults (`/AUTO`), Saved custom selection (`/AUTOSC`), or Compact browsers only. Daily, weekly, monthly, or at sign-in, with start time; enable/disable, run now, delete. The UI clearly warns that a scheduled clean has no per-item review step.
- **Monitor & watch folders** — local read-only checks at 15 minutes, 30 minutes, hourly, every 4 hours, or daily; watch-folder thresholds raise an alert but never auto-delete.
- **Boot-time quick check** — opt-in, read-only startup-impact summary shown as a toast once per launch; never deletes.
- **Headless CLI** — `clovaya-cli` shares the exact same engine and safety checks.
- **PowerShell module** — `cli/Clovaya.psm1` exposes `Invoke-Clovaya`, `Get-ClovayaScan`, `Invoke-ClovayaClean`, and `Get-ClovayaRegistryScan`.
- **Portable mode** — place an empty `portable.flag` beside `Clovaya.exe`; all data moves to `<exe-dir>\data\`.

### Interface & accessibility

- **Service Manual UI** — calm, paper-like light theme plus a **Night manual** dark theme; dense but readable tables, risk badges, safety notes, and provenance panels.
- **Keyboard-complete** — visible focus states, semantic controls, ARIA labels, screen-reader text, no colour-only status, skip link, and confirmation dialogs that never rely on timing.
- **Display flexibility** — interface scale control (webview zoom) for high-DPI and narrow windows.
- **Offline Help manual** — built-in quick start, safety, and data-location guide with English, German, Spanish, and French bundles.
- **Service log & exports** — searchable/filterable per-action service log; user-chosen CSV scan export and diagnostics `.zip` bundle; nothing is uploaded.
- **Options** — start with Windows, tray behaviour, start screen, interface scale, language, secure deletion mode, restore points, clean logging, quarantine toggle, dry-run-by-default, boot check, monitoring, watch folders, scheduled cleaning, file/folder exclusions, kept-cookie allowlist, and rule-set summary.

---

## 🚀 Quick start

### Prerequisites

Install these once before the first build:

| Requirement | Why | Install |
|---|---|---|
| **Rust (stable, MSVC toolchain)** | Compiles the Tauri app, core engine, and CLI | <https://rustup.rs> — accept the default **MSVC** toolchain |
| **Visual Studio C++ Build Tools** | Rust's MSVC toolchain needs `link.exe` | Install “Desktop development with C++” via [Visual Studio Build Tools](https://visualstudio.microsoft.com/downloads/#build-tools-for-visual-studio-2022) |
| **Node.js 20.19+ (LTS recommended)** | Runs Vite, TypeScript, and the Tauri CLI | <https://nodejs.org> (npm included) |
| **WebView2 Runtime** | The UI renders inside it | Preinstalled on Windows 11 / current Windows 10; if missing, install the [Evergreen Bootstrapper](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) |

Verify your setup:

```powershell
rustc --version
cargo --version
node --version   # v20.19+
npm --version
```

### Install dependencies

```powershell
npm install
```

### Run in development

```powershell
npm run tauri dev
```

- The **first** run compiles the Rust workspace and takes several minutes; later runs are much faster.
- Vite serves the frontend at `http://127.0.0.1:1420` (strict port) and the desktop window opens when ready.
- Edits under `src/` hot-reload the UI. Edits under `src-tauri/` or `crates/` rebuild and relaunch automatically.
- Stop with `Ctrl+C`.

Useful dev commands:

```powershell
npm run check                 # TypeScript type-check only
npm run build                 # Build frontend to dist/ only
npm run preview               # Preview built frontend in browser (UI shell only)

cargo test -p clovaya-core    # Run core engine tests
cargo fmt --all -- --check    # Verify formatting
cargo run -p clovaya-cli -- --help
```

> `npm run dev` starts Vite only (no Tauri backend) — useful for pure UI work, but backend calls will fail.

---

## 🖥️ CLI & automation

`clovaya-cli` uses the **same rule engine and safety checks** as the desktop app. Destructive operations require `--yes` unless `--dry-run` is set.

```powershell
cargo run -p clovaya-cli -- --analyze               # Analyze only, print summary
cargo run -p clovaya-cli -- --analyze --json        # Full JSON report
cargo run -p clovaya-cli -- --scanreg               # Registry scan, no fixes
cargo run -p clovaya-cli -- --clean --dry-run       # Show what clean would remove
cargo run -p clovaya-cli -- --clean --yes           # Clean saved selection
cargo run -p clovaya-cli -- --delete <path> --yes --method 2
```

Windows-style tokens are also accepted for Task Scheduler parity:

`/AUTO`, `/AUTOSC`, `/AUTOS`, `/AUTOJL`, `/ANALYZE`, `/SCANREG`, `/DELETE <path>`, `/METHOD <n>`, `/SYSRESTORE`, `/CCINFO`

### PowerShell module

Import `cli\Clovaya.psm1` and use:

- `Invoke-Clovaya`
- `Get-ClovayaScan`
- `Invoke-ClovayaClean`
- `Get-ClovayaRegistryScan`

### Exit codes

| Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Partial failure |
| `2` | Usage error |
| `3` | Needs elevation |
| `4` | Cancelled |

---

## 📦 Build production app & installers

```powershell
npm run tauri build
```

This runs the full chain:

1. `npm run build` — bundles the React frontend into `dist/`
2. `cargo build --release` — compiles `Clovaya.exe` (LTO, size-optimized, stripped)
3. Bundles installers from `src-tauri/tauri.conf.json` (`"targets": ["nsis", "msi"]`)

### Outputs

| Artifact | Path |
|---|---|
| Portable executable | `src-tauri\target\release\Clovaya.exe` |
| **NSIS setup installer (recommended)** | `src-tauri\target\release\bundle\nsis\Clovaya_1.0.0_x64-setup.exe` |
| MSI installer | `src-tauri\target\release\bundle\msi\Clovaya_1.0.0_x64_en-US.msi` |

Build one format only:

```powershell
npm run tauri build -- --bundles nsis
npm run tauri build -- --bundles msi
```

### Installer behavior

- **NSIS setup** installs **per-user** (`currentUser`) — no admin prompt to install. It writes to the user's local programs folder and adds an uninstaller entry. In-app operations that need elevation request it only when they run.
- **MSI** installs per-machine and will prompt for elevation.
- Unsigned builds may trigger Windows SmartScreen. Sign before distribution, or use *Properties → Unblock* for local testing.

### Version bump checklist

Update `version` in **both**:
- `package.json`
- `src-tauri/tauri.conf.json`

(Installer filenames follow the configured version.)

---

## 🔐 Safety & trust

Clovaya is designed around a simple rule: **a scan is not permission to delete**.

- **Review before action.** Findings are evidence; only the reviewed selection can be cleaned.
- **Hard safety denylist.** Windows system folders and critical files are protected.
- **Reparse-point safe.** Junctions, symlinks, and mount points are never followed during recursive deletion.
- **Recoverability.** Quarantine for cleaned files; `.reg`/hosts/proxy backups before risky edits; optional restore point before advanced cleans.
- **Transparent results.** Per-item outcomes distinguish removed, skipped, failed, locked, and excluded.
- **No fake confidence.** No invented performance numbers, no fake urgency, no dark-pattern consent.
- **Local-first.** No telemetry, no Clovaya account, no background uploads.

### Honest boundaries

- Clovaya is **not** an antivirus. Security Scan is a read-only indicator review (no signatures, no real-time protection, no packet inspection, no threat intel, no firmware/memory scanning).
- Defender detections open Windows Security for review; Clovaya does not remove threats itself.
- Driver *updates* come only from Windows Update Agent. There is no free, legally redistributable third-party catalogue of installable drivers configured.
- LOLDrivers is a read-only known-vulnerable **detection** feed (SHA-256 matching), not an update source.

---

## 🗂️ Where Clovaya stores its data

| Location | Contents |
|---|---|
| `%LOCALAPPDATA%\Clovaya\` | Scan state, service log (`logs\`), scan history (`scans\`), `.reg`/hosts/proxy backups (`Backup\`), custom rule packs (`Rules\`), quarantine batches (`Quarantine\`), downloaded driver catalogue (`Catalogue\`), last security review (`security_last.json`) |
| `%APPDATA%\Clovaya\` | User configuration |

**Portable mode:** place an empty `portable.flag` next to `Clovaya.exe`.  
Clovaya will store all data under `<exe-dir>\data\` so the install can be copied or removed as one folder.

---

## 🧱 Project layout

```text
.
├── src/                    # React/TypeScript frontend (Service Manual UI)
│   └── views/tools/        # Tool panels (23 tools)
├── src-tauri/              # Tauri shell: window, tray, IPC commands, bundling
├── crates/
│   └── clovaya-core/       # Scanning, cleaning, rules, registry, security, drivers, tools engine
├── cli/                    # Headless clovaya-cli binary + Clovaya.psm1 PowerShell module
├── dist/                   # Built frontend (generated)
├── DESIGN.md               # Design-system reference
├── PRODUCT.md              # Product requirements & principles
├── CCLEANER_REPLICATION_SPEC.md  # Behavioural reference spec
└── LICENSE
```

**At a glance:** Tauri 2 (Rust) + React/TypeScript + WebView2. Windows-only (Windows 10/11, x64).

---

## 🕵️ Security scan details

*Tools → Security scan.* Clovaya can run a **read-only security review** of this PC. It looks for signs that something is running, persisting, or redirecting traffic in a way that deserves a human look, then shows what it found and what it can safely undo.

### What it checks

| Area | What is read |
|---|---|
| **Microsoft Defender** | Real-time protection, tamper protection, signature age, scan ages, and recent detections |
| **Persistence** | `Run`/`RunOnce` registry values, Startup folders, Winlogon `Shell`/`Userinit`, Image File Execution Options debuggers, `AppInit_DLLs`, `BootExecute`, LSA packages, scheduled tasks, services, and WMI event consumers |
| **Processes** | Programs running from a folder any user can write to, and command lines matching known malware or defence-evasion shapes (encoded PowerShell, `certutil -urlcache`, `regsvr32 /i:http`, shadow-copy deletion, AV tampering, and more) |
| **Network** | Connections from those programs to public addresses and listeners on ports commonly used by remote-access tools |
| **Traffic redirection** | User and machine proxy settings, automatic proxy (PAC) scripts, and hosts-file entries that point names elsewhere |
| **Files** | Disguised (`invoice.pdf.exe`) or hidden executables dropped into temp, downloads, and public folders |

**What it is not.** Clovaya has no virus signature database, so it does not detect malware by name; it reports *indicators*, each with evidence, confidence, and a plain explanation. There is no real-time protection, no packet capture or content inspection, no DNS history or threat-intelligence lookups, and no boot sector, firmware, or memory scanning. The tool shows this list in the interface after every run, so limits are never hidden.

### Actions available

Every action asks for confirmation first:

| Action | What it does | Reversible |
|---|---|---|
| **Quarantine file** | Moves the file into Clovaya's quarantine folder | Yes — restore from Quarantine |
| **Remove startup entry** | Backs the registry value up, then deletes it | Yes — backup in `%LOCALAPPDATA%\Clovaya\Backup` |
| **Delete scheduled task** | Removes the task from Task Scheduler | No — Clovaya keeps no copy |
| **Reset proxy settings** | Backs the values up, then turns the proxy off | Yes — backup folder |
| **Reset hosts file** | Backs the file up, then writes a localhost-only hosts file | Yes — backup folder |
| **End process** | Closes the program | No — unsaved work is lost |
| **Open Windows Security** | Opens Microsoft's own antivirus | n/a |
| **Run a Defender quick scan** | Starts Microsoft's own scan | n/a |

Some actions (machine-wide registry entries, hosts file, task deletion) need administrator rights; Clovaya reports refusals instead of pretending to succeed.

Findings with an action can be ticked individually or via *Select all actionable*. Findings marked *Investigate manually* stay disabled. When several selected findings share one operation (e.g. multiple Defender detections that open Windows Security, proxy and PAC findings that reset the proxy, or a process and its connection), Clovaya runs that operation once and reports it against all affected findings.

**Everything stays local.** No network requests, no uploads. The last result is saved in `%LOCALAPPDATA%\Clovaya\security_last.json` so the sidebar keeps showing unresolved high/critical indicators until cleared or re-run.

---

## 🚗 Driver updater details

The Driver Updater asks the Windows Update Agent for driver-class packages (`Type='Driver'`) and installs only what you tick. Two details are deliberate:

- **Optional and hidden offers are included.** Windows usually hides driver offers under *Settings → Windows Update → Advanced options → Optional updates*, and remembers anything previously hidden. Clovaya queries every uninstalled driver offer and labels `Optional` (`BrowseOnly`) and `Hidden` (`IsHidden`) rows instead of filtering them out.
- **Nothing outside Windows Update is offered as an installable update.** There is no free, legally redistributable catalogue of installable drivers, so no third-party update catalogue is configured (the provider is pluggable in code). `pnputil /enum-drivers` is used read-only for inventory; `pnputil /add-driver` is never used.

### Known-vulnerable driver check

[LOLDrivers](https://www.loldrivers.io/) (Apache-2.0) is a free, machine-readable feed of drivers published as **vulnerable or malicious**, with SHA-256 hashes of every known sample.

*Tools → Driver updater → Known-vulnerable drivers* downloads that feed, hashes every `.sys` file in `%SystemRoot%\System32\drivers`, and compares hashes:

- **Exact match:** SHA-256 is in the catalogue — not a guess from filename, publisher, or version.
- **Read-only:** Clovaya never deletes, replaces, or blocks a driver. Each row links to the catalogue entry; change drivers via Device Manager or Windows Update.
- **Bounded scope:** only one folder is searched, and the report lists the folders read.
- **Explicit download:** cached in `%LOCALAPPDATA%\Clovaya\Catalogue\`. Nothing is fetched at startup or re-uploaded. A new copy is only put in place after successful download and parse.
- **Bounded clean result:** “No matches” means none of the hashed files are in that catalogue — not that every driver is current.

Unreadable files are counted and listed rather than silently skipped.

---

## 🧯 Troubleshooting

- **`Port 1420 is already in use` but nothing seems to be listening** — another dev server (or a previous `tauri dev`) is still running; close it or end stray `node`/`Clovaya` processes, then retry. If no process is listed, Windows may still hold short-lived `TIME_WAIT`/`FIN_WAIT` sockets on 1420 from a session you just killed (Vite binds the port exclusively). Wait ~30–60 s, or check with `netstat -ano | findstr :1420`.
- **Dev start prints `Re-optimizing dependencies because vite config has changed`** — Vite rebuilds its dependency cache once after `vite.config.ts`, a dependency version, or the cache changes. The project pins the optimizer to an explicit dependency list (`optimizeDeps.include` + `noDiscovery: true`), so it bundles only seven declared entries in about a second; later starts with unchanged config skip it entirely.
- **Adding a new third-party dependency** — add it to `optimizeDeps.include` in `vite.config.ts` (e.g. `"some-lib"` or `"some-lib/subpath"`). With `noDiscovery: true` Vite never crawls `node_modules` for undeclared imports; forgetting the entry means unbundled serving (works, but can be slow on first load).
- **Blank/white window for up to two minutes on older builds** — Vite's old dependency optimizer crawled all of `node_modules` before releasing module requests (80–100 s on a SATA disk with Defender real-time scanning). Fixed by the explicit optimizer above and by `index.html` painting a paper-colored "Starting Clovaya…" plate on first paint. For the fastest cold starts, keep the project on an SSD or add a Defender exclusion for the project folder.
- **`Blocking waiting for file lock on build directory`** — another Cargo process (`rust-analyzer` or a previous `tauri dev` shutting down) holds `target/`. Cargo waits and proceeds automatically; if it never resolves, close other terminals/builds and retry.
- **Dev session ends after *Restart as administrator* with `Failed to unregister class Chrome_WidgetWin_0. Error = 1412`** — by design: the elevated copy relaunches Clovaya and this instance exits. The WebView2 teardown line is harmless noise, not a crash. Run `npm run tauri dev` again after closing the elevated window.
- **`EBUSY: resource busy or locked` while running dev** — Vite's watcher now ignores `target/**` (Tauri's watcher handles Rust changes), so this should no longer appear. If it does, another tool is locking a file; the app still launches.
- **Rust link errors (`cannot find link.exe`)** — install Visual Studio C++ Build Tools with the "Desktop development with C++" workload, then rerun.
- **Blank window** — WebView2 runtime is missing; install the [Evergreen Bootstrapper](https://developer.microsoft.com/en-us/microsoft-edge/webview2/).
- **Builds fail only in `tauri build`** — run `npm run check` and `cargo check --workspace` first to surface the underlying error.
- **`STATUS_CONTROL_C_EXIT` (`0xc000013a`) when switching desktops / closing the terminal** — a console control event reaching the dev process, not an app crash. In dev mode the app's lifetime is tied to the launching terminal; minimize it rather than closing. For normal use, run `npm run tauri build` and launch the installed `Clovaya.exe`, which runs fully detached.

---

## 📄 License

MIT — see [LICENSE](LICENSE).

## Note on reference binaries

`CCleaner64.exe` and `CCleanerDU.dll` are reverse-engineering reference artifacts used to write `CCLEANER_REPLICATION_SPEC.md`. They are **not** compiled, bundled, or executed by Clovaya. No proprietary rules or UI assets are shipped; all rules and the interface are clean-room.

---

<p align="center">
  <strong>Review first. Clean with confidence. Undo what you remove.</strong><br />
  Built in Rust for Windows users who want to know exactly what their cleaner is doing.<br />
  ⭐ Star the repo if that sounds like the kind of tool you want to see grow.
</p>
