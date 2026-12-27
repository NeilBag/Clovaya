# Clovaya

**The CCleaner clone in Rust that shows every byte before it deletes it.**

### Review first. Clean with confidence. Undo what you remove.

![Rust](https://img.shields.io/badge/Rust-2024-orange?logo=rust&logoColor=white)
![Tauri](https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-0078D4?logo=windows&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-2ea44f)

<img width="1914" height="1030" alt="image" src="https://github.com/user-attachments/assets/d9aca042-fced-4b7d-9163-0f0a9f3c9104" />


Clovaya is a **local-first, CCleaner-style Windows cleaner and maintenance suite** rebuilt from scratch in **Rust** with Tauri 2 and React/TypeScript. It covers the familiar ground — Health Check, Custom Clean, Registry Review, browser cleaning, 23 system tools, scheduler and a headless CLI — but swaps one-click cleanup for a review-first **Service Manual**: every finding names its rule, location, size, risk and reason, every destructive action is confirmed, and cleaned files can be restored from quarantine.

**No telemetry. No account. No upsell. No Clovaya backend. No invented “PC health” score.**

> If Clovaya saves you some gigabytes — or some second thoughts — a star helps more Windows users find a cleaner that respects their machine.

- **Desktop app:** Tauri 2 (Rust) + React/TypeScript on the WebView2 runtime
- **Windows only:** Windows 10 (1803+) and Windows 11, x64
- **Core engine:** `crates/clovaya-core` — rule pack, scanning, cleaning, registry analysis, security review and tools
- **CLI:** `cli/` — the same Rust engine headless, plus a PowerShell module

---

## What Clovaya can do

### Why it stands out

- **CCleaner-class toolkit, native Rust engine.** One memory-safe core powers the GUI, CLI and PowerShell wrapper; every filesystem, registry, process and update operation stays in Rust.
- **Review is the product.** Scan → inspect → exclude → confirm → per-item result. There is no “optimize everything” button that bypasses the evidence.
- **Recoverable by default.** Cleaned files go to Quarantine, registry fixes write `.reg` backups, hosts/proxy edits back up first, and advanced cleans can create a System Restore point.
- **Local by design.** No telemetry, accounts, ads, trials or backend. Network access happens only when you explicitly run an updater or download the driver catalogue.
- **Honest about limits.** The security review lists exactly what it does not check; updaters report missing dependencies instead of inventing results; every optional or hidden driver offer is labelled.
- **Careful under the hood.** Hard safety denylist, reparse-point avoidance, locked-file reporting, bounded scans, cancellation, per-item progress and a complete service log.

### Cleanup, review and recovery

| Capability | What it does |
|---|---|
| **Health Check** | Read-only overview with privacy, space and advanced groups. Shows provenance (rules evaluated, read time, excluded paths), safety interlocks and per-clean results; every candidate opens in the review drawer first. |
| **Custom Clean** | Pick exactly which categories to scan; search sections; `Recommended`, `All safe`, `All` and `None` shortcuts; risk badges and per-section warnings. Driven by Clovaya’s clean-room INI-compatible rule format, with custom rule packs and user-supplied `winapp2.ini` loaded from the local Rules folder. |
| **Review drawer** | Shows rule, path/location, size, item count, risk and “why safe” notes before anything is touched. Supports search, group filter, select shown/none, per-item exclusion, dry-run preview, confirmation, live progress, cancellation and per-item results that distinguish removed, skipped, failed and locked. |
| **Registry Review** | Fourteen read-only correctness scanners: application paths, shared DLLs, open-with entries, file extensions, font references, help files, MUI cache, sound events, ActiveX registrations, COM interfaces, service image paths, installer folders, uninstall locations and startup commands. Issues are graded and reviewed; every fix writes a `.reg` backup first. |
| **Browser cleaning** | Chromium-family profiles (Chrome, Edge, Brave, Vivaldi, Opera, Opera GX, Arc and secure-browser forks) and Firefox-family profiles (Firefox, Thunderbird, LibreWolf, Waterfox, Zen), plus Internet Explorer. Covers cache, cookies, history, downloads, forms, sessions, recently typed URLs, website icons, Internet cookies and SQLite database compaction, with an explicit kept-cookie allowlist. |
| **Quarantine & undo** | Files removed by a reviewed clean are moved into timestamped quarantine batches and can be restored from the Quarantine tool. Batches expire after 7 days and can be purged manually or automatically. Secure-wiped files are intentionally not quarantined. |
| **Secure deletion & drive wiping** | Optional secure file deletion with Simple (1 pass), Advanced (3), Complex (7) or Very complex (35) overwrite modes. The Drive Wiper overwrites free space on a chosen drive with 1/3/7 passes, a write cap, live progress and cancellation. |
| **Safety rails** | Reparse points, junctions, symlinks and mount points are never followed; a hard denylist protects Windows system folders and critical files; locked files are skipped and reported; a scan is never permission to delete — the reviewed set stays bound to its scan; elevation is requested per operation. |

### The full tool suite (23 tools)

| Tool | Capabilities |
|---|---|
| **Uninstaller** | Search, sort and filter installed programs by publisher, path, orphan status or older installs. Launch the vendor uninstaller (quiet when offered), batch-uninstall selected programs, scan for leftover folders/shortcuts, remove an orphaned uninstall listing, or force-uninstall with an explicit warning. |
| **Startup** | Review everything that starts with Windows, search and toggle entries on/off, or remove them with confirmation. Windows, security and Clovaya startup entries are protected from changes. |
| **Disk Analyzer** | Read-only folder analysis: space by top-level folder, space by file type and the largest files, with counts and truncation/error reporting. |
| **Duplicate Finder** | Finds identical files using size grouping → prefix hash → full BLAKE3 hash. Shows groups with wasted space, lets you pick which copy to keep, and deletes checked copies only after confirmation. |
| **Browser Plugins** | Read-only inventory of installed browser extensions and plugins with their browser, profile, version, status, publisher and location. Clovaya does not disable or delete extensions. |
| **Restore Points** | Lists existing Windows System Restore points, creates a named restore point and deletes a selected point — read-only until you confirm. |
| **Drive Wiper** | Free-space overwrite on a selected drive with pass count, write cap, admin check, acknowledgement gate, live byte/pass progress and cancellation. |
| **Software Updater** | Updates installed applications through the local `winget` package manager and offers Windows Update Agent software updates. Per-item progress, failures and restart status are reported. |
| **Driver Updater** | Asks the Windows Update Agent for signed driver packages, including **Optional** and previously **Hidden** offers Windows normally leaves under optional updates. Read-only `pnputil /enum-drivers` inventory; opt-in, read-only LOLDrivers SHA-256 known-vulnerable driver check. No third-party installable-driver catalogue and no Clovaya backend. See [§9](#9-driver-updater-and-the-driver-catalogue). |
| **Monitor** | Read-only background checks while Clovaya is open: browser/session traces and system leftovers on a chosen interval, plus watch-folder thresholds. Reports potential findings through the app and tray; it never deletes or changes anything. |
| **Cloud Cleaner** | Scans local cache folders for **OneDrive** and **Google Drive**, lists detected providers and cache areas, and removes only local cache copies after confirmation. Cloud-stored files and your sign-in are untouched. |
| **Process Manager** | Search running processes, inspect PID, memory, state and memory-pressure estimate, see why protected processes cannot be suspended, and suspend/resume with confirmation. Tracks everything it suspends, offers Resume all, and resumes tracked processes on normal exit. |
| **Large Files** | Scans chosen roots for files above a minimum size and optional age threshold, returns the largest matches, and lets you delete checked files with a permanent-delete confirmation. |
| **Empty Folders** | Finds empty directories under chosen roots, optionally keeps hidden folders, and removes only explicitly selected empty folders. |
| **Portable Apps** | Detects executables in non-system folders that have no uninstaller entry. Informational only — nothing is removed. |
| **Maintenance** | Clean the Windows Update download cache, run DISM component-store (WinSxS) cleanup with live progress, cancellation and optional ResetBase, check/rebuild the Windows Search index, and find/remove broken shortcuts. |
| **System Managers** | Read-only context-menu inventory, service start-type control (Automatic or Disabled — services are never deleted), and scheduled-task enable/disable — each change confirmed and elevated where required. |
| **Quarantine** | Lists batches with file counts and sizes; restore a batch to its original locations, purge a batch, or purge everything older than 7 days. |
| **System Health** | Read-only SMART/disk-health advisor, battery health report, minidump bug-check reader, hosts-file viewer/editor with backup-first save, startup-impact event log reader, and user-chosen diagnostics `.zip` export. Explicit repair actions: DNS flush, MUI cache clear and common file-association reset with backup. |
| **Privacy** | Lists Windows privacy traces (recent documents, automatic/custom jump lists, Timeline/Activities, location history, Windows Search index and thumbnail cache), shows every reachable browser profile, and imports/exports the kept-cookie allowlist as JSON. |
| **Security Scan** | Read-only indicator review across Defender status, startup/persistence, running processes, network activity, traffic redirection and dropped files. Findings carry evidence and confidence; actions are confirmed, backed up where possible and bulk-applicable; shared operations run once. See [§8](#8-security-scan-tools--security-scan). |
| **Scan History** | Keeps the newest 100 completed scan reports locally. View a report’s sections and totals, compare it with the previous report, export findings to CSV at a location you choose, or delete a saved report. |
| **Rule Authoring** | Paste an INI rule pack, validate it with the Rust parser, preview a dry run, then save the validated pack into the local Rules folder. Packs are loaded at startup and listed in Options → Rules. |

### Updaters, automation and command line

- **Windows Update & WinSxS** — purge the update download cache or run DISM component cleanup with progress, cancel and optional ResetBase.
- **Software Updater** — local `winget` package updates plus Windows Update Agent software packages.
- **Driver Updater** — WUA driver offers (including optional and hidden ones), read-only `pnputil` inventory and an explicit, cached LOLDrivers check. `pnputil /add-driver` and Clovaya-hosted driver catalogues are never used.
- **Task Scheduler automation** — create a `\Clovaya\ClovayaClean` Windows task with three routines: Safe defaults (`/AUTO`), Saved custom selection (`/AUTOSC`) or Compact browsers only. Daily, weekly, monthly or at sign-in, with start time; enable/disable, run now, delete. The UI clearly warns that a scheduled clean has no per-item review step.
- **Monitor & watch folders** — local read-only checks at 15 minutes, 30 minutes, hourly, every 4 hours or daily; watch-folder thresholds raise an alert but never auto-delete.
- **Boot-time quick check** — opt-in, read-only startup-impact summary shown as a toast once per launch; never deletes.
- **Interactive CLI** — `clovaya-cli` shares the exact same engine and safety checks. Actions include analyze, clean, registry scan, section selection, dry-run, secure `--delete` with overwrite method, restore point, GUI launch and scheduler modes; Windows tokens (`/AUTO`, `/AUTOSC`, `/ANALYZE`, `/SCANREG`, `/DELETE`, `/SYSRESTORE`, `/CCINFO`, …) are accepted. Exit codes: `0` success, `1` partial failure, `2` usage, `3` needs elevation, `4` cancelled.
- **PowerShell module** — `cli/Clovaya.psm1` exposes `Invoke-Clovaya`, `Get-ClovayaScan`, `Invoke-ClovayaClean` and `Get-ClovayaRegistryScan` for scripting.
- **Portable mode** — place an empty `portable.flag` beside `Clovaya.exe`; all data moves to `<exe-dir>\data\`.

### Interface, accessibility and local data

- **Service Manual UI** — calm, paper-like light theme plus a **Night manual** dark theme; dense but readable tables, risk badges, safety notes and provenance panels.
- **Keyboard-complete** — visible focus states, semantic controls, ARIA labels, screen-reader text, no colour-only status, skip link, and confirmation dialogs that never rely on timing.
- **Display flexibility** — interface scale control (webview zoom) for high-DPI and narrow windows.
- **Offline Help manual** — built-in quick start, safety, and data-location guide with English, German, Spanish and French bundles.
- **Service log & exports** — searchable/filterable per-action service log; user-chosen CSV scan export and diagnostics `.zip` bundle; nothing is uploaded.
- **Options** — start with Windows, tray behaviour, start screen, interface scale, language, secure deletion mode, restore points, clean logging, quarantine toggle, dry-run-by-default, boot check, monitoring, watch folders, scheduled cleaning, file/folder exclusions, kept-cookie allowlist and rule-set summary.
- **Data storage** — `%LOCALAPPDATA%\Clovaya\` (scan state, logs, backups, rules, catalogue, quarantine) and `%APPDATA%\Clovaya\` (configuration), or the portable `data\` folder. See [§5](#5-where-clovaya-stores-its-data).

### Honest boundaries

- Clovaya is **not** an antivirus: the security review is heuristic and lists what it does not inspect (no signatures, real-time protection, packet inspection, threat intelligence, firmware or memory scanning). Defender detections open Windows Security for review; Clovaya does not remove threats itself.
- Driver updates come only from the Windows Update Agent. There is no free, legally redistributable catalogue of installable drivers, so none is configured; LOLDrivers is a read-only known-vulnerable **detection** feed, not an update source.
- Clovaya has no telemetry, account system, ads, trials or upsell surfaces, and never claims invented performance improvements.

---

## 1. Prerequisites

Install these once before the first build:

| Requirement | Why | Install |
|---|---|---|
| **Rust (stable, MSVC toolchain)** | Compiles the Tauri app, core engine, and CLI | <https://rustup.rs> — during install, accept the default **MSVC** toolchain |
| **Visual Studio C++ Build Tools** | Rust's MSVC toolchain needs `link.exe` | Install "Desktop development with C++" via [Visual Studio Build Tools](https://visualstudio.microsoft.com/downloads/#build-tools-for-visual-studio-2022) (or a full VS install) |
| **Node.js 20.19+ (LTS recommended)** | Runs Vite, TypeScript, and the Tauri CLI | <https://nodejs.org> — npm is included |
| **WebView2 Runtime** | The UI renders inside it | Preinstalled on Windows 11 and current Windows 10; if missing, install the [Evergreen Bootstrapper](https://developer.microsoft.com/en-us/microsoft-edge/webview2/) |

You can verify the Rust and Node setup from the project root:

```powershell
rustc --version     # e.g. rustc 1.9x.x
cargo --version
node --version      # v20.19 or newer
npm --version
```

## 2. Install dependencies

From the project root:

```powershell
npm install
```

## 3. Run the app in development

```powershell
npm run tauri dev
```

- The **first** run compiles the Rust workspace and takes several minutes; later runs
  take seconds. Vite serves the frontend at `http://127.0.0.1:1420` (strict port) and
  the desktop window opens when it is ready.
- Editing files under `src/` hot-reloads the UI instantly. Editing Rust files under
  `src-tauri/` or `crates/` rebuilds and relaunches the window automatically.
- Stop with `Ctrl+C` in the terminal.

Useful development commands:

```powershell
npm run check        # TypeScript type-check only (no emit)
npm run build        # Build the frontend to dist/ without the Rust app
npm run preview      # Preview the built frontend in a browser (UI shell only)

cargo test -p clovaya-core   # Run the core engine test suite
cargo fmt --all -- --check   # Verify formatting
cargo run -p clovaya-cli -- --help   # CLI help
```

Running `npm run dev` (Vite only) starts the frontend in a browser without the Tauri
backend — useful for pure UI work, but every backend call will fail.

### Command-line interface

`clovaya-cli` wraps the same rule engine and safety checks as the app. Destructive
operations require `--yes` unless `--dry-run` is set.

```powershell
cargo run -p clovaya-cli -- --analyze            # Analyze only, print the summary
cargo run -p clovaya-cli -- --analyze --json     # Full JSON report
cargo run -p clovaya-cli -- --scanreg            # Registry scan, no fixes
cargo run -p clovaya-cli -- --clean --dry-run    # Show what the clean would remove
cargo run -p clovaya-cli -- --clean --yes        # Clean the saved selection
cargo run -p clovaya-cli -- --delete <path> --yes --method 2
```

Windows-style tokens are also accepted for task-scheduler parity: `/AUTO`, `/AUTOSC`,
`/AUTOS`, `/AUTOJL`, `/ANALYZE`, `/SCANREG`, `/DELETE <path>`, `/METHOD <n>`, `/SYSRESTORE`, `/CCINFO`.

PowerShell users can import `cli\Clovaya.psm1` and call `Invoke-Clovaya`, `Get-ClovayaScan`,
`Invoke-ClovayaClean` or `Get-ClovayaRegistryScan`.

Exit codes: `0` success · `1` partial failure · `2` usage error · `3` needs elevation ·
`4` cancelled.

## 4. Build the production app and installers

```powershell
npm run tauri build
```

This runs the whole chain automatically:

1. `npm run build` — bundles the React frontend into `dist/`
2. `cargo build --release` — compiles `Clovaya.exe` (LTO, size-optimized, stripped)
3. Bundles the configured installers from `src-tauri/tauri.conf.json`
   (`"targets": ["nsis", "msi"]`)

Outputs (created under `src-tauri\target\release\`):

| Artifact | Path |
|---|---|
| Portable executable | `src-tauri\target\release\Clovaya.exe` |
| **NSIS setup installer (recommended)** | `src-tauri\target\release\bundle\nsis\Clovaya_1.0.0_x64-setup.exe` |
| MSI installer | `src-tauri\target\release\bundle\msi\Clovaya_1.0.0_x64_en-US.msi` |

To build only one installer format:

```powershell
npm run tauri build -- --bundles nsis   # Setup .exe only
npm run tauri build -- --bundles msi    # MSI only
```

### Installer behavior

- The **NSIS setup** installs **per-user** (`installMode: currentUser`) — no
  administrator prompt, per-machine cleanup tools usually do not need one to install.
  It writes to the user's local programs folder, adds an uninstaller entry, and can be
  run again to upgrade. The installer itself does not need admin rights; individual
  in-app operations that do (restore points, machine-wide locations) request elevation
  at the moment they run.
- The **MSI** installs per-machine and will prompt for elevation.
- Windows SmartScreen may warn about unsigned installers. To remove the warning,
  sign the build with your code-signing certificate before distributing it
  (`signtool sign /fd SHA256 /td SHA256 /tr http://timestamp.digicert.com ...`), or
  right-click → Properties → Unblock downloaded files when testing locally.

### Rebuilding after changes

- Frontend-only change: rerun `npm run tauri build` (the Rust step reuses the cache).
- Rust change: same command; the release rebuild takes longer.
- Version bump: update `version` in **both** `package.json` and
  `src-tauri/tauri.conf.json` (they must match), and the installer filenames change
  accordingly.

## 5. Where Clovaya stores its data

| Location | Contents |
|---|---|
| `%LOCALAPPDATA%\Clovaya\` | Scan state, service log (`logs\`), scan history (`scans\`), `.reg`/hosts/proxy backups (`Backup\`), custom rule packs (`Rules\`), quarantine batches (`Quarantine\`), downloaded driver catalogue (`Catalogue\`), last security review (`security_last.json`) |
| `%APPDATA%\Clovaya\` | User configuration |

**Portable mode:** place an empty file named `portable.flag` next to `Clovaya.exe`.
Clovaya then stores all of the above under `<exe-dir>\data\` instead of the
application-data folders, so the whole install can be copied or removed as one folder.

## 6. Project layout

```
├── src/                    React/TypeScript frontend (Service Manual UI)
│   └── views/tools/        Tool panels (23 tools)
├── src-tauri/              Tauri shell: window, tray, IPC commands, bundling
├── crates/clovaya-core/    Scanning, cleaning, rules, registry, security, drivers, tools engine
├── cli/                    Headless clovaya-cli binary + Clovaya.psm1 PowerShell module
├── dist/                   Built frontend (generated)
├── DESIGN.md               Design-system reference
├── PRODUCT.md              Product requirements
└── CCLEANER_REPLICATION_SPEC.md   Behavioural spec
```

## 7. Troubleshooting

- **`Port 1420 is already in use` but nothing seems to be listening** — either
  another dev server (or a previous `tauri dev`) is still running; close it or end the
  stray `node`/`Clovaya` processes, then retry. If no process is listed, Windows is
  still holding short-lived `TIME_WAIT`/`FIN_WAIT` sockets on 1420 from a dev session
  you just killed (Vite binds the port exclusively, so it refuses to share even with a
  closing socket). Wait ~30–60 s for them to drain, or check with
  `netstat -ano | findstr :1420`.
- **Dev start takes a while (`Re-optimizing dependencies because vite config has
  changed`)** — Vite rebuilds its dependency cache once after `vite.config.ts`, a
  dependency version, or the cache itself changes. The project pins the optimizer to an
  explicit dependency list (`optimizeDeps.include` + `noDiscovery: true` in
  `vite.config.ts`), so this re-optimization bundles only the seven declared entries
  and completes in about a second; later starts with an unchanged config skip it
  entirely (vite reports `ready in ~400 ms` with no optimizer lines at all).
- **If you add a new third-party dependency**, add its entry to
  `optimizeDeps.include` in `vite.config.ts` (e.g. `"some-lib"` or
  `"some-lib/subpath"`). With `noDiscovery: true` Vite never crawls `node_modules` for
  undeclared imports; forgetting the entry means the import is served unbundled, which
  works but can be slow on first load.
- **The window showed a blank/white rectangle for up to two minutes before the UI
  appeared (older builds)** — dev builds serve the UI from Vite, and until recently
  Vite's dependency optimizer crawled all of `node_modules` before releasing module
  requests: on a SATA hard disk with Defender real-time scanning on, that crawl alone
  measured 80–100 s while the WebView2 sat white with no styles loaded. Two fixes are
  in place: the explicit optimizer (above) removes the crawl entirely, and
  `index.html` now paints a paper-colored "Starting Clovaya…" plate on first paint, so
  even a slow load shows the app's own background, never a white rectangle. For the
  fastest possible cold starts, keep the project folder on an SSD, or add a Windows
  Defender exclusion for the project folder (real-time scanning slows cold small-file
  reads on hard disks the most).
- **`Blocking waiting for file lock on build directory`** — another Cargo process
  (often the editor's rust-analyzer running its first `cargo check`, or a previous
  `tauri dev` that is still shutting down) holds `target/`. Cargo waits and proceeds as
  soon as that process finishes; no action needed unless it never resolves, in which
  case close other terminals/builds and retry.
- **The dev session ends after *Restart as administrator*, printing
  `Failed to unregister class Chrome_WidgetWin_0. Error = 1412`** — that is the app
  working as designed: the elevated copy relaunches Clovaya and this instance exits, so
  `tauri dev` shuts down with it. The `Chrome_WidgetWin_0` line is harmless WebView2
  teardown noise printed on exit, not a crash. Run `npm run tauri dev` again after you
  close the elevated window (a dev build serves its UI from Vite, so the elevated copy
  should be closed before restarting dev to avoid a stale-port warning).
- **`EBUSY: resource busy or locked` while running dev** — this was file-watcher
  noise from Vite watching the 9 000+ files in `target/`; the watcher now ignores
  `target/**` (Tauri's own watcher handles Rust changes), so it should no longer
  appear. If it does, another tool is locking a file; the app still launches.
- **Rust link errors (`cannot find link.exe`)** — install the Visual Studio C++
  Build Tools with the "Desktop development with C++" workload, then rerun.
- **Blank window** — WebView2 runtime is missing; install the Evergreen Bootstrapper.
- **Builds fail only in `tauri build`** — run `npm run check` and
  `cargo check --workspace` first to surface the underlying error.
- **`npm run tauri dev` exits with `STATUS_CONTROL_C_EXIT` (`0xc000013a`)
  when you switch desktops / close the terminal** — that is the console
  control event reaching the dev process, not an app crash. In dev mode the
  app's lifetime is coupled to the terminal that launched it; closing or
  dismissing that console tears the dev build down with it. Keep the terminal
  open (minimize it instead of closing) while you use the app, or, for normal
  use, build once with `npm run tauri build` and launch the installed
  `Clovaya.exe` from the Start menu / the installer output, which runs fully
  detached.

## 8. Security scan (Tools → Security scan)

Clovaya can run a **read-only security review** of this PC. It looks for signs
that something is running, persisting or redirecting traffic in a way that is
worth a human look, then tells you what it found and what it can safely undo.

**What it checks**

| Area | What is read |
|---|---|
| Microsoft Defender | Real-time protection, tamper protection, signature age, scan ages and recent detections |
| Persistence | `Run`/`RunOnce` registry values, Startup folders, Winlogon `Shell`/`Userinit`, Image File Execution Options debuggers, `AppInit_DLLs`, `BootExecute`, LSA packages, scheduled tasks, services and WMI event consumers |
| Processes | Programs running from a folder any user can write to, and command lines that match known malware or defence-evasion shapes (encoded PowerShell, `certutil -urlcache`, `regsvr32 /i:http`, shadow-copy deletion, AV tampering, and so on) |
| Network | Connections from those programs to public addresses, and listeners on ports commonly used by remote-access tools |
| Traffic redirection | User and machine proxy settings, automatic proxy (PAC) scripts, and hosts-file entries that point names elsewhere |
| Files | Disguised (`invoice.pdf.exe`) or hidden executables dropped into temp, downloads and public folders |

**What it is not.** Clovaya has no virus signature database, so it does not
detect malware by name; it reports *indicators*, each with the evidence, a
confidence level and a plain explanation. There is no real-time protection, no
packet capture or content inspection, no DNS history or threat-intelligence
lookups, and no boot sector, firmware or memory scanning. The tool shows this
list in the interface after every run, so the limits are never hidden.

**Actions available** (each one asks for confirmation first):

| Action | What it does | Reversible |
|---|---|---|
| Quarantine file | Moves the file into Clovaya's quarantine folder | Yes — restore it from the Quarantine tool |
| Remove startup entry | Backs the registry value up, then deletes it | Yes — the backup is in `%LOCALAPPDATA%\Clovaya\Backup` |
| Delete scheduled task | Removes the task from Task Scheduler | No — Clovaya keeps no copy of the task |
| Reset proxy settings | Backs the values up, then turns the proxy off | Yes — the backup is in the backup folder |
| Reset hosts file | Backs the file up, then writes a localhost-only hosts file | Yes — the backup is in the backup folder |
| End process | Closes the program | No — unsaved work in it is lost |
| Open Windows Security | Opens Microsoft's own antivirus | n/a |
| Run a Defender quick scan | Starts Microsoft's own scan | n/a |

Some actions (machine-wide registry entries, the hosts file, task deletion)
need administrator rights; Clovaya reports the refusal instead of pretending to
succeed.

**Selecting findings.** Every finding that has an action can be ticked
individually or with *Select all actionable*. Findings marked *Investigate
manually* have no automatic action and stay disabled. When several selected
findings share one operation — for example several Defender detections that
open Windows Security, the proxy and PAC findings that reset the proxy, or a
process and its connection — Clovaya runs that operation once and reports it
against all affected findings.

**Everything stays local.** The review reads this PC only: no network requests,
no telemetry, nothing uploaded. The last result is saved in
`%LOCALAPPDATA%\Clovaya\security_last.json` so the sidebar keeps showing the
number of unresolved high and critical indicators until you clear the record or
run a new review.

## 9. Driver updater and the driver catalogue

The driver updater asks the Windows Update Agent for driver-class packages
(`Type='Driver'`) and installs only what you tick. Two details are deliberate:

- **Optional and hidden offers are included.** Windows usually hides driver
  offers under *Settings → Windows Update → Advanced options → Optional
  updates*, and it remembers anything you previously hid. Clovaya queries every
  uninstalled driver offer and labels `Optional` (`BrowseOnly`) and `Hidden`
  (`IsHidden`) rows instead of filtering them out — this is what tools such as
  DriverGeek sell as their advantage.
- **Nothing outside Windows Update is offered as an installable update.**
  There is no free, legally redistributable catalogue of installable drivers.
  Every reputable open-source updater ends up querying Microsoft's own
  catalogue, which is what the Windows Update Agent path does. Clovaya
  therefore ships with *no third-party update catalogue configured*. The
  update provider is pluggable in code; nothing else is wired in. Separately,
  `pnputil /enum-drivers` is used read-only to list installed driver packages,
  and `pnputil /add-driver` is never used.

### Known-vulnerable driver check

What does exist as a free, machine-readable, third-party catalogue is
[LOLDrivers](https://www.loldrivers.io/), published under Apache-2.0. It does
not contain updates — it contains drivers that security researchers have
published as **vulnerable or malicious**, with the SHA-256 of every known
sample.

*Tools → Driver updater → Known-vulnerable drivers* downloads that feed,
hashes every `.sys` file in `%SystemRoot%\System32\drivers`, and compares the
hashes.

- **A match is exact.** The finding means the file's SHA-256 is in the
  catalogue. It is not a guess from a file name, publisher, or version.
- **It is read-only.** Clovaya never deletes, replaces, or blocks a driver.
  Removing the wrong driver can leave Windows unable to start. Each row links
  to the catalogue entry so you can read what was published, then use Device
  Manager or Windows Update to change the driver.
- **Only one folder is searched.** The table says so, and the report lists the
  folders that were read.
- **Download is explicit.** The feed is a few megabytes and is cached in
  `%LOCALAPPDATA%\Clovaya\Catalogue\`. Nothing is fetched at startup, nothing is
  re-uploaded, and a new copy is only put in place after it downloads and
  parses successfully. *Refresh catalogue* and *Download and check* are the
  actions that fetch it; nothing is fetched at startup.
- **A clean result is bounded.** "No matches" means none of the hashed files
  are in that catalogue. It does not mean every driver is current.

Unreadable files are counted and listed rather than silently skipped, and the
feed's source and licence are shown in the interface.

## Note on the reference binaries

`CCleaner64.exe` and `CCleanerDU.dll` in this repository are reverse-engineering
reference artifacts used to write `CCLEANER_REPLICATION_SPEC.md`. They are not
compiled, bundled, or executed by Clovaya.
