# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Tauri 2 with a Rust backend and a React + TypeScript frontend, packaged as a Windows desktop application. The UI runs in the system WebView2 runtime; all filesystem, registry, process, Windows Update, and privilege-sensitive work stays in Rust.

## Users

Everyday Windows 10 and 11 users who want to reclaim disk space and reduce stored personal data without learning a cleaning tool's internals. They run Clovaya occasionally, usually before or after a period of heavy use, and expect to understand what will be removed before anything is deleted.

## Product Purpose

Clovaya is a safe, local-first PC cleanup and maintenance application. It finds disposable files, stale registry entries, browser traces, and unnecessary startup items; explains what it found; lets the user review and exclude anything; and only then cleans. Success means a non-technical user can complete a cleanup with confidence, see a truthful before/after result, and never lose personal data or break an application.

## Positioning

Clovaya is inspectable by default. Every candidate is shown with its rule, location, size, and risk before cleaning; destructive actions require an explicit reviewed step; and the rule engine is an open, authorable format rather than a hidden vendor database. The product uses clean-room rules and its own interface, not redistributed third-party rule or UI assets.

## Operating Context

- Runs as a Windows desktop app from a normal user account. Elevation is requested per operation, never for the whole session.
- Works offline for scanning, cleaning, registry maintenance, tools, and reporting. Network access is only used for user-initiated package or Windows Update operations.
- Users may have multiple browsers, several drives, removable media, and applications that are running during a scan.
- Cleanup is often preceded by a quick health summary and followed by a result report the user can inspect.
- The application must survive interruption: cancellation, a closed window, a locked file, or a reboot must never leave a half-applied destructive operation without a record.

## Capabilities and Constraints

Confirmed capabilities:

- Health Check with privacy, space, and advanced findings, plus a review-before-fix flow.
- Custom Clean for Windows and applications, driven by Clovaya's own INI-compatible rule format and user-supplied `winapp2.ini` data.
- Registry Cleaner with the scanner categories documented in the specification.
- Tools: Uninstaller, Startup Manager, Browser Plugins, Disk Analyzer, Duplicate Finder, System Restore, Drive Wiper, and Cloud Drive Cleaner.
- Browser cleaning for Chromium-family and Firefox-family profiles, including cache, history, cookies, downloads, forms, sessions, and database compaction, with an explicit cookie allowlist.
- File cleaning with includes/excludes, environment expansion, glob support, reparse-point avoidance, locked-file reporting, and a hard safety denylist.
- Secure deletion and drive wiping with an explicit confirmation and a documented pass method.
- Real-time monitoring and tray integration, with local-only watchers and clear opt-in.
- Scheduler integration through Windows Task Scheduler for AutoClean and reminders.
- Command-line automation for scan, clean, registry scan, and scheduled runs.
- Software Updater implemented locally through the installed `winget` package manager. Driver Updater implemented locally through the Windows Update Agent driver category and `pnputil`; no Clovaya-operated catalogue or backend. Driver *updates* are offered and installed only by the Windows Update Agent, including its optional and previously hidden driver offers, which are labelled; `pnputil /enum-drivers` is used read-only for installed-driver inventory, never `pnputil /add-driver`. No third-party driver-update catalogue is configured (spec §9.6 driver-catalogue backend is **UNK**; the update provider is pluggable, shipped with no catalogue configured).
- Local settings, logs, exclusions, and reports. No telemetry and no Clovaya account.

Constraints:

- Licensing, activation, trial, account, subscription, and offer surfaces are out of scope. Clovaya is not a commercial upsell funnel.
- No server-side service is assumed. When Windows Update or `winget` is unavailable, the feature reports that dependency instead of inventing results.
- The only third-party data Clovaya downloads is the Apache-2.0 LOLDrivers feed, and only when the user asks for a known-vulnerable driver check. It is downloaded to the local app-data folder, never uploaded back, and never used to install, replace, or remove a driver.
- Piriform rule packs, extracted UI resources, and proprietary assets are reference material only and are not shipped.
- Reparse points, junctions, symlinks, and mount points are never followed during recursive deletion.
- A scan is not permission to delete. Cleaning operates only on reviewed results, and the reviewed set is bound to the scan it came from.
- Registry changes are backed up before they are applied.
- All destructive actions are logged with enough detail to audit what changed.

## Brand Commitments

The product name is **Clovaya**. The voice is plain, calm, and specific: name the finding, the consequence, and the next action. No fear-based claims, no invented performance numbers, no fake urgency, and no dark-pattern consent.

## Evidence on Hand

- `CCLEANER_REPLICATION_SPEC.md` is the behavioural specification for the reference product. It is an analysis document, not a licence to copy assets.
- No Clovaya brand assets, customer evidence, benchmarks, or screenshots exist yet. None may be invented.
- No real cleaning telemetry exists. Demonstration content must be labelled synthetic wherever it could be mistaken for a real scan.

## Product Principles

1. **Review is the product.** The scan produces evidence; the user's reviewed selection is the only thing that can be cleaned.
2. **Safety outranks completeness.** A skipped unsafe path is a correct outcome, even when it reduces the reported total.
3. **Show the work.** Every finding names its rule, location, and reason. Every result distinguishes removed, skipped, failed, and excluded.
4. **Local by default.** Data stays on the machine. Network use is user-initiated, visible, and limited to Windows package and update operations.
5. **Calm density.** Present a lot of information without making the user feel behind. Primary actions are obvious; advanced detail is available, not forced.

## Accessibility & Inclusion

Keyboard-complete operation, visible focus, screen-reader labels on all controls and results, no colour-only status, Windows high-contrast support, and usable layout at 125–200% display scaling and narrow window widths. Destructive confirmations must be readable and must not rely on timing.
