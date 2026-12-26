//! Headless Clovaya entry point.
//!
//! The CLI intentionally shares the same core as the desktop app, so every
//! headless operation goes through the same safety checks and logging.
//!
//! Windows-style tokens (`/AUTO`, `/SCANREG`, ...) and their double-dash forms
//! (`--auto`, `--scanreg`, ...) are both accepted.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;

use clap::Parser;
use clovaya_core::model::{CleanReport, Risk, ScanReport, Settings};
use clovaya_core::{engine, paths, registry, rules, settings as core_settings, tools, util, wipe};

const EXIT_OK: i32 = 0;
const EXIT_PARTIAL: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_ELEVATION: i32 = 3;
const EXIT_CANCELLED: i32 = 4;

#[derive(Debug, Parser)]
#[command(
    name = "clovaya-cli",
    version,
    about = "Headless Clovaya analysis, cleaning, registry review, and secure deletion.",
    long_about = "Clovaya CLI runs the same rule engine and safety checks as the desktop app.\n\n\
Windows tokens are accepted: /AUTO, /AUTOS, /AUTOSC, /AUTOJL, /ANALYZE, /SCANREG, \
/DELETE <path>, /METHOD <n>, /SYSREstore, /CLEANER, /REGISTRY, /TOOLS, /CCINFO.\n\n\
Exit codes: 0 success, 1 partial failure, 2 usage error, 3 needs elevation, 4 cancelled."
)]
struct Cli {
    /// Run the scheduled clean using the configured safe defaults.
    #[arg(long)]
    auto: bool,

    /// Run the scheduled clean silently.
    #[arg(long)]
    autos: bool,

    /// Run the saved Custom Clean selection silently (the scheduled task entry point).
    #[arg(long)]
    autosc: bool,

    /// Run the scheduled clean at logon, silently.
    #[arg(long)]
    autojl: bool,

    /// Analyze without cleaning.
    #[arg(long)]
    analyze: bool,

    /// Clean the current Custom Clean selection. Requires --yes.
    #[arg(long)]
    clean: bool,

    /// Scan the registry without fixing anything.
    #[arg(long)]
    scanreg: bool,

    /// Securely delete one or more files or folders. Requires --yes.
    #[arg(long, num_args = 1.., value_name = "PATH")]
    delete: Vec<PathBuf>,

    /// Overwrite method for --delete: 1 simple, 2 advanced, 3 complex, 4 very complex.
    #[arg(long, value_name = "N")]
    method: Option<u32>,

    /// Create a System Restore point and exit.
    #[arg(long)]
    sysrestore: bool,

    /// Open the desktop app at Custom Clean.
    #[arg(long)]
    cleaner: bool,

    /// Open the desktop app at Registry review.
    #[arg(long)]
    registry: bool,

    /// Open the desktop app at Tools.
    #[arg(long)]
    tools: bool,

    /// Print version, data folder, and rule information.
    #[arg(long)]
    ccinfo: bool,

    /// Confirm a destructive operation without a prompt.
    #[arg(long)]
    yes: bool,

    /// Analyze or list what would be removed without changing anything.
    #[arg(long)]
    dry_run: bool,

    /// Print the full JSON report for --analyze or --scanreg.
    #[arg(long)]
    json: bool,

    /// Comma-separated section keys for --analyze or --clean, or "all".
    #[arg(long, value_name = "KEYS")]
    sections: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanMode {
    SafeDefaults,
    CustomSelection,
    CompactBrowsers,
}

fn main() {
    std::process::exit(run());
}

fn run() -> i32 {
    let args = normalize_args(std::env::args().skip(1).collect());
    let cli = match Cli::try_parse_from(std::iter::once("clovaya-cli".to_string()).chain(args)) {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            return if error.use_stderr() {
                EXIT_USAGE
            } else {
                EXIT_OK
            };
        }
    };

    let action_count = [
        cli.auto,
        cli.autos,
        cli.autosc,
        cli.autojl,
        cli.analyze,
        cli.clean,
        cli.scanreg,
        cli.sysrestore,
        cli.cleaner,
        cli.registry,
        cli.tools,
        cli.ccinfo,
    ]
    .into_iter()
    .filter(|flag| *flag)
    .count()
        + usize::from(!cli.delete.is_empty());

    if action_count == 0 {
        eprintln!("No action selected. Use --help for the supported commands.");
        return EXIT_USAGE;
    }
    if action_count > 1 {
        eprintln!("Choose exactly one action at a time.");
        return EXIT_USAGE;
    }

    if !cli.delete.is_empty() {
        return delete_files(&cli);
    }
    if cli.sysrestore {
        return create_restore_point(cli.dry_run);
    }
    if cli.ccinfo {
        return print_info();
    }
    if cli.cleaner {
        return launch_gui("/CLEANER");
    }
    if cli.registry {
        return launch_gui("/REGISTRY");
    }
    if cli.tools {
        return launch_gui("/TOOLS");
    }
    if cli.scanreg {
        return scan_registry(cli.json);
    }

    let mut settings = core_settings::load();
    core_settings::validate(&mut settings);
    let pack = rules::load_pack();

    if cli.analyze {
        let sections = parse_sections(cli.sections.as_deref());
        let report = scan(&pack, &settings, sections.as_ref());
        if report.cancelled {
            return EXIT_CANCELLED;
        }
        print_scan(&report, cli.json);
        return EXIT_OK;
    }

    let (mode, quiet) = if cli.autosc {
        (CleanMode::CustomSelection, true)
    } else if cli.autojl {
        (CleanMode::SafeDefaults, true)
    } else if cli.autos {
        (auto_mode(&settings, cli.sections.as_deref()), true)
    } else if cli.auto {
        (auto_mode(&settings, cli.sections.as_deref()), false)
    } else {
        (
            if settings.selected_sections.is_empty() {
                CleanMode::SafeDefaults
            } else {
                CleanMode::CustomSelection
            },
            false,
        )
    };

    if cli.clean && !cli.yes && !cli.dry_run {
        eprintln!(
            "Refusing to clean without confirmation. Re-run with --yes, or use --dry-run to review first."
        );
        return EXIT_USAGE;
    }

    let explicit_sections = parse_sections(cli.sections.as_deref());
    let (scan_sections, clean_all) = match mode {
        CleanMode::CustomSelection => {
            let sections = explicit_sections.or_else(|| {
                if settings.selected_sections.is_empty() {
                    None
                } else {
                    Some(settings.selected_sections.clone())
                }
            });
            (sections, true)
        }
        CleanMode::SafeDefaults => {
            if cli.clean {
                let all = explicit_sections.is_some();
                (explicit_sections, all)
            } else {
                (None, false)
            }
        }
        CleanMode::CompactBrowsers => {
            let sections = compact_sections(&pack);
            (Some(sections), true)
        }
    };

    let report = scan(&pack, &settings, scan_sections.as_ref());
    if report.cancelled {
        return EXIT_CANCELLED;
    }
    if cli.dry_run {
        print_scan(&report, cli.json);
        return EXIT_OK;
    }

    let candidates: Vec<&clovaya_core::model::Finding> = if clean_all {
        report.findings.iter().collect()
    } else {
        report
            .findings
            .iter()
            .filter(|finding| finding.selected)
            .collect()
    };

    if candidates.is_empty() {
        if !quiet {
            println!("Nothing to clean. The analysis found no selected items.");
        }
        return EXIT_OK;
    }

    let risky = candidates.iter().any(|finding| finding.risk != Risk::Safe);
    if settings.create_restore_point && risky {
        if util::is_admin() {
            match tools::create_restore_point("Clovaya: before a headless clean") {
                Ok(_) => {
                    if !quiet {
                        println!("A System Restore point was created before cleaning.");
                    }
                }
                Err(error) => {
                    eprintln!(
                        "The restore point could not be created. The clean will continue: {error}"
                    );
                }
            }
        } else if !quiet {
            println!(
                "No restore point was created because Clovaya is not running as administrator."
            );
        }
    }

    let selected: HashSet<String> = candidates
        .iter()
        .map(|finding| finding.id.clone())
        .collect();
    let cancel = AtomicBool::new(false);
    let quarantine_dir = if settings.quarantine_deleted {
        Some(util::quarantine_dir())
    } else {
        None
    };
    let clean = engine::clean(
        &report,
        &selected,
        &settings,
        &cancel,
        &|_| {},
        quarantine_dir,
    );
    if !quiet {
        print_clean(&clean);
    }
    clean_exit(&clean)
}

fn normalize_args(args: Vec<String>) -> Vec<String> {
    const TOKENS: &[&str] = &[
        "auto",
        "autos",
        "autosc",
        "autojl",
        "analyze",
        "clean",
        "scanreg",
        "delete",
        "method",
        "sysrestore",
        "cleaner",
        "registry",
        "tools",
        "ccinfo",
        "yes",
        "dry-run",
        "json",
        "sections",
        "version",
    ];
    args.into_iter()
        .map(|arg| {
            if arg == "/?" {
                return "--help".to_string();
            }
            let Some(rest) = arg.strip_prefix('/') else {
                return arg;
            };
            let lower = rest.to_ascii_lowercase();
            if TOKENS.contains(&lower.as_str()) {
                format!("--{lower}")
            } else {
                arg
            }
        })
        .collect()
}

fn parse_sections(value: Option<&str>) -> Option<BTreeSet<String>> {
    let value = value?.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("all") {
        return None;
    }
    let sections: BTreeSet<String> = value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if sections.is_empty() {
        None
    } else {
        Some(sections)
    }
}

fn auto_mode(settings: &Settings, sections: Option<&str>) -> CleanMode {
    if parse_sections(sections).is_some() {
        return CleanMode::CustomSelection;
    }
    if settings.scheduler.cleaning_type == 2 {
        return CleanMode::CompactBrowsers;
    }
    if settings.scheduler.cleaning_type == 1 && !settings.selected_sections.is_empty() {
        CleanMode::CustomSelection
    } else {
        CleanMode::SafeDefaults
    }
}

fn compact_sections(pack: &rules::RulePack) -> BTreeSet<String> {
    pack.sections
        .iter()
        .filter(|section| section.name.to_ascii_lowercase().contains("compact"))
        .map(|section| section.key.clone())
        .collect()
}

fn scan(
    pack: &rules::RulePack,
    settings: &Settings,
    sections: Option<&BTreeSet<String>>,
) -> ScanReport {
    let cancel = AtomicBool::new(false);
    engine::scan(engine::ScanRequest {
        pack,
        settings,
        selected_sections: sections,
        cancel: &cancel,
    })
}

fn scan_registry(json: bool) -> i32 {
    let report = registry::scan_registry();
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(text) => println!("{text}"),
            Err(error) => {
                eprintln!("Could not serialize the registry report: {error}");
                return EXIT_PARTIAL;
            }
        }
    } else {
        println!("Clovaya registry review");
        println!("  Scanned keys: {}", report.scanned_keys);
        println!("  Issues:       {}", report.issues.len());
        println!("  Duration:     {} ms", report.duration_ms);
        if !report.errors.is_empty() {
            println!("  Read errors:  {}", report.errors.len());
            for error in report.errors.iter().take(10) {
                println!("    {error}");
            }
            if report.errors.len() > 10 {
                println!("    ... {} more", report.errors.len() - 10);
            }
        }
        println!(
            "Nothing was changed. Open Registry review in the desktop app to fix selected issues."
        );
    }
    EXIT_OK
}

fn print_scan(report: &ScanReport, json: bool) {
    if json {
        match serde_json::to_string_pretty(report) {
            Ok(text) => println!("{text}"),
            Err(error) => eprintln!("Could not serialize the analysis: {error}"),
        }
        return;
    }

    println!("Clovaya analysis");
    println!("  Scan id:       {}", report.id);
    println!("  Findings:      {}", report.findings.len());
    println!("  Total:         {}", bytes(report.total_bytes));
    println!(
        "  Default pick:  {} across {} items",
        bytes(report.selected_bytes),
        report.selected_items
    );
    println!("  Duration:      {} ms", report.duration_ms);
    if !report.skipped.is_empty() {
        println!("  Skipped:       {}", report.skipped.len());
    }
    if !report.errors.is_empty() {
        println!("  Read errors:   {}", report.errors.len());
    }

    let mut sections = report.sections.clone();
    sections.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| a.section_name.cmp(&b.section_name))
    });
    if !sections.is_empty() {
        println!();
        println!("Largest categories");
        for section in sections.iter().take(12) {
            println!(
                "  {:<38} {:>10}  {:>7} items",
                truncate(&section.section_name, 38),
                bytes(section.bytes),
                section.items
            );
        }
        if sections.len() > 12 {
            println!("  ... {} more categories", sections.len() - 12);
        }
    }
    println!();
    println!("Nothing was changed. Review the evidence in the desktop app before cleaning.");
}

fn print_clean(report: &CleanReport) {
    println!(
        "Clovaya cleaned {} across {} items in {} ms.",
        bytes(report.removed_bytes),
        report.removed_items,
        report.duration_ms
    );
    if !report.failed.is_empty() {
        println!("Some items could not be removed:");
        for failure in report.failed.iter().take(10) {
            println!("  {}: {}", failure.display, failure.message);
        }
        if report.failed.len() > 10 {
            println!("  ... {} more failures", report.failed.len() - 10);
        }
    }
    if let Some(log) = &report.log_path {
        println!("Log: {log}");
    }
    if let Some(batch) = &report.quarantine_batch {
        println!("Quarantine batch: {batch} (restorable from the desktop app)");
    }
}

fn clean_exit(report: &CleanReport) -> i32 {
    if report.cancelled {
        EXIT_CANCELLED
    } else if report.failed.is_empty() {
        EXIT_OK
    } else {
        EXIT_PARTIAL
    }
}

fn delete_files(cli: &Cli) -> i32 {
    if cli.delete.is_empty() {
        eprintln!("/DELETE needs at least one path.");
        return EXIT_USAGE;
    }
    let passes = match cli.method {
        Some(1) => 1,
        Some(2) => 3,
        Some(3) => 7,
        Some(4) => 35,
        Some(other) => {
            eprintln!("Unknown overwrite method {other}. Use 1, 2, 3, or 4.");
            return EXIT_USAGE;
        }
        None => core_settings::load().secure_delete.passes(),
    };

    let mut targets = Vec::new();
    for raw in &cli.delete {
        match validate_delete_target(raw) {
            Ok(path) => targets.push(path),
            Err(error) => {
                eprintln!("Refusing {}: {error}", raw.display());
                return EXIT_USAGE;
            }
        }
    }

    if !cli.dry_run && !cli.yes {
        eprintln!("Refusing to delete without confirmation. Re-run with --yes, or use --dry-run.");
        return EXIT_USAGE;
    }

    let mut removed_bytes = 0u64;
    let mut failures = 0u32;
    for path in &targets {
        if cli.dry_run {
            println!("Would securely delete {}", paths::display_path(path));
            continue;
        }
        match wipe::delete_path(path, true, passes) {
            Ok(bytes) => {
                removed_bytes = removed_bytes.saturating_add(bytes);
                println!("Securely deleted {}", paths::display_path(path));
            }
            Err(error) => {
                failures += 1;
                eprintln!("Could not delete {}: {error}", paths::display_path(path));
            }
        }
    }

    if cli.dry_run {
        println!("Dry run only. Nothing was deleted.");
        return EXIT_OK;
    }
    println!(
        "Finished: {} securely deleted with {} overwrite pass{}.",
        bytes(removed_bytes),
        passes,
        if passes == 1 { "" } else { "es" }
    );
    if failures == 0 { EXIT_OK } else { EXIT_PARTIAL }
}

fn validate_delete_target(path: &Path) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(path).map_err(|error| format!("{error}"))?;
    if meta.file_type().is_symlink() || paths::is_reparse_point(path) {
        return Err("reparse points and links are not shredded".into());
    }
    let canonical = fs::canonicalize(path).map_err(|error| format!("{error}"))?;
    if canonical.parent().is_none() {
        return Err("drive roots are never shredded".into());
    }
    if let Some(reason) = paths::deny_reason(&canonical) {
        return Err(reason);
    }
    for name in ["USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP"] {
        if let Ok(value) = std::env::var(name) {
            if let Ok(root) = fs::canonicalize(&value) {
                if canonical == root {
                    return Err(format!("{name} is a protected root folder"));
                }
            }
        }
    }
    Ok(canonical)
}

fn create_restore_point(dry_run: bool) -> i32 {
    if dry_run {
        println!("Would create a System Restore point and exit.");
        return EXIT_OK;
    }
    if !util::is_admin() {
        eprintln!("Creating a System Restore point requires administrator rights.");
        return EXIT_ELEVATION;
    }
    match tools::create_restore_point("Clovaya: requested from the command line") {
        Ok(message) => {
            println!("{message}");
            EXIT_OK
        }
        Err(error) => {
            eprintln!("The restore point could not be created: {error}");
            EXIT_PARTIAL
        }
    }
}

fn print_info() -> i32 {
    let data = util::app_data_dir();
    println!("Clovaya {}", env!("CARGO_PKG_VERSION"));
    println!("Data folder:  {}", data.display());
    println!("Logs folder:  {}", util::logs_dir().display());
    println!("Backup folder: {}", util::backup_dir().display());
    println!("Rules folder: {}", util::rules_dir().display());
    println!("Rules revision: {}", rules::load_pack().revision);
    println!(
        "Administrator: {}",
        if util::is_admin() { "yes" } else { "no" }
    );
    EXIT_OK
}

fn launch_gui(token: &str) -> i32 {
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("Could not locate the Clovaya executable.");
        return EXIT_USAGE;
    };
    let Some(dir) = exe.parent() else {
        eprintln!("Could not locate the Clovaya application folder.");
        return EXIT_USAGE;
    };
    for name in ["Clovaya.exe", "clovaya-app.exe", "clovaya.exe"] {
        let candidate = dir.join(name);
        if candidate.is_file() {
            match Command::new(&candidate).arg(token).spawn() {
                Ok(_) => {
                    println!("Opened {}.", candidate.display());
                    return EXIT_OK;
                }
                Err(error) => {
                    eprintln!("Could not open {}: {error}", candidate.display());
                    return EXIT_PARTIAL;
                }
            }
        }
    }
    eprintln!(
        "The desktop app was not found next to this CLI. Open Clovaya and choose the screen from the sidebar."
    );
    EXIT_USAGE
}

fn bytes(value: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = value as f64;
    let mut unit = 0usize;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}
