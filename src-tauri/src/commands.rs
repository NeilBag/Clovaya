use std::cell::Cell;
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use clovaya_core::model::{
    Bootstrap, CleanPhase, CleanProgress, CleanReport, CloudReport, ContextMenuEntry, DiskAnalysis,
    DriverUpdateReport, DuplicateReport, EmptyFolderReport, Finding, HealthSummary, InstallReport,
    LargeFileReport, LogEntry, MonitorSnapshot, PortableAppsReport, RegistryFixReport,
    RegistryIssue, RegistryReport, RestorePoint, ScanReport, ScheduledTaskEntry, SchedulerSettings,
    SchedulerStatus, ServiceEntry, Settings, SoftwareUpdateReport, StartupEntry, UninstallEntry,
};
use clovaya_core::wipe::WipeProgress;
use clovaya_core::{
    browser, drivers, engine, health, monitor, paths, registry, scheduler, security,
    settings as core_settings, tools, updaters, util, wipe,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};

use crate::logging;
use crate::state::{AppState, save_last_scan};

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct HealthPayload {
    pub summary: HealthSummary,
    pub registry_issues: u64,
    pub startup_items: u64,
    pub running_apps: Vec<String>,
    pub notices: Vec<String>,
    pub is_admin: bool,
}

#[derive(Debug, Serialize)]
pub struct CleanPayload {
    pub report: CleanReport,
    pub notices: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct RegistryFixPayload {
    pub report: RegistryFixReport,
    pub remaining: u64,
}

#[derive(Debug, Serialize)]
pub struct SaveSettingsResult {
    pub settings: Settings,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct DuplicateDeleteResult {
    pub deleted: Vec<String>,
    pub failed: Vec<String>,
    pub saved_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct CloudCleanResult {
    pub bytes: u64,
    pub items: u64,
    pub message: String,
}

fn spawn_error<E: std::fmt::Display>(err: E) -> String {
    format!("The background task could not start: {err}")
}

#[tauri::command]
pub async fn bootstrap(state: State<'_, AppState>) -> Result<Bootstrap, String> {
    let mut settings = state
        .settings
        .lock()
        .map_err(|_| "Settings are temporarily unavailable.".to_string())?
        .clone();
    let scheduler_status = scheduler::status();
    settings.scheduler.task_exists = scheduler_status.exists;
    settings.scheduler.task_status = scheduler_status.status;
    settings.start_with_windows = crate::autostart::is_enabled();

    // Retention: quarantine batches older than 7 days are purged on launch.
    tools::quarantine_auto_purge(7);

    let system = Some(tools::system_info());
    let rules = state.rules.summary();
    let last_scan = state
        .last_scan
        .lock()
        .map_err(|_| "The last scan is temporarily unavailable.".to_string())?
        .clone();
    let monitor = state
        .monitor
        .lock()
        .map_err(|_| "Monitoring state is temporarily unavailable.".to_string())?
        .clone();

    Ok(Bootstrap {
        settings,
        system,
        rules,
        last_scan,
        monitor,
    })
}

#[tauri::command]
pub fn last_health(state: State<'_, AppState>) -> Result<Option<HealthPayload>, String> {
    state
        .last_health
        .lock()
        .map(|health| health.clone())
        .map_err(|_| "The last health check is temporarily unavailable.".to_string())
}

#[tauri::command]
pub async fn scan_health(state: State<'_, AppState>) -> Result<HealthPayload, String> {
    if state
        .scan_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("A scan is already running. Let it finish or cancel it first.".into());
    }
    state.scan_cancel.store(false, Ordering::SeqCst);

    let settings = state
        .settings
        .lock()
        .map_err(|_| "Settings are temporarily unavailable.".to_string())?
        .clone();
    let pack = state.rules.clone();
    let cancel = state.scan_cancel.clone();

    let result = tauri::async_runtime::spawn_blocking(move || {
        let report = engine::scan(engine::ScanRequest {
            pack: &pack,
            settings: &settings,
            selected_sections: None,
            cancel: &cancel,
        });
        let registry = registry::scan_registry();
        let startup = tools::list_startup();
        let processes = tools::list_processes(&HashSet::new());
        let browser_names = [
            "chrome.exe",
            "msedge.exe",
            "firefox.exe",
            "brave.exe",
            "opera.exe",
            "opera_gx.exe",
            "vivaldi.exe",
            "iexplore.exe",
            "thunderbird.exe",
        ];
        let mut running = BTreeSet::new();
        for process in processes {
            let name = process.name.to_ascii_lowercase();
            if browser_names.contains(&name.as_str()) {
                let label = name
                    .trim_end_matches(".exe")
                    .split(['_', '-'])
                    .map(|part| {
                        let mut chars = part.chars();
                        match chars.next() {
                            Some(first) => {
                                format!("{}{}", first.to_ascii_uppercase(), chars.as_str())
                            }
                            None => String::new(),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                running.insert(label);
            }
        }
        let extra_advanced = registry.issues.len() as u64
            + startup.iter().filter(|item| item.enabled).count() as u64;
        let summary = health::summarize_with_advanced(&report, extra_advanced);
        let mut notices = Vec::new();
        if !report.skipped.is_empty() {
            notices.push(format!(
                "{} categories were skipped because their app or Windows version was not found.",
                report.skipped.len()
            ));
        }
        if !report.errors.is_empty() {
            notices.push(format!(
                "{} items could not be read. They were left alone.",
                report.errors.len()
            ));
        }
        if !registry.errors.is_empty() {
            notices.push(format!(
                "{} registry areas could not be read.",
                registry.errors.len()
            ));
        }
        HealthPayload {
            summary,
            registry_issues: registry.issues.len() as u64,
            startup_items: startup.iter().filter(|item| item.enabled).count() as u64,
            running_apps: running.into_iter().collect(),
            notices,
            is_admin: util::is_admin(),
        }
    })
    .await;

    state.scan_running.store(false, Ordering::SeqCst);
    let payload = result.map_err(spawn_error)?;

    if let Ok(mut last_scan) = state.last_scan.lock() {
        *last_scan = Some(payload.summary.report.clone());
    }
    save_last_scan(&payload.summary.report);
    if let Ok(mut last_health) = state.last_health.lock() {
        *last_health = Some(payload.clone());
    }
    crate::state::save_last_health(&payload);
    logging::scan(&payload.summary.report);
    Ok(payload)
}

#[tauri::command]
pub async fn scan_custom(
    state: State<'_, AppState>,
    sections: Vec<String>,
) -> Result<ScanReport, String> {
    if sections.is_empty() {
        return Err("Select at least one category to analyze.".into());
    }
    if state
        .scan_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("A scan is already running. Let it finish or cancel it first.".into());
    }
    state.scan_cancel.store(false, Ordering::SeqCst);

    let settings = state
        .settings
        .lock()
        .map_err(|_| "Settings are temporarily unavailable.".to_string())?
        .clone();
    let pack = state.rules.clone();
    let selected: BTreeSet<String> = sections.into_iter().collect();
    let cancel = state.scan_cancel.clone();

    let result = tauri::async_runtime::spawn_blocking(move || {
        engine::scan(engine::ScanRequest {
            pack: &pack,
            settings: &settings,
            selected_sections: Some(&selected),
            cancel: &cancel,
        })
    })
    .await;

    state.scan_running.store(false, Ordering::SeqCst);
    let report = result.map_err(spawn_error)?;
    if let Ok(mut last_scan) = state.last_scan.lock() {
        *last_scan = Some(report.clone());
    }
    save_last_scan(&report);
    logging::scan(&report);
    Ok(report)
}

#[tauri::command]
pub async fn cancel_scan(state: State<'_, AppState>) -> Result<(), String> {
    state.scan_cancel.store(true, Ordering::SeqCst);
    logging::write("info", "Scan cancellation requested.");
    Ok(())
}

#[tauri::command]
pub async fn clean(
    app: AppHandle,
    state: State<'_, AppState>,
    scan_id: String,
    ids: Vec<String>,
    dry_run: Option<bool>,
) -> Result<CleanPayload, String> {
    if ids.is_empty() {
        return Err("Nothing is selected for cleaning.".into());
    }
    if state
        .clean_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("A clean is already running.".into());
    }

    let report = state
        .last_scan
        .lock()
        .map_err(|_| "The reviewed scan is temporarily unavailable.".to_string())?
        .clone()
        .ok_or_else(|| "There is no reviewed scan to clean. Analyze again.".to_string())?;
    if report.id != scan_id {
        state.clean_running.store(false, Ordering::SeqCst);
        return Err("The reviewed scan is no longer current. Analyze again.".into());
    }

    let selected: HashSet<String> = ids.into_iter().collect();
    let selected_findings: Vec<Finding> = report
        .findings
        .iter()
        .filter(|finding| selected.contains(&finding.id))
        .cloned()
        .collect();
    if selected_findings.is_empty() {
        state.clean_running.store(false, Ordering::SeqCst);
        return Err("None of the selected items are still in the reviewed scan.".into());
    }

    let settings = state
        .settings
        .lock()
        .map_err(|_| "Settings are temporarily unavailable.".to_string())?
        .clone();
    let cancel = state.clean_cancel.clone();
    cancel.store(false, Ordering::SeqCst);
    let dry_run = dry_run.unwrap_or(settings.clean_default_dry_run);
    if dry_run {
        let mut removed_bytes = 0u64;
        let mut removed_items = 0u64;
        let mut results = Vec::new();
        for f in &selected_findings {
            removed_bytes = removed_bytes.saturating_add(f.bytes);
            removed_items = removed_items.saturating_add(f.items);
            results.push(clovaya_core::model::CleanItemResult {
                finding_id: f.id.clone(),
                display: f.display.clone(),
                section_name: f.section_name.clone(),
                status: "would-remove".into(),
                bytes: f.bytes,
                items: f.items,
                message: Some("Dry run: not removed.".into()),
            });
        }
        state.clean_running.store(false, Ordering::SeqCst);
        return Ok(CleanPayload {
            report: clovaya_core::model::CleanReport {
                id: format!("dry-{}", clovaya_core::util::timestamp_compact()),
                started: clovaya_core::util::now_iso(),
                finished: clovaya_core::util::now_iso(),
                duration_ms: 0,
                removed_bytes,
                removed_items,
                failed: Vec::new(),
                results,
                log_path: None,
                cancelled: false,
                quarantine_batch: None,
            },
            notices: vec!["Dry run: nothing was removed.".into()],
        });
    }

    let create_restore = settings.create_restore_point
        && selected_findings
            .iter()
            .any(|finding| finding.risk != clovaya_core::model::Risk::Safe);
    let total = selected_findings.len();
    if create_restore {
        let _ = app.emit(
            "clean-progress",
            &CleanProgress {
                phase: CleanPhase::Restore,
                done: 0,
                total,
                bytes: 0,
                current: "Creating a System Restore point before cleaning.".into(),
            },
        );
    }

    let quarantine_dir = if settings.quarantine_deleted {
        Some(util::quarantine_dir())
    } else {
        None
    };
    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut notices = Vec::new();
        if create_restore {
            if util::is_admin() {
                match tools::create_restore_point("Clovaya: before an advanced clean") {
                    Ok(_) => notices.push("A System Restore point was created before cleaning.".into()),
                    Err(error) => notices.push(format!(
                        "The restore point could not be created. Review the remaining items before continuing: {error}"
                    )),
                }
            } else {
                notices.push(
                    "No restore point was created because Clovaya is not running as administrator."
                        .into(),
                );
            }
        }
        let last_emit: Cell<Option<Instant>> = Cell::new(None);
        let progress = |p: CleanProgress| {
            let now = Instant::now();
            let first = last_emit.get().is_none();
            if p.done >= p.total
                || first
                || now.duration_since(last_emit.get().unwrap()) >= Duration::from_millis(80)
            {
                last_emit.set(Some(now));
                let _ = app.emit("clean-progress", &p);
            }
        };
        let report = engine::clean(&report, &selected, &settings, &cancel, &progress, quarantine_dir);
        (report, notices)
    })
    .await;

    state.clean_running.store(false, Ordering::SeqCst);
    let (clean_report, mut notices) = result.map_err(spawn_error)?;
    if clean_report.cancelled {
        notices.push(
            "Cleaning was stopped before every selected item was removed. The reviewed scan is still open."
                .into(),
        );
    } else {
        state.clear_last_scan();
        if let Ok(mut last_health) = state.last_health.lock() {
            *last_health = None;
        }
    }
    logging::clean(&clean_report);
    Ok(CleanPayload {
        report: clean_report,
        notices,
    })
}

#[tauri::command]
pub async fn cancel_clean(state: State<'_, AppState>) -> Result<(), String> {
    state.clean_cancel.store(true, Ordering::SeqCst);
    logging::write("info", "Clean cancellation requested.");
    Ok(())
}

#[tauri::command]
pub async fn scan_registry(state: State<'_, AppState>) -> Result<RegistryReport, String> {
    if state
        .scan_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("A scan is already running. Let it finish or cancel it first.".into());
    }
    state.scan_cancel.store(false, Ordering::SeqCst);
    let report = tauri::async_runtime::spawn_blocking(registry::scan_registry)
        .await
        .map_err(spawn_error)?;
    state.scan_running.store(false, Ordering::SeqCst);
    if let Ok(mut last) = state.last_registry.lock() {
        *last = Some(report.clone());
    }
    logging::write(
        "info",
        format!(
            "Registry scan finished: {} issues in {} keys ({} ms).",
            report.issues.len(),
            report.scanned_keys,
            report.duration_ms
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn fix_registry(
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<RegistryFixPayload, String> {
    let selected: HashSet<String> = ids.into_iter().collect();
    if selected.is_empty() {
        return Err("Select at least one registry issue to fix.".into());
    }
    let report = state
        .last_registry
        .lock()
        .map_err(|_| "The registry scan is temporarily unavailable.".to_string())?
        .clone()
        .ok_or_else(|| "Scan the registry before fixing anything.".to_string())?;
    let issues: Vec<RegistryIssue> = report
        .issues
        .iter()
        .filter(|issue| selected.contains(&issue.id) && issue.fixable)
        .cloned()
        .collect();
    if issues.is_empty() {
        return Err("None of the selected registry issues can be fixed safely.".into());
    }
    let fixed_ids: HashSet<String> = issues.iter().map(|issue| issue.id.clone()).collect();
    let fix = tauri::async_runtime::spawn_blocking(move || registry::fix_issues(&issues))
        .await
        .map_err(spawn_error)?;

    let remaining = if fix.backup_path.is_some() && fix.fixed > 0 {
        if let Ok(mut last) = state.last_registry.lock() {
            if let Some(current) = last.as_mut() {
                current
                    .issues
                    .retain(|issue| !fixed_ids.contains(&issue.id));
            }
            last.as_ref()
                .map(|current| current.issues.len() as u64)
                .unwrap_or(0)
        } else {
            0
        }
    } else {
        report.issues.len() as u64
    };

    logging::write(
        "info",
        format!(
            "Registry fix: {} fixed, {} failures, backup {}.",
            fix.fixed,
            fix.failed.len(),
            fix.backup_path.as_deref().unwrap_or("not written")
        ),
    );
    Ok(RegistryFixPayload {
        report: fix,
        remaining,
    })
}

#[tauri::command]
pub async fn save_settings(
    state: State<'_, AppState>,
    mut settings: Settings,
) -> Result<SaveSettingsResult, String> {
    let mut warnings = Vec::new();
    core_settings::validate(&mut settings);

    if !matches!(
        settings.default_screen.as_str(),
        "health" | "custom" | "registry" | "tools" | "options"
    ) {
        settings.default_screen = "health".into();
    }
    if settings.webview_zoom < 0.8 || settings.webview_zoom > 2.0 {
        settings.webview_zoom = 1.0;
    }

    let wanted_autostart = settings.start_with_windows;
    if let Err(error) = crate::autostart::set_enabled(wanted_autostart) {
        warnings.push(error);
        settings.start_with_windows = crate::autostart::is_enabled();
    }

    core_settings::save(&settings)?;
    {
        let mut guard = state
            .settings
            .lock()
            .map_err(|_| "Settings are temporarily unavailable.".to_string())?;
        *guard = settings.clone();
    }
    logging::write("info", "Settings saved.");
    Ok(SaveSettingsResult { settings, warnings })
}

#[derive(Debug, Serialize)]
pub struct BrowserProfileView {
    pub browser_id: String,
    pub browser_name: String,
    pub family: String,
    pub name: String,
    pub root: String,
}

#[tauri::command]
pub async fn browser_profiles() -> Result<Vec<BrowserProfileView>, String> {
    Ok(browser::all_profiles()
        .into_iter()
        .map(|profile| BrowserProfileView {
            browser_id: profile.browser_id.to_string(),
            browser_name: profile.browser_name.to_string(),
            family: format!("{:?}", profile.family),
            name: profile.name,
            root: profile.root.to_string_lossy().to_string(),
        })
        .collect())
}

#[tauri::command]
pub async fn tools_uninstallers() -> Result<Vec<UninstallEntry>, String> {
    tauri::async_runtime::spawn_blocking(|| tools::enrich_uninstallers(tools::list_uninstallers()))
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_uninstall(id: String, quiet: bool) -> Result<String, String> {
    let entry = tools::list_uninstallers()
        .into_iter()
        .find(|entry| entry.id == id)
        .ok_or_else(|| "That program is no longer in the uninstall list.".to_string())?;
    let message = tools::uninstall(&entry, quiet)?;
    logging::write(
        "info",
        format!("Uninstaller launched: {} ({id}).", entry.name),
    );
    Ok(message)
}

#[tauri::command]
pub async fn tools_delete_uninstall_entry(id: String) -> Result<(), String> {
    let entry = tools::list_uninstallers()
        .into_iter()
        .find(|entry| entry.id == id)
        .ok_or_else(|| "That program is no longer in the uninstall list.".to_string())?;
    tools::delete_uninstall_entry(&entry)?;
    logging::write(
        "info",
        format!("Removed orphaned uninstall entry: {} ({id}).", entry.name),
    );
    Ok(())
}

#[tauri::command]
pub async fn tools_startup() -> Result<Vec<StartupEntry>, String> {
    tauri::async_runtime::spawn_blocking(tools::list_startup)
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_set_startup(id: String, enabled: bool) -> Result<(), String> {
    let entry = tools::list_startup()
        .into_iter()
        .find(|entry| entry.id == id)
        .ok_or_else(|| "That startup item no longer exists.".to_string())?;
    tools::set_startup_enabled(&entry, enabled)?;
    logging::write(
        "info",
        format!(
            "Startup item {}: {}.",
            if enabled { "enabled" } else { "disabled" },
            entry.name
        ),
    );
    Ok(())
}

#[tauri::command]
pub async fn tools_delete_startup(id: String) -> Result<(), String> {
    let entry = tools::list_startup()
        .into_iter()
        .find(|entry| entry.id == id)
        .ok_or_else(|| "That startup item no longer exists.".to_string())?;
    tools::delete_startup(&entry)?;
    logging::write("info", format!("Startup item removed: {}.", entry.name));
    Ok(())
}

#[tauri::command]
pub async fn tools_plugins() -> Result<Vec<clovaya_core::model::PluginEntry>, String> {
    tauri::async_runtime::spawn_blocking(tools::list_plugins)
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_disk_analyze(root: String) -> Result<DiskAnalysis, String> {
    if root.trim().is_empty() {
        return Err("Choose a folder to analyze.".into());
    }
    let path = std::path::PathBuf::from(&root);
    if !path.is_dir() {
        return Err("That folder is not available.".into());
    }
    tauri::async_runtime::spawn_blocking(move || tools::analyze_disk(&root))
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_large_files(
    roots: Vec<String>,
    min_size: u64,
    older_than_days: u64,
    top_n: usize,
) -> Result<LargeFileReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        tools::find_large_files(roots, min_size, older_than_days, top_n)
    })
    .await
    .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_empty_folders(
    roots: Vec<String>,
    keep_hidden: Option<bool>,
) -> Result<EmptyFolderReport, String> {
    let keep_hidden = keep_hidden.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || tools::find_empty_folders(roots, keep_hidden))
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_delete_empty_folders(paths: Vec<String>) -> Result<u64, String> {
    let result = tauri::async_runtime::spawn_blocking(move || tools::delete_empty_folders(paths))
        .await
        .map_err(spawn_error)?;
    result
}

#[tauri::command]
pub async fn tools_search_index_size() -> Result<u64, String> {
    Ok(
        tauri::async_runtime::spawn_blocking(|| tools::search_index_size())
            .await
            .map_err(spawn_error)?,
    )
}

#[tauri::command]
pub async fn tools_rebuild_search_index() -> Result<String, String> {
    let result = tauri::async_runtime::spawn_blocking(|| tools::rebuild_search_index())
        .await
        .map_err(spawn_error)?;
    result
}

#[tauri::command]
pub async fn tools_clean_windows_update_cache() -> Result<u64, String> {
    tauri::async_runtime::spawn_blocking(|| tools::clean_windows_update_cache())
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_cleanup_winsxs(
    app: AppHandle,
    reset_base: bool,
    state: State<'_, AppState>,
) -> Result<String, String> {
    state.winsxs_cancel.store(false, Ordering::SeqCst);
    let cancel = state.winsxs_cancel.clone();
    tauri::async_runtime::spawn_blocking(move || {
        tools::cleanup_winsxs_with_cancel(reset_base, &cancel, &|percent| {
            let _ = app.emit("winsxs-progress", percent);
        })
    })
    .await
    .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_cancel_winsxs(state: State<'_, AppState>) -> Result<(), String> {
    state.winsxs_cancel.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub async fn tools_find_broken_shortcuts(roots: Vec<String>) -> Result<Vec<String>, String> {
    Ok(
        tauri::async_runtime::spawn_blocking(move || tools::find_broken_shortcuts(roots))
            .await
            .map_err(spawn_error)?,
    )
}

#[tauri::command]
pub async fn tools_delete_broken_shortcuts(paths: Vec<String>) -> Result<u64, String> {
    tauri::async_runtime::spawn_blocking(move || tools::delete_broken_shortcuts(paths))
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_context_menu() -> Result<Vec<ContextMenuEntry>, String> {
    Ok(
        tauri::async_runtime::spawn_blocking(|| tools::list_context_menu())
            .await
            .map_err(spawn_error)?,
    )
}

#[tauri::command]
pub async fn tools_services() -> Result<Vec<ServiceEntry>, String> {
    Ok(
        tauri::async_runtime::spawn_blocking(|| tools::list_services())
            .await
            .map_err(spawn_error)?,
    )
}

#[tauri::command]
pub async fn tools_scheduled_tasks() -> Result<Vec<ScheduledTaskEntry>, String> {
    Ok(
        tauri::async_runtime::spawn_blocking(|| tools::list_scheduled_tasks())
            .await
            .map_err(spawn_error)?,
    )
}

#[tauri::command]
pub async fn tools_quarantine_list() -> Result<Vec<clovaya_core::model::QuarantineBatch>, String> {
    Ok(
        tauri::async_runtime::spawn_blocking(|| tools::quarantine_list())
            .await
            .map_err(spawn_error)?,
    )
}

#[tauri::command]
pub async fn tools_quarantine_restore(batch_id: String) -> Result<u64, String> {
    tauri::async_runtime::spawn_blocking(move || tools::quarantine_restore(&batch_id))
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_quarantine_purge(batch_id: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || tools::quarantine_purge(&batch_id))
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_quarantine_auto_purge(days: u64) {
    tauri::async_runtime::spawn_blocking(move || tools::quarantine_auto_purge(days))
        .await
        .ok();
}

#[tauri::command]
pub async fn tools_cookie_allowlist_export(
    path: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let guard = state
        .settings
        .lock()
        .map_err(|_| "Settings unavailable".to_string())?;
    let json = serde_json::to_string_pretty(&guard.cookies_to_save).map_err(|e| e.to_string())?;
    drop(guard);
    if path.trim().is_empty() {
        return Err("Choose a destination file for the allowlist export.".into());
    }
    let mut target = PathBuf::from(path.trim());
    if target
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("json"))
        != Some(true)
    {
        target.set_extension("json");
    }
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Could not create {}: {e}", parent.display()))?;
    }
    std::fs::write(&target, json).map_err(|e| format!("Could not write {}: {e}", target.display()))
}

#[tauri::command]
pub async fn tools_cookie_allowlist_import(
    path: String,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let imported: Vec<clovaya_core::model::CookieEntry> =
        serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let count = imported.len();
    {
        let mut guard = state
            .settings
            .lock()
            .map_err(|_| "Settings unavailable".to_string())?;
        for c in imported {
            if !guard.cookies_to_save.iter().any(|x| x.url == c.url) {
                guard.cookies_to_save.push(c);
            }
        }
        core_settings::save(&guard).map_err(|e| e.to_string())?;
    }
    Ok(count)
}

#[tauri::command]
pub async fn tools_battery_report() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| tools::battery_report())
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_minidump_scan() -> Result<Vec<clovaya_core::model::MinidumpEntry>, String> {
    Ok(
        tauri::async_runtime::spawn_blocking(|| tools::minidump_scan())
            .await
            .map_err(spawn_error)?,
    )
}

#[tauri::command]
pub async fn tools_disk_health() -> Result<String, String> {
    Ok(
        tauri::async_runtime::spawn_blocking(|| tools::disk_health())
            .await
            .map_err(spawn_error)?,
    )
}

#[tauri::command]
pub async fn tools_startup_impact() -> Result<Vec<(String, u64)>, String> {
    Ok(
        tauri::async_runtime::spawn_blocking(|| tools::startup_impact_report())
            .await
            .map_err(spawn_error)?,
    )
}

#[tauri::command]
pub async fn tools_hosts_view() -> Result<String, String> {
    Ok(tauri::async_runtime::spawn_blocking(|| tools::hosts_view())
        .await
        .map_err(spawn_error)?)
}

#[tauri::command]
pub async fn tools_dns_flush() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(|| tools::dns_flush())
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_windows_privacy_traces() -> Result<Vec<clovaya_core::model::PrivacyTrace>, String>
{
    Ok(
        tauri::async_runtime::spawn_blocking(|| tools::windows_privacy_traces())
            .await
            .map_err(spawn_error)?,
    )
}

#[tauri::command]
pub async fn tools_scan_history_list() -> Result<Vec<String>, String> {
    Ok(
        tauri::async_runtime::spawn_blocking(|| tools::scan_history_list())
            .await
            .map_err(spawn_error)?,
    )
}

#[tauri::command]
pub async fn tools_scan_history_read(path: String) -> Result<ScanReport, String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<ScanReport, String> {
        let root = util::app_data_dir().join("scans");
        let target = std::path::PathBuf::from(&path);
        // Only allow files inside the scan-history folder.
        let canonical_root = root.canonicalize().map_err(|e| e.to_string())?;
        let canonical_target = target.canonicalize().map_err(|e| e.to_string())?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err("That file is not in the scan history folder.".into());
        }
        let text = std::fs::read_to_string(&canonical_target).map_err(|e| e.to_string())?;
        serde_json::from_str(&text).map_err(|e| e.to_string())
    })
    .await
    .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_scan_history_delete(path: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || -> Result<(), String> {
        let root = util::app_data_dir().join("scans");
        let target = std::path::PathBuf::from(&path);
        let canonical_root = root.canonicalize().map_err(|e| e.to_string())?;
        let canonical_target = target.canonicalize().map_err(|e| e.to_string())?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err("That file is not in the scan history folder.".into());
        }
        std::fs::remove_file(&canonical_target).map_err(|e| e.to_string())
    })
    .await
    .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_scan_history_export_csv(
    path: String,
    output_path: String,
) -> Result<String, String> {
    let report = tools_scan_history_read(path).await?;
    let mut csv = String::from("section_key,section_name,category,bytes,items,finding_count\n");
    for section in &report.sections {
        csv.push_str(&format!(
            "{},{},{},{},{},{}\n",
            section.section_key,
            section.section_name,
            section.category,
            section.bytes,
            section.items,
            section.finding_count
        ));
    }
    let output = output_path.trim();
    if output.is_empty() {
        return Err("Choose a destination file for the CSV export.".into());
    }
    let mut target = PathBuf::from(output);
    if target
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("csv"))
        != Some(true)
    {
        target.set_extension("csv");
    }
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Could not create {}: {e}", parent.display()))?;
    }
    std::fs::write(&target, csv)
        .map_err(|e| format!("Could not write {}: {e}", target.display()))?;
    let target = target.to_string_lossy().to_string();
    Ok(target)
}

#[tauri::command]
pub async fn tools_scan_history_diff(
    current: String,
    previous: String,
) -> Result<Vec<(String, u64, u64)>, String> {
    let now = tools_scan_history_read(current).await?;
    let before = tools_scan_history_read(previous).await?;
    let mut out = Vec::new();
    for section in &now.sections {
        let old_bytes = before
            .sections
            .iter()
            .find(|s| s.section_key == section.section_key)
            .map(|s| s.bytes)
            .unwrap_or(0);
        out.push((section.section_name.clone(), old_bytes, section.bytes));
    }
    for section in &before.sections {
        if !now
            .sections
            .iter()
            .any(|s| s.section_key == section.section_key)
        {
            out.push((section.section_name.clone(), section.bytes, 0));
        }
    }
    out.sort_by(|a, b| b.2.cmp(&a.2));
    Ok(out)
}

#[tauri::command]
pub async fn rules_save(text: String, filename: String) -> Result<String, String> {
    let errors = clovaya_core::rules::validate_text(&text);
    if !errors.is_empty() {
        return Err(errors.join(" "));
    }
    let trimmed = filename.trim();
    if trimmed.is_empty() {
        return Err("Enter a file name for the rule pack.".into());
    }
    // The name must be a single plain file name inside the Rules folder: no
    // folders, drive prefixes, or parent-directory hops.
    if trimmed.contains(['/', '\\', ':', '\0']) || trimmed == "." || trimmed == ".." {
        return Err("Enter a plain file name without folders (for example, my-rules.ini).".into());
    }
    let name = if trimmed.to_ascii_lowercase().ends_with(".ini") {
        trimmed.to_string()
    } else {
        format!("{trimmed}.ini")
    };
    let dir = util::rules_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let target = dir.join(&name);
    std::fs::write(&target, text).map_err(|e| e.to_string())?;
    logging::write("info", format!("Rule pack saved to {}.", target.display()));
    Ok(target.to_string_lossy().to_string())
}

#[tauri::command]
pub async fn rules_validate(text: String) -> Result<Vec<String>, String> {
    Ok(clovaya_core::rules::validate_text(&text))
}

#[tauri::command]
pub async fn rules_dry_run(text: String, state: State<'_, AppState>) -> Result<String, String> {
    let errors = clovaya_core::rules::validate_text(&text);
    if !errors.is_empty() {
        return Err(errors.join(" "));
    }
    let pack = clovaya_core::rules::parse_text(&text);
    let settings = state
        .settings
        .lock()
        .map_err(|_| "Settings unavailable".to_string())?
        .clone();
    if pack.sections.is_empty() {
        return Ok("Dry run: the pack has no sections.".into());
    }
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let report = clovaya_core::engine::scan(clovaya_core::engine::ScanRequest {
        pack: &pack,
        settings: &settings,
        selected_sections: None,
        cancel: &cancel,
    });
    Ok(format!(
        "Dry run: {} sections, {} findings, {} would be removed (read-only, nothing deleted).",
        report.sections.len(),
        report.findings.len(),
        clovaya_core::util::format_bytes(report.selected_bytes)
    ))
}

#[tauri::command]
pub async fn tools_export_diagnostics(
    output_path: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let settings = state
        .settings
        .lock()
        .map_err(|_| "Settings unavailable".to_string())?
        .clone();
    let system = tools::system_info();
    tauri::async_runtime::spawn_blocking(move || {
        let dir = std::env::temp_dir().join("clovaya-diagnostics");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        // settings (redacted: drop excludes paths? keep as-is, user-initiated)
        let s = serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("settings.json"), s).map_err(|e| e.to_string())?;
        let si = serde_json::to_string_pretty(&system).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("system.json"), si).map_err(|e| e.to_string())?;
        // logs
        let logs = util::logs_dir();
        if logs.exists() {
            let dest = dir.join("logs");
            let _ = std::fs::create_dir_all(&dest);
            if let Ok(entries) = std::fs::read_dir(&logs) {
                for e in entries.flatten() {
                    let _ = std::fs::copy(e.path(), dest.join(e.file_name()));
                }
            }
        }
        // zip via PowerShell
        let output_path = output_path.trim();
        if output_path.is_empty() {
            return Err("Choose a destination file for the diagnostics bundle.".into());
        }
        let mut target = std::path::PathBuf::from(output_path);
        if target
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("zip"))
            != Some(true)
        {
            target.set_extension("zip");
        }
        if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Could not create {}: {e}", parent.display()))?;
        }
        let target = target.to_string_lossy().to_string();
        let script = format!(
            "Compress-Archive -Path '{}' -DestinationPath '{}' -Force",
            dir.to_string_lossy().replace('\'', "''"),
            target.replace('\'', "''")
        );
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", &script])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(target)
    })
    .await
    .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_portable_apps(roots: Vec<String>) -> Result<PortableAppsReport, String> {
    tauri::async_runtime::spawn_blocking(move || tools::detect_portable_apps(roots))
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_find_duplicates(
    state: State<'_, AppState>,
    roots: Vec<String>,
    min_size: u64,
) -> Result<DuplicateReport, String> {
    if roots.is_empty() {
        return Err("Choose at least one folder to search.".into());
    }
    for root in &roots {
        if !Path::new(root).is_dir() {
            return Err(format!("{root} is not an available folder."));
        }
    }
    let min_size = min_size.max(1);
    let report =
        tauri::async_runtime::spawn_blocking(move || tools::find_duplicates(roots, min_size))
            .await
            .map_err(spawn_error)?;
    if let Ok(mut last) = state.last_duplicates.lock() {
        *last = Some(report.clone());
    }
    logging::write(
        "info",
        format!(
            "Duplicate search finished: {} groups, {} wasted bytes.",
            report.groups.len(),
            report.wasted_bytes
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn tools_delete_duplicates(
    state: State<'_, AppState>,
    keep_path: String,
    delete_paths: Vec<String>,
) -> Result<DuplicateDeleteResult, String> {
    if delete_paths.is_empty() {
        return Err("No duplicate files were selected.".into());
    }
    let report = state
        .last_duplicates
        .lock()
        .map_err(|_| "The duplicate report is temporarily unavailable.".to_string())?
        .clone()
        .ok_or_else(|| "Search for duplicates again before removing files.".to_string())?;
    let keep_norm = normalize_path(&keep_path);
    let group = report
        .groups
        .iter()
        .find(|group| {
            group
                .files
                .iter()
                .any(|file| normalize_path(&file.path) == keep_norm)
        })
        .ok_or_else(|| "The kept file is not part of the reviewed duplicate groups.".to_string())?;
    let group_paths: HashSet<String> = group
        .files
        .iter()
        .map(|file| normalize_path(&file.path))
        .collect();
    let mut unique = HashSet::new();
    let mut targets = Vec::new();
    for path in delete_paths {
        let normalized = normalize_path(&path);
        if normalized == keep_norm {
            return Err("Clovaya will not delete the copy you chose to keep.".into());
        }
        if !group_paths.contains(&normalized) {
            return Err("One of the selected files is not in the reviewed duplicate group.".into());
        }
        if unique.insert(normalized) {
            targets.push(path);
        }
    }
    let settings = state
        .settings
        .lock()
        .map_err(|_| "Settings are temporarily unavailable.".to_string())?
        .clone();
    let secure = settings.secure_delete_files;
    let passes = settings.secure_delete.passes();
    let result = tauri::async_runtime::spawn_blocking(move || {
        let mut deleted = Vec::new();
        let mut failed = Vec::new();
        let mut saved = 0u64;
        for path in targets {
            if let Some(reason) = paths::deny_reason(Path::new(&path)) {
                failed.push(format!("{path}: {reason}"));
                continue;
            }
            match wipe::delete_path(Path::new(&path), secure, passes) {
                Ok(bytes) => {
                    saved = saved.saturating_add(bytes);
                    deleted.push(path);
                }
                Err(error) => failed.push(format!("{path}: {error}")),
            }
        }
        DuplicateDeleteResult {
            deleted,
            failed,
            saved_bytes: saved,
        }
    })
    .await
    .map_err(spawn_error)?;
    logging::write(
        "info",
        format!(
            "Duplicate removal: {} deleted, {} failed, {} bytes.",
            result.deleted.len(),
            result.failed.len(),
            result.saved_bytes
        ),
    );
    Ok(result)
}

#[tauri::command]
pub async fn tools_restore_points() -> Result<Vec<RestorePoint>, String> {
    tauri::async_runtime::spawn_blocking(tools::list_restore_points)
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_create_restore_point(description: String) -> Result<String, String> {
    let description = description.trim().to_string();
    if description.is_empty() {
        return Err("Give the restore point a short description.".into());
    }
    let result =
        tauri::async_runtime::spawn_blocking(move || tools::create_restore_point(&description))
            .await
            .map_err(spawn_error)??;
    logging::write("info", "A System Restore point was created.");
    Ok(result)
}

#[tauri::command]
pub async fn tools_delete_restore_point(sequence: u32) -> Result<(), String> {
    let result =
        tauri::async_runtime::spawn_blocking(move || tools::delete_restore_point(sequence))
            .await
            .map_err(spawn_error)??;
    logging::write("info", format!("Deleted restore point {sequence}."));
    Ok(result)
}

#[tauri::command]
pub async fn tools_cloud_scan() -> Result<CloudReport, String> {
    tauri::async_runtime::spawn_blocking(tools::scan_cloud)
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_cloud_clean(finding: Finding) -> Result<CloudCleanResult, String> {
    // Never act on a path supplied by the caller. Re-run the cloud scan and look
    // the reviewed item up by id, so only a cache folder Clovaya itself detected
    // can be cleaned.
    let (bytes, items, message) = tauri::async_runtime::spawn_blocking(move || {
        let report = tools::scan_cloud();
        let reviewed = report
            .findings
            .into_iter()
            .find(|item| item.id == finding.id)
            .ok_or_else(|| {
                "That cloud cache is no longer in the scanned list. Scan again.".to_string()
            })?;
        tools::clean_cloud(&reviewed)
    })
    .await
    .map_err(spawn_error)??;
    logging::write(
        "info",
        format!("Cloud cache clean: {items} items, {bytes} bytes. {message}"),
    );
    Ok(CloudCleanResult {
        bytes,
        items,
        message,
    })
}

#[tauri::command]
pub async fn tools_processes(
    state: State<'_, AppState>,
) -> Result<Vec<clovaya_core::model::ProcessEntry>, String> {
    let suspended = state
        .suspended
        .lock()
        .map_err(|_| "The suspended process list is temporarily unavailable.".to_string())?
        .clone();
    tauri::async_runtime::spawn_blocking(move || tools::list_processes(&suspended))
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_suspend_process(state: State<'_, AppState>, pid: u32) -> Result<(), String> {
    let processes = tools::list_processes(&HashSet::new());
    let process = processes
        .into_iter()
        .find(|process| process.pid == pid)
        .ok_or_else(|| "That process is no longer running.".to_string())?;
    if !process.safe_to_suspend {
        return Err(format!(
            "Clovaya will not suspend {}: {}",
            process.name, process.reason
        ));
    }
    tools::suspend_process(pid)?;
    state
        .suspended
        .lock()
        .map_err(|_| "The suspended process list is temporarily unavailable.".to_string())?
        .insert(pid);
    logging::write(
        "info",
        format!("Suspended process {pid} ({}).", process.name),
    );
    Ok(())
}

#[tauri::command]
pub async fn tools_resume_process(state: State<'_, AppState>, pid: u32) -> Result<(), String> {
    tools::resume_process(pid)?;
    state
        .suspended
        .lock()
        .map_err(|_| "The suspended process list is temporarily unavailable.".to_string())?
        .remove(&pid);
    logging::write("info", format!("Resumed process {pid}."));
    Ok(())
}

#[tauri::command]
pub async fn tools_resume_all(state: State<'_, AppState>) -> Result<u64, String> {
    let pids: Vec<u32> = state
        .suspended
        .lock()
        .map_err(|_| "The suspended process list is temporarily unavailable.".to_string())?
        .iter()
        .copied()
        .collect();
    let mut count = 0u64;
    for pid in pids {
        if tools::resume_process(pid).is_ok() {
            if let Ok(mut set) = state.suspended.lock() {
                set.remove(&pid);
            }
            count += 1;
        }
    }
    logging::write("info", format!("Resumed {count} suspended processes."));
    Ok(count)
}

#[tauri::command]
pub async fn tools_software_scan() -> Result<SoftwareUpdateReport, String> {
    tauri::async_runtime::spawn_blocking(updaters::scan_software)
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_software_install(
    app: AppHandle,
    ids: Vec<String>,
    windows_update_ids: Vec<String>,
) -> Result<InstallReport, String> {
    if ids.is_empty() && windows_update_ids.is_empty() {
        return Err("Select at least one update.".into());
    }
    let report = tauri::async_runtime::spawn_blocking(move || {
        updaters::install_software_with_progress(&ids, &windows_update_ids, &|progress| {
            let _ = app.emit("update-progress", &progress);
        })
    })
    .await
    .map_err(spawn_error)?;
    logging::write(
        "info",
        format!(
            "Software update: {} installed, {} failed.",
            report.ok,
            report.failed.len()
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn tools_driver_scan() -> Result<DriverUpdateReport, String> {
    tauri::async_runtime::spawn_blocking(updaters::scan_drivers)
        .await
        .map_err(spawn_error)
}

// ---------------------------------------------------------------------------
// Driver catalogue (LOLDrivers)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn tools_driver_catalogue_status() -> Result<drivers::CatalogueStatus, String> {
    tauri::async_runtime::spawn_blocking(drivers::catalogue_status)
        .await
        .map_err(spawn_error)
}

/// Read-only installed-driver inventory from `pnputil /enum-drivers`.
#[tauri::command]
pub async fn tools_driver_inventory() -> Result<drivers::DriverInventory, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let (drivers, error) = drivers::installed_driver_inventory();
        drivers::DriverInventory { drivers, error }
    })
    .await
    .map_err(spawn_error)
}

#[tauri::command]
pub async fn tools_driver_catalogue_refresh() -> Result<drivers::CatalogueStatus, String> {
    let status = tauri::async_runtime::spawn_blocking(drivers::refresh_catalogue)
        .await
        .map_err(spawn_error)??;
    logging::write(
        "info",
        format!(
            "Driver catalogue refreshed: {} entries, {} samples.",
            status.entries, status.samples
        ),
    );
    Ok(status)
}

#[tauri::command]
pub async fn tools_driver_vulnerable_scan(
    app: AppHandle,
    refresh: bool,
) -> Result<drivers::CatalogueReport, String> {
    let report = tauri::async_runtime::spawn_blocking(move || {
        drivers::scan_installed(refresh, &|phase| {
            let _ = app.emit("driver-catalogue-progress", phase);
        })
    })
    .await
    .map_err(spawn_error)??;
    logging::write(
        "info",
        format!(
            "Driver catalogue check: {} file(s) hashed, {} match(es).",
            report.checked,
            report.matches.len()
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn tools_driver_install(
    app: AppHandle,
    ids: Vec<String>,
) -> Result<InstallReport, String> {
    if ids.is_empty() {
        return Err("Select at least one driver update.".into());
    }
    let report = tauri::async_runtime::spawn_blocking(move || {
        updaters::install_drivers_with_progress(&ids, &|progress| {
            let _ = app.emit("update-progress", &progress);
        })
    })
    .await
    .map_err(spawn_error)?;
    logging::write(
        "info",
        format!(
            "Driver update: {} installed, {} failed.",
            report.ok,
            report.failed.len()
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn tools_wipe_free_space(
    app: AppHandle,
    state: State<'_, AppState>,
    drive: String,
    passes: u32,
    cap_mb: u64,
    confirm: bool,
) -> Result<WipeProgress, String> {
    if !confirm {
        return Err("Confirm that you understand free-space wiping cannot be undone.".into());
    }
    if !util::is_admin() {
        return Err(
            "Free-space wiping needs administrator rights. Restart Clovaya as administrator."
                .into(),
        );
    }
    let drive = drive.trim().to_string();
    if drive.len() < 2 || !drive.ends_with(':') {
        return Err("Choose a drive letter such as C:.".into());
    }
    let cap_bytes = cap_mb.clamp(16, 32_768) * 1024 * 1024;
    let passes = passes.clamp(1, 35);
    state.wipe_cancel.store(false, Ordering::SeqCst);
    let cancel = state.wipe_cancel.clone();
    let drive_for_wipe = drive.clone();
    let result = tauri::async_runtime::spawn_blocking(move || {
        wipe::wipe_free_space(&drive_for_wipe, passes, cap_bytes, &cancel, &|progress| {
            let _ = app.emit("wipe-progress", progress);
        })
    })
    .await
    .map_err(spawn_error)??;
    logging::write(
        "info",
        format!(
            "Free-space wipe on {}: {} bytes, cancelled={}.",
            drive, result.bytes_written, result.cancelled
        ),
    );
    Ok(result)
}

#[tauri::command]
pub async fn tools_cancel_wipe(state: State<'_, AppState>) -> Result<(), String> {
    state.wipe_cancel.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub async fn scheduler_status() -> Result<SchedulerStatus, String> {
    tauri::async_runtime::spawn_blocking(scheduler::status)
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn scheduler_create(
    state: State<'_, AppState>,
    scheduler_settings: SchedulerSettings,
) -> Result<SchedulerStatus, String> {
    let settings_copy = scheduler_settings.clone();
    let status = tauri::async_runtime::spawn_blocking(move || scheduler::create(&settings_copy))
        .await
        .map_err(spawn_error)??;
    {
        let mut settings = state
            .settings
            .lock()
            .map_err(|_| "Settings are temporarily unavailable.".to_string())?;
        settings.scheduler = scheduler_settings;
        settings.scheduler.task_exists = status.exists;
        settings.scheduler.task_status = status.status.clone();
        core_settings::save(&settings)?;
    }
    logging::write("info", "Scheduled clean task created or updated.");
    Ok(status)
}

#[tauri::command]
pub async fn scheduler_delete(state: State<'_, AppState>) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(scheduler::delete)
        .await
        .map_err(spawn_error)??;
    if let Ok(mut settings) = state.settings.lock() {
        settings.scheduler.task_exists = false;
        settings.scheduler.task_status = "Not created".into();
        let _ = core_settings::save(&settings);
    }
    logging::write("info", "Scheduled clean task removed.");
    Ok(())
}

#[tauri::command]
pub async fn scheduler_run() -> Result<String, String> {
    let result = tauri::async_runtime::spawn_blocking(scheduler::run_now)
        .await
        .map_err(spawn_error)??;
    logging::write("info", "Scheduled clean started manually.");
    Ok(result)
}

#[tauri::command]
pub async fn scheduler_set_enabled(enabled: bool) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || scheduler::set_enabled(enabled))
        .await
        .map_err(spawn_error)??;
    logging::write(
        "info",
        format!(
            "Scheduled task {}.",
            if enabled { "enabled" } else { "disabled" }
        ),
    );
    Ok(())
}

#[tauri::command]
pub async fn monitor_start(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<MonitorSnapshot, String> {
    let settings = state
        .settings
        .lock()
        .map_err(|_| "Settings are temporarily unavailable.".to_string())?
        .clone();
    if !settings.monitoring.system && !settings.monitoring.browser {
        return Err("Choose system or browser monitoring in Options first.".into());
    }
    if state.monitor_running.swap(true, Ordering::SeqCst) {
        return state
            .monitor
            .lock()
            .map(|snapshot| snapshot.clone())
            .map_err(|_| "Monitoring state is temporarily unavailable.".to_string());
    }

    let running = state.monitor_running.clone();
    let app_handle = app.clone();
    std::thread::spawn(move || {
        while running.load(Ordering::SeqCst) {
            let (settings, pack, interval_seconds) = {
                let state = app_handle.state::<AppState>();
                let settings = match state.settings.lock() {
                    Ok(settings) => settings.clone(),
                    Err(_) => break,
                };
                let interval = (settings.monitoring.interval_minutes.clamp(5, 1440) as u64) * 60;
                (settings, state.rules.clone(), interval)
            };
            if !settings.monitoring.system && !settings.monitoring.browser {
                break;
            }

            let check = monitor::run_check(&pack, &settings);
            let mut snapshot = check.snapshot;
            snapshot.running = true;
            {
                let state = app_handle.state::<AppState>();
                if let Ok(mut current) = state.monitor.lock() {
                    *current = snapshot.clone();
                }
                if let Ok(mut stored) = state.settings.lock() {
                    stored.monitoring.last_check = snapshot.last_check.clone();
                    stored.monitoring.savings_bytes = snapshot.savings_bytes;
                    stored.monitoring.savings_items = snapshot.savings_items;
                    let _ = core_settings::save(&stored);
                }
            }
            let _ = app_handle.emit("monitor-update", &snapshot);
            logging::write(
                "info",
                format!(
                    "Monitor check: {} items, {} bytes.",
                    snapshot.savings_items, snapshot.savings_bytes
                ),
            );

            let mut waited = 0u64;
            while waited < interval_seconds && running.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(1));
                waited += 1;
            }
        }

        running.store(false, Ordering::SeqCst);
        let state = app_handle.state::<AppState>();
        if let Ok(mut snapshot) = state.monitor.lock() {
            snapshot.running = false;
            snapshot.note = "Monitoring is stopped. Clovaya never cleans automatically.".into();
            let stopped = snapshot.clone();
            drop(snapshot);
            let _ = app_handle.emit("monitor-update", stopped);
        }
    });

    logging::write("info", "Monitoring started.");
    state
        .monitor
        .lock()
        .map(|mut snapshot| {
            snapshot.running = true;
            snapshot.note = "Monitoring is starting its first local check.".into();
            snapshot.clone()
        })
        .map_err(|_| "Monitoring state is temporarily unavailable.".to_string())
}

#[tauri::command]
pub fn monitor_stop(state: State<'_, AppState>) -> Result<MonitorSnapshot, String> {
    state.monitor_running.store(false, Ordering::SeqCst);
    let mut snapshot = state
        .monitor
        .lock()
        .map_err(|_| "Monitoring state is temporarily unavailable.".to_string())?;
    snapshot.running = false;
    snapshot.note = "Monitoring is stopped.".into();
    logging::write("info", "Monitoring stopped.");
    Ok(snapshot.clone())
}

#[tauri::command]
pub async fn get_logs(limit: Option<usize>) -> Result<Vec<LogEntry>, String> {
    tauri::async_runtime::spawn_blocking(move || logging::read(limit.unwrap_or(250).min(2000)))
        .await
        .map_err(spawn_error)
}

#[tauri::command]
pub async fn clear_logs() -> Result<(), String> {
    logging::clear()
}

#[tauri::command]
pub fn open_logs_folder() -> Result<(), String> {
    util::open_in_explorer(&util::logs_dir())
}

#[tauri::command]
pub fn open_backup_folder() -> Result<(), String> {
    util::open_in_explorer(&util::backup_dir())
}

#[tauri::command]
pub fn open_rules_folder() -> Result<(), String> {
    let _ = std::fs::create_dir_all(util::rules_dir());
    util::open_in_explorer(&util::rules_dir())
}

#[tauri::command]
pub fn open_app_data_folder() -> Result<(), String> {
    util::open_in_explorer(&util::app_data_dir())
}

#[tauri::command]
pub fn open_path(path: String) -> Result<(), String> {
    if path.trim().is_empty() {
        return Err("There is no path to open.".into());
    }
    tools::open_path(&path)
}

#[tauri::command]
pub fn reveal_path(path: String) -> Result<(), String> {
    if path.trim().is_empty() {
        return Err("There is no path to show.".into());
    }
    tools::reveal_in_explorer(&path)
}

#[tauri::command]
pub fn set_ui_zoom(app: AppHandle, scale: f64) -> Result<(), String> {
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "The Clovaya window is not available.".to_string())?;
    window
        .set_zoom(scale.clamp(0.8, 2.0))
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn open_url(url: String) -> Result<(), String> {
    let allowed = url.starts_with("https://")
        || url.starts_with("http://")
        || url.starts_with("ms-settings:")
        || url.starts_with("ms-windows-store:")
        || url.starts_with("ms-store:");
    if !allowed {
        return Err("That link is not allowed.".into());
    }
    tools::open_url(&url)
}

#[tauri::command]
pub async fn restart_as_admin(app: AppHandle) -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Could not find Clovaya.exe: {e}"))?
        .to_string_lossy()
        .to_string();
    let script = format!(
        "Start-Process -FilePath {} -Verb RunAs",
        util::ps_quote(&exe)
    );
    util::run_powershell(&script)?;
    logging::write("info", "Restarting Clovaya as administrator.");
    if cfg!(debug_assertions) {
        eprintln!(
            "Clovaya: restarting as administrator. This development session ends here — \
             run `npm run tauri dev` again when the elevated window is closed."
        );
    }
    app.exit(0);
    Ok(())
}

fn normalize_path(path: &str) -> String {
    path.replace('/', "\\").to_ascii_lowercase()
}

#[tauri::command]
pub async fn tools_uninstall_leftovers(
    app_name: String,
    install_location: String,
    state: State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let guard = state
        .settings
        .lock()
        .map_err(|_| "Settings unavailable".to_string())?;
    let result = tools::uninstall_leftovers(&app_name, &install_location);
    drop(guard);
    Ok(result)
}

#[tauri::command]
pub async fn tools_force_uninstall(
    id: String,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let guard = state
        .settings
        .lock()
        .map_err(|_| "Settings unavailable".to_string())?;
    let result = tools::force_uninstall(&id)?;
    drop(guard);
    Ok(result)
}

#[tauri::command]
pub async fn tools_uninstall_batch(
    ids: Vec<String>,
    quiet: bool,
    state: State<'_, AppState>,
) -> Result<Vec<(String, String)>, String> {
    let guard = state
        .settings
        .lock()
        .map_err(|_| "Settings unavailable".to_string())?;
    let result = tools::uninstall_batch(&ids, quiet);
    drop(guard);
    Ok(result)
}

#[tauri::command]
pub async fn tools_delete_large_files(paths: Vec<String>) -> Result<u64, String> {
    tauri::async_runtime::spawn_blocking(move || tools::delete_large_files(paths))
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_set_service_start(name: String, start_type: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || tools::set_service_start(&name, &start_type))
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_set_task_enabled(name: String, enabled: bool) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || tools::set_task_enabled(&name, enabled))
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_hosts_save(text: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || tools::hosts_save(&text))
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_clear_mui_cache() -> Result<u64, String> {
    tauri::async_runtime::spawn_blocking(tools::clear_mui_cache)
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn tools_fix_associations() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(tools::fix_associations)
        .await
        .map_err(spawn_error)?
}

// ---------------------------------------------------------------------------
// Security review
// ---------------------------------------------------------------------------

fn security_report_path() -> std::path::PathBuf {
    util::app_data_dir().join("security_last.json")
}

fn save_last_security_report(report: &security::SecurityReport) {
    if let Ok(bytes) = serde_json::to_vec_pretty(report) {
        let _ = util::atomic_write(&security_report_path(), &bytes);
    }
}

/// Read-only security review. Emits `security-progress` with the phase name so
/// the interface can show what is being read.
#[tauri::command]
pub async fn security_scan(app: AppHandle) -> Result<security::SecurityReport, String> {
    let report = tauri::async_runtime::spawn_blocking(move || {
        security::scan(&|phase| {
            let _ = app.emit("security-progress", phase);
        })
    })
    .await
    .map_err(spawn_error)?;
    save_last_security_report(&report);
    logging::write(
        "info",
        format!(
            "Security review: {} finding(s) ({} critical, {} high).",
            report.findings.len(),
            report.counts.critical,
            report.counts.high
        ),
    );
    Ok(report)
}

/// The last security review, so the tool can show a result after a restart.
#[tauri::command]
pub async fn security_last() -> Result<Option<security::SecurityReport>, String> {
    let path = security_report_path();
    tauri::async_runtime::spawn_blocking(move || {
        let bytes = std::fs::read(path).ok()?;
        serde_json::from_slice(&bytes).ok()
    })
    .await
    .map_err(spawn_error)
}

#[tauri::command]
pub async fn security_clear_last() -> Result<(), String> {
    let path = security_report_path();
    tauri::async_runtime::spawn_blocking(move || {
        let _ = std::fs::remove_file(path);
    })
    .await
    .map_err(spawn_error)
}

#[tauri::command]
pub async fn security_quarantine(paths: Vec<String>) -> Result<String, String> {
    if paths.is_empty() {
        return Err("Select at least one file to quarantine.".into());
    }
    let batch = tauri::async_runtime::spawn_blocking(move || security::quarantine_files(&paths))
        .await
        .map_err(spawn_error)??;
    logging::write(
        "info",
        format!(
            "Security review quarantined {} file(s) in batch {}.",
            batch.entries.len(),
            batch.id
        ),
    );
    Ok(batch.id)
}

#[tauri::command]
pub async fn security_remove_autorun(
    hive: String,
    key_path: String,
    value: String,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        security::remove_autorun_value(&hive, &key_path, &value)
    })
    .await
    .map_err(spawn_error)?
}

#[tauri::command]
pub async fn security_remove_task(name: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || security::remove_scheduled_task(&name))
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn security_reset_proxy() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(security::reset_proxy)
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn security_reset_hosts() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(security::reset_hosts)
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn security_stop_process(pid: u32) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || security::stop_process(pid))
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn security_open_defender() -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(security::open_defender)
        .await
        .map_err(spawn_error)?
}

#[tauri::command]
pub async fn security_run_defender_scan() -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(security::start_defender_scan)
        .await
        .map_err(spawn_error)?
}
