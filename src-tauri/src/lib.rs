mod autostart;
mod commands;
mod logging;
mod state;

use clovaya_core::model::Settings;
use clovaya_core::settings as core_settings;
use state::AppState;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, WindowEvent};

fn show_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open Clovaya", true, None::<&str>)?;
    let health = MenuItem::with_id(app, "health", "Run a health check", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Clovaya", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &health, &separator, &quit])?;

    let mut builder = TrayIconBuilder::with_id("clovaya-tray")
        .menu(&menu)
        .show_menu_on_left_click(true)
        .tooltip("Clovaya — review before cleaning");
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_main(app),
            "health" => {
                show_main(app);
                let _ = app.emit("tray-health", ());
            }
            "quit" => {
                resume_suspended_processes(app);
                app.exit(0);
            }
            _ => {}
        })
        .build(app)?;
    Ok(())
}

/// Resumes every process Clovaya suspended in this session. Called before the app
/// exits so a paused program is never left frozen after Clovaya closes.
fn resume_suspended_processes(app: &AppHandle) {
    let state = app.state::<AppState>();
    let pids: Vec<u32> = state
        .suspended
        .lock()
        .map(|suspended| suspended.iter().copied().collect())
        .unwrap_or_default();
    let mut resumed = 0u32;
    for pid in pids {
        if clovaya_core::tools::resume_process(pid).is_ok() {
            if let Ok(mut suspended) = state.suspended.lock() {
                suspended.remove(&pid);
            }
            resumed += 1;
        }
    }
    if resumed > 0 {
        logging::write(
            "info",
            format!("Resumed {resumed} suspended process(es) before exit."),
        );
    }
}

fn apply_saved_window_state(window: &tauri::WebviewWindow, settings: &Settings) {
    if settings.ui.window_width >= 980.0 && settings.ui.window_height >= 700.0 {
        let _ = window.set_size(tauri::LogicalSize::new(
            settings.ui.window_width,
            settings.ui.window_height,
        ));
    }
    if settings.ui.maximized {
        let _ = window.maximize();
    }
}

pub fn run() {
    let start_hidden = std::env::args().any(|arg| arg == "--tray");

    tauri::Builder::default()
        .manage(AppState::new())
        .invoke_handler(tauri::generate_handler![
            commands::bootstrap,
            commands::last_health,
            commands::scan_health,
            commands::scan_custom,
            commands::cancel_scan,
            commands::clean,
            commands::cancel_clean,
            commands::scan_registry,
            commands::fix_registry,
            commands::save_settings,
            commands::browser_profiles,
            commands::tools_uninstallers,
            commands::tools_uninstall,
            commands::tools_delete_uninstall_entry,
            commands::tools_uninstall_leftovers,
            commands::tools_force_uninstall,
            commands::tools_uninstall_batch,
            commands::tools_set_service_start,
            commands::tools_set_task_enabled,
            commands::tools_delete_large_files,
            commands::tools_hosts_save,
            commands::rules_dry_run,
            commands::tools_scan_history_export_csv,
            commands::tools_scan_history_diff,
            commands::tools_clear_mui_cache,
            commands::tools_fix_associations,
            commands::security_scan,
            commands::security_last,
            commands::security_clear_last,
            commands::security_quarantine,
            commands::security_remove_autorun,
            commands::security_remove_task,
            commands::security_reset_proxy,
            commands::security_reset_hosts,
            commands::security_stop_process,
            commands::security_open_defender,
            commands::security_run_defender_scan,
            commands::tools_startup,
            commands::tools_set_startup,
            commands::tools_delete_startup,
            commands::tools_plugins,
            commands::tools_disk_analyze,
            commands::tools_quarantine_list,
            commands::tools_quarantine_restore,
            commands::tools_quarantine_purge,
            commands::tools_quarantine_auto_purge,
            commands::rules_validate,
            commands::tools_large_files,
            commands::tools_empty_folders,
            commands::tools_delete_empty_folders,
            commands::tools_portable_apps,
            commands::tools_export_diagnostics,
            commands::tools_scan_history_read,
            commands::tools_scan_history_delete,
            commands::rules_save,
            commands::tools_cookie_allowlist_export,
            commands::tools_cookie_allowlist_import,
            commands::tools_battery_report,
            commands::tools_minidump_scan,
            commands::tools_disk_health,
            commands::tools_startup_impact,
            commands::tools_hosts_view,
            commands::tools_dns_flush,
            commands::tools_windows_privacy_traces,
            commands::tools_scan_history_list,
            commands::tools_search_index_size,
            commands::tools_rebuild_search_index,
            commands::tools_clean_windows_update_cache,
            commands::tools_cleanup_winsxs,
            commands::tools_cancel_winsxs,
            commands::tools_find_broken_shortcuts,
            commands::tools_delete_broken_shortcuts,
            commands::tools_context_menu,
            commands::tools_services,
            commands::tools_scheduled_tasks,
            commands::tools_find_duplicates,
            commands::tools_delete_duplicates,
            commands::tools_restore_points,
            commands::tools_create_restore_point,
            commands::tools_delete_restore_point,
            commands::tools_cloud_scan,
            commands::tools_cloud_clean,
            commands::tools_processes,
            commands::tools_suspend_process,
            commands::tools_resume_process,
            commands::tools_resume_all,
            commands::tools_software_scan,
            commands::tools_software_install,
            commands::tools_driver_scan,
            commands::tools_driver_catalogue_status,
            commands::tools_driver_inventory,
            commands::tools_driver_catalogue_refresh,
            commands::tools_driver_vulnerable_scan,
            commands::tools_driver_install,
            commands::tools_wipe_free_space,
            commands::tools_cancel_wipe,
            commands::scheduler_status,
            commands::scheduler_create,
            commands::scheduler_delete,
            commands::scheduler_run,
            commands::scheduler_set_enabled,
            commands::monitor_start,
            commands::monitor_stop,
            commands::get_logs,
            commands::clear_logs,
            commands::open_logs_folder,
            commands::open_backup_folder,
            commands::open_rules_folder,
            commands::open_app_data_folder,
            commands::open_path,
            commands::reveal_path,
            commands::open_url,
            commands::set_ui_zoom,
            commands::restart_as_admin,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            build_tray(&handle)?;

            if let Some(window) = app.get_webview_window("main") {
                let settings = app
                    .state::<AppState>()
                    .settings
                    .lock()
                    .map(|settings| settings.clone())
                    .unwrap_or_default();
                apply_saved_window_state(&window, &settings);
                if !start_hidden {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
                if start_hidden {
                    let _ = window.hide();
                }

                let event_app = handle.clone();
                let event_window = window.clone();
                window.on_window_event(move |event| match event {
                    WindowEvent::CloseRequested { api, .. } => {
                        let state = event_app.state::<AppState>();
                        let close_to_tray = state
                            .settings
                            .lock()
                            .map(|settings| settings.close_to_tray)
                            .unwrap_or(false);
                        if close_to_tray {
                            api.prevent_close();
                            let _ = event_window.hide();
                            return;
                        }
                        resume_suspended_processes(&event_app);
                        if let Ok(mut settings) = state.settings.lock() {
                            if let Ok(size) = event_window.inner_size() {
                                if let Ok(scale) = event_window.scale_factor() {
                                    settings.ui.window_width = size.width as f64 / scale;
                                    settings.ui.window_height = size.height as f64 / scale;
                                }
                            }
                            settings.ui.maximized = event_window.is_maximized().unwrap_or(false);
                            let _ = core_settings::save(&settings);
                        }
                    }
                    WindowEvent::Resized(_) => {
                        let state = event_app.state::<AppState>();
                        let minimize_to_tray = state
                            .settings
                            .lock()
                            .map(|settings| settings.minimize_to_tray)
                            .unwrap_or(false);
                        if minimize_to_tray && event_window.is_minimized().unwrap_or(false) {
                            let _ = event_window.hide();
                        }
                    }
                    _ => {}
                });
            }

            logging::write("info", "Clovaya started.");
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Clovaya could not start");
}
