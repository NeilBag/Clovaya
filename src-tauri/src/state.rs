use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use clovaya_core::model::{DuplicateReport, MonitorSnapshot, RegistryReport, ScanReport, Settings};
use clovaya_core::{rules, settings, util};

use crate::commands::HealthPayload;

pub struct AppState {
    pub settings: Mutex<Settings>,
    pub rules: rules::RulePack,
    pub last_scan: Mutex<Option<ScanReport>>,
    pub last_registry: Mutex<Option<RegistryReport>>,
    pub last_duplicates: Mutex<Option<DuplicateReport>>,
    pub last_health: Mutex<Option<HealthPayload>>,
    pub monitor: Mutex<MonitorSnapshot>,
    pub suspended: Mutex<HashSet<u32>>,
    pub scan_cancel: Arc<AtomicBool>,
    pub clean_cancel: Arc<AtomicBool>,
    pub wipe_cancel: Arc<AtomicBool>,
    pub winsxs_cancel: Arc<AtomicBool>,
    pub monitor_running: Arc<AtomicBool>,
    pub scan_running: AtomicBool,
    pub clean_running: AtomicBool,
}

impl AppState {
    pub fn new() -> Self {
        let _ = util::ensure_app_dirs();
        let mut settings = settings::load();
        settings::validate(&mut settings);
        let last_scan = load_last_scan();
        let monitor = MonitorSnapshot {
            running: false,
            last_check: settings.monitoring.last_check.clone(),
            savings_bytes: settings.monitoring.savings_bytes,
            savings_items: settings.monitoring.savings_items,
            note: if settings.monitoring.system || settings.monitoring.browser {
                "Monitoring is configured. Start it to run local checks.".into()
            } else {
                "Monitoring is off.".into()
            },
        };
        Self {
            settings: Mutex::new(settings),
            rules: rules::load_pack(),
            last_scan: Mutex::new(last_scan),
            last_registry: Mutex::new(None),
            last_duplicates: Mutex::new(None),
            last_health: Mutex::new(load_last_health()),
            monitor: Mutex::new(monitor),
            suspended: Mutex::new(HashSet::new()),
            scan_cancel: Arc::new(AtomicBool::new(false)),
            clean_cancel: Arc::new(AtomicBool::new(false)),
            wipe_cancel: Arc::new(AtomicBool::new(false)),
            winsxs_cancel: Arc::new(AtomicBool::new(false)),
            monitor_running: Arc::new(AtomicBool::new(false)),
            scan_running: AtomicBool::new(false),
            clean_running: AtomicBool::new(false),
        }
    }

    pub fn clear_last_scan(&self) {
        if let Ok(mut guard) = self.last_scan.lock() {
            *guard = None;
        }
        if let Ok(mut guard) = self.last_health.lock() {
            *guard = None;
        }
        let _ = fs::remove_file(last_scan_path());
        let _ = fs::remove_file(last_health_path());
    }
}

pub fn last_scan_path() -> PathBuf {
    util::app_data_dir().join("last_scan.json")
}

pub fn load_last_scan() -> Option<ScanReport> {
    let bytes = fs::read(last_scan_path()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn save_last_scan(report: &ScanReport) {
    if let Ok(bytes) = serde_json::to_vec(report) {
        let _ = util::atomic_write(&last_scan_path(), &bytes);
    }
    save_scan_history(report);
}

/// Keeps a dated copy under `scans/` so Scan history has something to list.
/// Prunes to the newest 100 reports to avoid unbounded growth.
pub fn save_scan_history(report: &ScanReport) {
    let dir = util::app_data_dir().join("scans");
    if report.id.trim().is_empty() {
        return;
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(report) {
        let _ = util::atomic_write(&dir.join(format!("{}.json", report.id)), &bytes);
    }
    prune_scan_history(&dir, 100);
}

fn prune_scan_history(dir: &PathBuf, keep: usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .collect();
    if files.len() <= keep {
        return;
    }
    files.sort_by_key(|path| {
        path.metadata()
            .and_then(|meta| meta.modified())
            .unwrap_or(std::time::UNIX_EPOCH)
    });
    for path in files.iter().take(files.len() - keep) {
        let _ = fs::remove_file(path);
    }
}

pub fn last_health_path() -> PathBuf {
    util::app_data_dir().join("last_health.json")
}

pub fn load_last_health() -> Option<HealthPayload> {
    let bytes = fs::read(last_health_path()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn save_last_health(payload: &HealthPayload) {
    if let Ok(bytes) = serde_json::to_vec(payload) {
        let _ = util::atomic_write(&last_health_path(), &bytes);
    }
}
