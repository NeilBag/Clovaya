use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

fn default_watch_threshold() -> u64 {
    1024
}

pub type Id = String;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    File,
    Directory,
    RegistryKey,
    RegistryValue,
    SqliteRows,
    RecycleBin,
    Service,
    Log,
    Special,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Default)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    #[default]
    Safe,
    Caution,
    Warning,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Self::Safe => "Safe",
            Self::Caution => "Caution",
            Self::Warning => "Warning",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: Id,
    pub section_key: String,
    pub section_name: String,
    pub category: String,
    pub health_group: String,
    pub kind: FindingKind,
    pub display: String,
    pub path: Option<String>,
    /// The rule root that authorized this finding. Used to re-check safety at clean time.
    pub root: Option<String>,
    pub registry: Option<RegistryTarget>,
    pub bytes: u64,
    pub items: u64,
    pub risk: Risk,
    pub requires_reboot: bool,
    pub locked: bool,
    pub selected: bool,
    /// A registered special-key action, when the finding is not a plain file/registry item.
    pub handler: Option<String>,
    /// Extra evidence shown in review. Never contains secrets.
    pub detail: Option<String>,
    /// Short, plain-language explanation of why this finding is safe to remove.
    /// Shown in the review drawer tooltip ("Why is this safe?").
    #[serde(default)]
    pub safety_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryTarget {
    pub hive: String,
    pub path: String,
    pub value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanReport {
    pub id: String,
    pub started: String,
    pub finished: String,
    pub duration_ms: u64,
    pub findings: Vec<Finding>,
    pub sections: Vec<SectionSummary>,
    pub errors: Vec<ScanError>,
    pub skipped: Vec<SkipReason>,
    pub total_bytes: u64,
    pub total_items: u64,
    pub selected_bytes: u64,
    pub selected_items: u64,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SectionSummary {
    pub section_key: String,
    pub section_name: String,
    pub category: String,
    pub health_group: String,
    pub bytes: u64,
    pub items: u64,
    pub finding_count: u64,
    pub risk: Risk,
    pub skipped_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanError {
    pub section_key: String,
    pub item: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkipReason {
    pub section_key: String,
    pub section_name: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CleanReport {
    pub id: String,
    pub started: String,
    pub finished: String,
    pub duration_ms: u64,
    pub removed_bytes: u64,
    pub removed_items: u64,
    pub failed: Vec<CleanFailure>,
    pub results: Vec<CleanItemResult>,
    pub log_path: Option<String>,
    pub cancelled: bool,
    /// ID of the quarantine batch created for this clean, if any files were quarantined.
    #[serde(default)]
    pub quarantine_batch: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CleanPhase {
    Restore,
    Cleaning,
}

/// Progress of an in-flight clean, emitted to the UI while items are removed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanProgress {
    pub phase: CleanPhase,
    pub done: usize,
    pub total: usize,
    pub bytes: u64,
    pub current: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanFailure {
    pub finding_id: Id,
    pub display: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanItemResult {
    pub finding_id: Id,
    pub display: String,
    pub section_name: String,
    pub status: String,
    pub bytes: u64,
    pub items: u64,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HealthSummary {
    pub score: u32,
    pub state: String,
    pub privacy_bytes: u64,
    pub privacy_items: u64,
    pub space_bytes: u64,
    pub space_items: u64,
    pub advanced_items: u64,
    pub selected_bytes: u64,
    pub selected_items: u64,
    pub report: ScanReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryIssue {
    pub id: Id,
    pub scanner: String,
    pub scanner_name: String,
    pub key: String,
    pub value: Option<String>,
    pub problem: String,
    pub risk: Risk,
    pub fixable: bool,
    pub selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegistryReport {
    pub issues: Vec<RegistryIssue>,
    pub scanned_keys: u64,
    pub duration_ms: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegistryFixReport {
    pub backup_path: Option<String>,
    pub fixed: u64,
    pub failed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub arch: String,
    pub is_admin: bool,
    pub user: String,
    pub app_version: String,
    pub data_dir: String,
    pub drives: Vec<DriveInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveInfo {
    pub name: String,
    pub mount: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub kind: String,
    pub is_system: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSectionInfo {
    pub key: String,
    pub name: String,
    pub category: String,
    pub health_group: String,
    pub default_selected: bool,
    pub risk: Risk,
    pub description: Option<String>,
    pub file_keys: usize,
    pub reg_keys: usize,
    pub special_keys: usize,
    pub warning: Option<String>,
    pub custom: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleSummary {
    pub revision: u32,
    pub section_count: usize,
    pub categories: BTreeMap<String, usize>,
    pub sections: Vec<RuleSectionInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Bootstrap {
    pub settings: Settings,
    pub system: Option<SystemInfo>,
    pub rules: RuleSummary,
    pub last_scan: Option<ScanReport>,
    pub monitor: MonitorSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MonitorSnapshot {
    pub running: bool,
    pub last_check: Option<String>,
    pub savings_bytes: u64,
    pub savings_items: u64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub schema_version: u32,
    pub language: String,
    pub start_with_windows: bool,
    pub minimize_to_tray: bool,
    pub close_to_tray: bool,
    pub default_screen: String,
    pub secure_delete: SecureDeleteMode,
    pub secure_delete_files: bool,
    pub create_restore_point: bool,
    pub log_cleaning: bool,
    #[serde(default = "default_true")]
    pub quarantine_deleted: bool,
    #[serde(default)]
    pub clean_default_dry_run: bool,
    pub selected_sections: BTreeSet<String>,
    pub cookies_to_save: Vec<CookieEntry>,
    pub excludes: Vec<ExcludeRule>,
    pub includes: Vec<IncludeRule>,
    pub monitoring: MonitoringSettings,
    pub scheduler: SchedulerSettings,
    pub ui: UiState,
    pub webview_zoom: f64,
    #[serde(default)]
    pub dark_theme: bool,
    #[serde(default)]
    pub boot_check_enabled: bool,
    #[serde(default)]
    pub watch_folders: Vec<String>,
    #[serde(default = "default_watch_threshold")]
    pub watch_threshold_mb: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            schema_version: 1,
            language: "en-US".into(),
            start_with_windows: false,
            minimize_to_tray: true,
            close_to_tray: false,
            default_screen: "health".into(),
            secure_delete: SecureDeleteMode::Simple,
            secure_delete_files: false,
            create_restore_point: true,
            log_cleaning: true,
            quarantine_deleted: true,
            clean_default_dry_run: false,
            selected_sections: BTreeSet::new(),
            cookies_to_save: Vec::new(),
            excludes: Vec::new(),
            includes: Vec::new(),
            monitoring: MonitoringSettings::default(),
            scheduler: SchedulerSettings::default(),
            ui: UiState::default(),
            webview_zoom: 1.0,
            dark_theme: false,
            boot_check_enabled: false,
            watch_folders: Vec::new(),
            watch_threshold_mb: 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SecureDeleteMode {
    #[default]
    Simple,
    Advanced,
    Complex,
    VeryComplex,
}

impl SecureDeleteMode {
    pub fn passes(self) -> u32 {
        match self {
            Self::Simple => 1,
            Self::Advanced => 3,
            Self::Complex => 7,
            Self::VeryComplex => 35,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Simple => "Simple overwrite (1 pass)",
            Self::Advanced => "Advanced overwrite (3 passes)",
            Self::Complex => "Complex overwrite (7 passes)",
            Self::VeryComplex => "Very complex overwrite (35 passes)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CookieEntry {
    pub url: String,
    pub match_kind: String,
    pub added: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ExcludeRule {
    pub kind: String,
    pub path: String,
    pub pattern: Option<String>,
    pub recurse: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IncludeRule {
    pub kind: String,
    pub path: String,
    pub pattern: Option<String>,
    pub recurse: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MonitoringSettings {
    pub system: bool,
    pub browser: bool,
    pub notify: bool,
    pub interval_minutes: u32,
    pub last_check: Option<String>,
    pub savings_bytes: u64,
    pub savings_items: u64,
}

impl Default for MonitoringSettings {
    fn default() -> Self {
        Self {
            system: false,
            browser: false,
            notify: true,
            interval_minutes: 60,
            last_check: None,
            savings_bytes: 0,
            savings_items: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SchedulerSettings {
    pub routine_type: u32,
    pub cleaning_type: u32,
    pub frequency: u32,
    pub days: Vec<u32>,
    pub start_time: String,
    pub notify_before: bool,
    pub notify_after: bool,
    pub task_exists: bool,
    pub task_status: String,
}

impl Default for SchedulerSettings {
    fn default() -> Self {
        Self {
            routine_type: 0,
            cleaning_type: 1,
            frequency: 1,
            days: Vec::new(),
            start_time: "12:00".into(),
            notify_before: false,
            notify_after: true,
            task_exists: false,
            task_status: "Not scheduled".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UiState {
    pub last_tab: String,
    pub last_custom_tab: String,
    pub last_tools_tab: String,
    pub window_width: f64,
    pub window_height: f64,
    pub maximized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallEntry {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub install_date: String,
    pub size_bytes: u64,
    pub install_location: String,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub hive: String,
    pub key: String,
    pub system_component: bool,
    pub is_64: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub kind: String,
    pub enabled: bool,
    pub impact: String,
    pub publisher: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginEntry {
    pub id: String,
    pub browser: String,
    pub profile: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub enabled: bool,
    pub kind: String,
    pub path: String,
    pub location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiskAnalysis {
    pub root: String,
    pub total_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub top_dirs: Vec<DiskEntry>,
    pub types: Vec<TypeEntry>,
    pub largest: Vec<DiskFile>,
    pub errors: Vec<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskEntry {
    pub path: String,
    pub bytes: u64,
    pub files: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeEntry {
    pub kind: String,
    pub bytes: u64,
    pub files: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskFile {
    pub path: String,
    pub bytes: u64,
    pub modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LargeFileReport {
    pub roots: Vec<String>,
    pub min_size: u64,
    pub older_than_days: u64,
    pub files: Vec<DiskFile>,
    pub total_bytes: u64,
    pub scanned: u64,
    pub errors: Vec<String>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EmptyFolderReport {
    pub roots: Vec<String>,
    pub folders: Vec<String>,
    pub count: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableApp {
    pub name: String,
    pub path: String,
    pub exe: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextMenuEntry {
    pub scope: String,
    pub name: String,
    pub command: String,
    pub key_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub start_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduledTaskEntry {
    pub name: String,
    pub status: String,
    pub next_run: String,
    pub task_to_run: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub original: String,
    pub quarantined: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineBatch {
    pub id: String,
    pub created: String,
    pub entries: Vec<QuarantineEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyTrace {
    pub name: String,
    pub path: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinidumpEntry {
    pub file: String,
    pub bug_check: String,
    pub driver: String,
    pub size_bytes: u64,
    pub modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PortableAppsReport {
    pub apps: Vec<PortableApp>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DuplicateReport {
    pub roots: Vec<String>,
    pub groups: Vec<DuplicateGroup>,
    pub scanned: u64,
    pub wasted_bytes: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub id: String,
    pub size: u64,
    pub hash: String,
    pub files: Vec<DuplicateFile>,
    pub wasted_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateFile {
    pub path: String,
    pub modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePoint {
    pub sequence: u32,
    pub description: String,
    pub created: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub memory_bytes: u64,
    pub publisher: String,
    pub impact: u32,
    pub state: String,
    pub safe_to_suspend: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SoftwareUpdateReport {
    pub available: bool,
    pub source: String,
    pub packages: Vec<SoftwarePackage>,
    pub windows_updates: Vec<WindowsUpdateItem>,
    pub output: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwarePackage {
    pub id: String,
    pub name: String,
    pub current_version: String,
    pub available_version: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsUpdateItem {
    pub id: String,
    pub title: String,
    pub kind: String,
    pub size: u64,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DriverUpdateReport {
    pub available: bool,
    pub drivers: Vec<DriverUpdate>,
    pub output: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverUpdate {
    pub id: String,
    pub title: String,
    pub device: String,
    pub version: String,
    pub date: String,
    pub class: String,
    pub manufacturer: String,
    pub installed: bool,
    /// Windows Update classes this as optional (`BrowseOnly`), so it is only
    /// shown under Optional updates rather than installed automatically.
    pub optional: bool,
    /// The user or an earlier run hid this update. It is listed so it can be
    /// found again, never installed without an explicit tick.
    pub hidden: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InstallReport {
    pub ok: u64,
    pub failed: Vec<String>,
    pub requires_reboot: bool,
    pub output: String,
}

/// Per-item progress for a multi-item update run. `status` moves
/// `queued → running → ok | failed`. Emitted as `update-progress` events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProgress {
    pub id: String,
    pub name: String,
    pub index: usize,
    pub total: usize,
    pub status: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerStatus {
    pub exists: bool,
    pub status: String,
    pub next_run: String,
    pub last_run: String,
    pub task_name: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CloudReport {
    pub providers: Vec<CloudProvider>,
    pub findings: Vec<Finding>,
    pub total_bytes: u64,
    pub total_items: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudProvider {
    pub id: String,
    pub name: String,
    pub detected: bool,
    pub path: String,
    pub bytes: u64,
    pub items: u64,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub time: String,
    pub level: String,
    pub message: String,
}
