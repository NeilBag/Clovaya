export type Risk = "safe" | "caution" | "warning";
export type FindingKind =
  | "file"
  | "directory"
  | "registry_key"
  | "registry_value"
  | "sqlite_rows"
  | "recycle_bin"
  | "service"
  | "log"
  | "special";

export interface Finding {
  id: string;
  section_key: string;
  section_name: string;
  category: string;
  health_group: string;
  kind: FindingKind;
  display: string;
  path: string | null;
  root: string | null;
  registry: { hive: string; path: string; value: string | null } | null;
  bytes: number;
  items: number;
  risk: Risk;
  requires_reboot: boolean;
  locked: boolean;
  selected: boolean;
  handler: string | null;
  detail: string | null;
  safety_note?: string | null;
}

export interface SectionSummary {
  section_key: string;
  section_name: string;
  category: string;
  health_group: string;
  bytes: number;
  items: number;
  finding_count: number;
  risk: Risk;
  skipped_reason: string | null;
}

export interface ScanReport {
  id: string;
  started: string;
  finished: string;
  duration_ms: number;
  findings: Finding[];
  sections: SectionSummary[];
  errors: { section_key: string; item: string; message: string }[];
  skipped: { section_key: string; section_name: string; reason: string }[];
  total_bytes: number;
  total_items: number;
  selected_bytes: number;
  selected_items: number;
  cancelled: boolean;
}

export interface HealthSummary {
  score: number;
  state: string;
  privacy_bytes: number;
  privacy_items: number;
  space_bytes: number;
  space_items: number;
  advanced_items: number;
  selected_bytes: number;
  selected_items: number;
  report: ScanReport;
}

export interface HealthPayload {
  summary: HealthSummary;
  registry_issues: number;
  startup_items: number;
  running_apps: string[];
  notices: string[];
  is_admin: boolean;
}

export interface DriveInfo {
  name: string;
  mount: string;
  total_bytes: number;
  free_bytes: number;
  kind: string;
  is_system: boolean;
}

export interface SystemInfo {
  hostname: string;
  os_name: string;
  os_version: string;
  arch: string;
  is_admin: boolean;
  user: string;
  app_version: string;
  data_dir: string;
  drives: DriveInfo[];
}

export interface RuleSectionInfo {
  key: string;
  name: string;
  category: string;
  health_group: string;
  default_selected: boolean;
  risk: Risk;
  description: string | null;
  file_keys: number;
  reg_keys: number;
  special_keys: number;
  warning: string | null;
  custom: boolean;
}

export interface RuleSummary {
  revision: number;
  section_count: number;
  categories: Record<string, number>;
  sections: RuleSectionInfo[];
}

export interface CookieEntry {
  url: string;
  match_kind: string;
  added: string;
  source: string;
}

export interface ExcludeRule {
  kind: string;
  path: string;
  pattern: string | null;
  recurse: boolean;
  enabled: boolean;
}

export interface IncludeRule {
  kind: string;
  path: string;
  pattern: string | null;
  recurse: boolean;
  enabled: boolean;
}

export interface MonitoringSettings {
  system: boolean;
  browser: boolean;
  notify: boolean;
  interval_minutes: number;
  last_check: string | null;
  savings_bytes: number;
  savings_items: number;
}

export interface SchedulerSettings {
  routine_type: number;
  cleaning_type: number;
  frequency: number;
  days: number[];
  start_time: string;
  notify_before: boolean;
  notify_after: boolean;
  task_exists: boolean;
  task_status: string;
}

export interface UiState {
  last_tab: string;
  last_custom_tab: string;
  last_tools_tab: string;
  window_width: number;
  window_height: number;
  maximized: boolean;
}

export type SecureDeleteMode = "simple" | "advanced" | "complex" | "very_complex";

export interface Settings {
  schema_version: number;
  language: string;
  start_with_windows: boolean;
  minimize_to_tray: boolean;
  close_to_tray: boolean;
  default_screen: string;
  secure_delete: SecureDeleteMode;
  secure_delete_files: boolean;
  create_restore_point: boolean;
  log_cleaning: boolean;
  clean_default_dry_run: boolean;
  dark_theme: boolean;
  boot_check_enabled: boolean;
  watch_folders: string[];
  watch_threshold_mb: number;
  selected_sections: string[];
  cookies_to_save: CookieEntry[];
  excludes: ExcludeRule[];
  includes: IncludeRule[];
  monitoring: MonitoringSettings;
  scheduler: SchedulerSettings;
  ui: UiState;
  webview_zoom: number;
}

export interface MonitorSnapshot {
  running: boolean;
  last_check: string | null;
  savings_bytes: number;
  savings_items: number;
  note: string;
}

export interface Bootstrap {
  settings: Settings;
  system: SystemInfo | null;
  rules: RuleSummary;
  last_scan: ScanReport | null;
  monitor: MonitorSnapshot;
}

export interface CleanFailure {
  finding_id: string;
  display: string;
  message: string;
}

export interface CleanItemResult {
  finding_id: string;
  display: string;
  section_name: string;
  status: string;
  bytes: number;
  items: number;
  message: string | null;
}

export interface CleanReport {
  id: string;
  started: string;
  finished: string;
  duration_ms: number;
  removed_bytes: number;
  removed_items: number;
  failed: CleanFailure[];
  results: CleanItemResult[];
  log_path: string | null;
  cancelled: boolean;
}

export interface CleanPayload {
  report: CleanReport;
  notices: string[];
}

export type CleanPhase = "restore" | "cleaning";

export interface CleanProgress {
  phase: CleanPhase;
  done: number;
  total: number;
  bytes: number;
  current: string;
}

export interface RegistryIssue {
  id: string;
  scanner: string;
  scanner_name: string;
  key: string;
  value: string | null;
  problem: string;
  risk: Risk;
  fixable: boolean;
  selected: boolean;
}

export interface RegistryReport {
  issues: RegistryIssue[];
  scanned_keys: number;
  duration_ms: number;
  errors: string[];
}

export interface RegistryFixReport {
  backup_path: string | null;
  fixed: number;
  failed: string[];
}

export interface RegistryFixPayload {
  report: RegistryFixReport;
  remaining: number;
}

export interface SaveSettingsResult {
  settings: Settings;
  warnings: string[];
}

export interface BrowserProfileView {
  browser_id: string;
  browser_name: string;
  family: string;
  name: string;
  root: string;
}

export type SecuritySeverity = "info" | "low" | "medium" | "high" | "critical";

export type SecurityActionId =
  | "quarantine_file"
  | "remove_autorun"
  | "remove_scheduled_task"
  | "reset_proxy"
  | "reset_hosts"
  | "stop_process"
  | "open_defender"
  | "run_defender_scan"
  | "investigate";

export interface SecurityTarget {
  path: string | null;
  hive: string | null;
  key: string | null;
  value: string | null;
  name: string | null;
  pid: number | null;
}

export interface SecurityFinding {
  id: string;
  category: string;
  severity: SecuritySeverity;
  title: string;
  detail: string;
  path: string | null;
  command: string | null;
  location: string | null;
  remote: string | null;
  process: string | null;
  pid: number | null;
  confidence: string;
  action: SecurityActionId;
  removable: boolean;
  safety_note: string | null;
  target: SecurityTarget;
}

export interface DefenderDetection {
  threat: string;
  detected: string;
  resources: string;
  action_succeeded: boolean;
  status: string;
}

export interface DefenderStatus {
  available: boolean;
  antivirus_enabled: boolean;
  realtime_enabled: boolean;
  tamper_protected: boolean;
  signature_updated: string;
  quick_scan_age_days: number | null;
  full_scan_age_days: number | null;
  detections: DefenderDetection[];
  note: string;
}

export interface SecurityCheck {
  name: string;
  status: string;
  detail: string;
}

export interface SecurityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface SecurityReport {
  id: string;
  started: string;
  finished: string;
  duration_ms: number;
  findings: SecurityFinding[];
  defender: DefenderStatus;
  checks: SecurityCheck[];
  not_checked: string[];
  errors: string[];
  counts: SecurityCounts;
}

export interface SecurityActionResult {
  finding_id: string;
  title: string;
  ok: boolean;
  message: string;
}

export interface UninstallEntry {
  id: string;
  name: string;
  publisher: string;
  version: string;
  install_date: string;
  size_bytes: number;
  install_location: string;
  uninstall_string: string;
  quiet_uninstall_string: string;
  hive: string;
  key: string;
  system_component: boolean;
  is_64: boolean;
}

export interface StartupEntry {
  id: string;
  name: string;
  command: string;
  location: string;
  kind: string;
  enabled: boolean;
  impact: string;
  publisher: string;
  source: string;
}

export interface PluginEntry {
  id: string;
  browser: string;
  profile: string;
  name: string;
  version: string;
  publisher: string;
  enabled: boolean;
  kind: string;
  path: string;
  location: string;
}

export interface DiskEntry {
  path: string;
  bytes: number;
  files: number;
}

export interface TypeEntry {
  kind: string;
  bytes: number;
  files: number;
}

export interface DiskFile {
  path: string;
  bytes: number;
  modified: string;
}

export interface DiskAnalysis {
  root: string;
  total_bytes: number;
  file_count: number;
  dir_count: number;
  top_dirs: DiskEntry[];
  types: TypeEntry[];
  largest: DiskFile[];
  errors: string[];
  truncated: boolean;
}

export interface DuplicateFile {
  path: string;
  modified: string;
}

export interface DuplicateGroup {
  id: string;
  size: number;
  hash: string;
  files: DuplicateFile[];
  wasted_bytes: number;
}

export interface DuplicateReport {
  roots: string[];
  groups: DuplicateGroup[];
  scanned: number;
  wasted_bytes: number;
  errors: string[];
}

export interface DuplicateDeleteResult {
  deleted: string[];
  failed: string[];
  saved_bytes: number;
}

export interface LargeFileReport {
  roots: string[];
  min_size: number;
  older_than_days: number;
  files: DiskFile[];
  total_bytes: number;
  scanned: number;
  errors: string[];
  truncated: boolean;
}

export interface EmptyFolderReport {
  roots: string[];
  folders: string[];
  count: number;
  errors: string[];
}

export interface PortableApp {
  name: string;
  path: string;
  exe: string;
}

export interface PortableAppsReport {
  apps: PortableApp[];
  errors: string[];
}

export interface QuarantineEntry {
  original: string;
  quarantined: string;
  bytes: number;
}

export interface QuarantineBatch {
  id: string;
  created: string;
  entries: QuarantineEntry[];
}

export interface MinidumpEntry {
  file: string;
  bug_check: string;
  driver: string;
  size_bytes: number;
  modified: string;
}

export interface PrivacyTrace {
  name: string;
  path: string;
  bytes: number;
}

export interface ContextMenuEntry {
  scope: string;
  name: string;
  command: string;
  key_path: string;
}

export interface ServiceEntry {
  name: string;
  display_name: string;
  state: string;
  start_type: string;
}

export interface ScheduledTaskEntry {
  name: string;
  status: string;
  next_run: string;
  task_to_run: string;
}

export interface RestorePoint {
  sequence: number;
  description: string;
  created: string;
  kind: string;
}

export interface ProcessEntry {
  pid: number;
  name: string;
  memory_bytes: number;
  publisher: string;
  impact: number;
  state: string;
  safe_to_suspend: boolean;
  reason: string;
}

export interface SoftwarePackage {
  id: string;
  name: string;
  current_version: string;
  available_version: string;
  source: string;
}

export interface WindowsUpdateItem {
  id: string;
  title: string;
  kind: string;
  size: number;
  severity: string;
}

export interface SoftwareUpdateReport {
  available: boolean;
  source: string;
  packages: SoftwarePackage[];
  windows_updates: WindowsUpdateItem[];
  output: string;
  error: string | null;
}

export interface DriverUpdate {
  id: string;
  title: string;
  device: string;
  version: string;
  date: string;
  class: string;
  manufacturer: string;
  installed: boolean;
  /** Windows Update treats this as optional, so it is never installed automatically. */
  optional: boolean;
  /** A previously hidden offer. Listed so it can be found again, never installed by default. */
  hidden: boolean;
}

export interface DriverUpdateReport {
  available: boolean;
  drivers: DriverUpdate[];
  output: string;
  error: string | null;
}

export interface DriverCatalogueStatus {
  cached: boolean;
  fetched: string;
  age_hours: number;
  stale: boolean;
  entries: number;
  samples: number;
  path: string;
  source: string;
  license: string;
}

export interface DriverMatch {
  entry_id: string;
  category: string;
  product: string;
  company: string;
  file_version: string;
  original_filename: string;
  path: string;
  file_name: string;
  sha256: string;
  bytes: number;
  summary: string;
  tags: string[];
  reference: string;
}

export interface InstalledDriver {
  /** Published name in the driver store (e.g. `oem8.inf`). */
  published_name: string;
  /** Original INF name shipped by the vendor. */
  original_name: string;
  provider: string;
  class_name: string;
  /** Raw `Driver Version` value (`mm/dd/yyyy x.y.z` on Windows). */
  version: string;
  signer: string;
}

export interface DriverInventory {
  drivers: InstalledDriver[];
  error: string | null;
}

export interface DriverCatalogueReport {
  status: DriverCatalogueStatus;
  checked: number;
  folders: string[];
  matches: DriverMatch[];
  errors: string[];
}

export interface InstallReport {
  ok: number;
  failed: string[];
  requires_reboot: boolean;
  output: string;
}

export interface UpdateProgress {
  id: string;
  name: string;
  index: number;
  total: number;
  status: string;
  message: string;
}

export interface SchedulerStatus {
  exists: boolean;
  status: string;
  next_run: string;
  last_run: string;
  task_name: string;
  command: string;
}

export interface CloudProvider {
  id: string;
  name: string;
  detected: boolean;
  path: string;
  bytes: number;
  items: number;
  note: string;
}

export interface CloudReport {
  providers: CloudProvider[];
  findings: Finding[];
  total_bytes: number;
  total_items: number;
}

export interface CloudCleanResult {
  bytes: number;
  items: number;
  message: string;
}

export interface LogEntry {
  time: string;
  level: string;
  message: string;
}

export interface WipeProgress {
  bytes_written: number;
  target_bytes: number;
  pass: number;
  passes: number;
  done: boolean;
  cancelled: boolean;
}

export type View =
  | "health"
  | "custom"
  | "registry"
  | "tools"
  | "options"
  | "log"
  | "help";
