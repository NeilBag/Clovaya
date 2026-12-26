import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  Bootstrap,
  BrowserProfileView,
  CleanPayload,
  CleanProgress,
  CloudCleanResult,
  CloudReport,
  ContextMenuEntry,
  DiskAnalysis,
  DriverCatalogueReport,
  DriverCatalogueStatus,
  DriverInventory,
  DriverUpdateReport,
  DuplicateDeleteResult,
  DuplicateReport,
  EmptyFolderReport,
  HealthPayload,
  InstallReport,
  LargeFileReport,
  MinidumpEntry,
  LogEntry,
  MonitorSnapshot,
  PluginEntry,
  PortableAppsReport,
  PrivacyTrace,
  QuarantineBatch,
  ProcessEntry,
  RegistryFixPayload,
  RegistryReport,
  RestorePoint,
  SaveSettingsResult,
  ScanReport,
  SchedulerSettings,
  SchedulerStatus,
  ScheduledTaskEntry,
  SecurityActionId,
  SecurityFinding,
  SecurityReport,
  ServiceEntry,
  Settings,
  SoftwareUpdateReport,
  StartupEntry,
  UninstallEntry,
  WipeProgress,
} from "./types";

export const isTauri = () =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function call<T>(command: string, args?: Record<string, unknown>) {
  if (!isTauri()) {
    throw new Error(
      "The interface is running outside its desktop shell. Start Clovaya from the installed app or `npm run tauri dev`.",
    );
  }
  return invoke<T>(command, args);
}

export const api = {
  bootstrap: () => call<Bootstrap>("bootstrap"),
  lastHealth: () => call<HealthPayload | null>("last_health"),
  scanHealth: () => call<HealthPayload>("scan_health"),
  scanCustom: (sections: string[]) =>
    call<ScanReport>("scan_custom", { sections }),
  cancelScan: () => call<void>("cancel_scan"),
  clean: (scanId: string, ids: string[], dryRun?: boolean) =>
    call<CleanPayload>("clean", { scanId, ids, dryRun }),
  cancelClean: () => call<void>("cancel_clean"),
  scanRegistry: () => call<RegistryReport>("scan_registry"),
  fixRegistry: (ids: string[]) =>
    call<RegistryFixPayload>("fix_registry", { ids }),
  saveSettings: (settings: Settings) =>
    call<SaveSettingsResult>("save_settings", { settings }),
  browserProfiles: () => call<BrowserProfileView[]>("browser_profiles"),

  securityScan: () => call<SecurityReport>("security_scan"),
  securityLast: () => call<SecurityReport | null>("security_last"),
  securityClearLast: () => call<void>("security_clear_last"),
  securityQuarantine: (paths: string[]) =>
    call<string>("security_quarantine", { paths }),
  securityRemoveAutorun: (hive: string, keyPath: string, value: string) =>
    call<string>("security_remove_autorun", { hive, keyPath, value }),
  securityRemoveTask: (name: string) =>
    call<string>("security_remove_task", { name }),
  securityResetProxy: () => call<string>("security_reset_proxy"),
  securityResetHosts: () => call<string>("security_reset_hosts"),
  securityStopProcess: (pid: number) =>
    call<string>("security_stop_process", { pid }),
  securityOpenDefender: () => call<void>("security_open_defender"),
  securityRunDefenderScan: () => call<string>("security_run_defender_scan"),

  uninstallers: () => call<UninstallEntry[]>("tools_uninstallers"),
  uninstall: (id: string, quiet: boolean) =>
    call<string>("tools_uninstall", { id, quiet }),
  deleteUninstallEntry: (id: string) =>
    call<void>("tools_delete_uninstall_entry", { id }),
  uninstallLeftovers: (appName: string, installLocation: string) =>
    call<string[]>("tools_uninstall_leftovers", { appName, installLocation }),
  forceUninstall: (id: string) =>
    call<string>("tools_force_uninstall", { id }),
  uninstallBatch: (ids: string[], quiet: boolean) =>
    call<[string, string][]>("tools_uninstall_batch", { ids, quiet }),
  deleteLargeFiles: (paths: string[]) =>
    call<number>("tools_delete_large_files", { paths }),
  setServiceStart: (name: string, startType: string) =>
    call<void>("tools_set_service_start", { name, startType }),
  setTaskEnabled: (name: string, enabled: boolean) =>
    call<void>("tools_set_task_enabled", { name, enabled }),
  hostsSave: (text: string) => call<string>("tools_hosts_save", { text }),
  rulesDryRun: (text: string) => call<string>("rules_dry_run", { text }),
  scanHistoryExportCsv: (path: string, outputPath: string) =>
    call<string>("tools_scan_history_export_csv", { path, outputPath }),
  scanHistoryDiff: (current: string, previous: string) =>
    call<[string, number, number][]>("tools_scan_history_diff", { current, previous }),
  clearMuiCache: () => call<number>("tools_clear_mui_cache"),
  fixAssociations: () => call<string>("tools_fix_associations"),
  startup: () => call<StartupEntry[]>("tools_startup"),
  setStartup: (id: string, enabled: boolean) =>
    call<void>("tools_set_startup", { id, enabled }),
  deleteStartup: (id: string) => call<void>("tools_delete_startup", { id }),
  plugins: () => call<PluginEntry[]>("tools_plugins"),
  analyzeDisk: (root: string) =>
    call<DiskAnalysis>("tools_disk_analyze", { root }),
  largeFiles: (roots: string[], minSize: number, olderThanDays: number, topN: number) =>
    call<LargeFileReport>("tools_large_files", {
      roots,
      minSize,
      olderThanDays,
      topN,
    }),
  emptyFolders: (roots: string[], keepHidden?: boolean) =>
    call<EmptyFolderReport>("tools_empty_folders", { roots, keepHidden }),
  deleteEmptyFolders: (paths: string[]) =>
    call<number>("tools_delete_empty_folders", { paths }),
  portableApps: (roots: string[]) =>
    call<PortableAppsReport>("tools_portable_apps", { roots }),
  batteryReport: () => call<string>("tools_battery_report"),
  minidumpScan: () => call<MinidumpEntry[]>("tools_minidump_scan"),
  diskHealth: () => call<string>("tools_disk_health"),
  startupImpact: () => call<[string, number][]>("tools_startup_impact"),
  hostsView: () => call<string>("tools_hosts_view"),
  dnsFlush: () => call<string>("tools_dns_flush"),
  windowsPrivacyTraces: () => call<PrivacyTrace[]>("tools_windows_privacy_traces"),
  scanHistoryList: () => call<string[]>("tools_scan_history_list"),
  scanHistoryRead: (path: string) => call<ScanReport>("tools_scan_history_read", { path }),
  scanHistoryDelete: (path: string) =>
    call<void>("tools_scan_history_delete", { path }),
  rulesSave: (text: string, filename: string) =>
    call<string>("rules_save", { text, filename }),
  quarantineAutoPurge: (days: number) =>
    call<void>("tools_quarantine_auto_purge", { days }),
  exportDiagnostics: (outputPath: string) =>
    call<string>("tools_export_diagnostics", { outputPath }),
  rulesValidate: (text: string) => call<string[]>("rules_validate", { text }),
  cookieAllowlistExport: (path: string) =>
    call<void>("tools_cookie_allowlist_export", { path }),
  cookieAllowlistImport: (path: string) =>
    call<number>("tools_cookie_allowlist_import", { path }),
  quarantineList: () => call<QuarantineBatch[]>("tools_quarantine_list"),
  quarantineRestore: (batchId: string) =>
    call<number>("tools_quarantine_restore", { batchId }),
  quarantinePurge: (batchId: string) =>
    call<void>("tools_quarantine_purge", { batchId }),
  searchIndexSize: () => call<number>("tools_search_index_size"),
  rebuildSearchIndex: () => call<string>("tools_rebuild_search_index"),
  cleanWindowsUpdateCache: () => call<number>("tools_clean_windows_update_cache"),
  cleanupWinsxs: (resetBase: boolean) =>
    call<string>("tools_cleanup_winsxs", { resetBase }),
  cancelWinsxs: () => call<void>("tools_cancel_winsxs"),
  findBrokenShortcuts: (roots: string[]) =>
    call<string[]>("tools_find_broken_shortcuts", { roots }),
  deleteBrokenShortcuts: (paths: string[]) =>
    call<number>("tools_delete_broken_shortcuts", { paths }),
  contextMenu: () => call<ContextMenuEntry[]>("tools_context_menu"),
  services: () => call<ServiceEntry[]>("tools_services"),
  scheduledTasks: () => call<ScheduledTaskEntry[]>("tools_scheduled_tasks"),
  findDuplicates: (roots: string[], minSize: number) =>
    call<DuplicateReport>("tools_find_duplicates", { roots, minSize }),
  deleteDuplicates: (keepPath: string, deletePaths: string[]) =>
    call<DuplicateDeleteResult>("tools_delete_duplicates", {
      keepPath,
      deletePaths,
    }),
  restorePoints: () => call<RestorePoint[]>("tools_restore_points"),
  createRestorePoint: (description: string) =>
    call<string>("tools_create_restore_point", { description }),
  deleteRestorePoint: (sequence: number) =>
    call<void>("tools_delete_restore_point", { sequence }),
  cloudScan: () => call<CloudReport>("tools_cloud_scan"),
  cloudClean: (finding: unknown) =>
    call<CloudCleanResult>("tools_cloud_clean", { finding }),
  processes: () => call<ProcessEntry[]>("tools_processes"),
  suspendProcess: (pid: number) =>
    call<void>("tools_suspend_process", { pid }),
  resumeProcess: (pid: number) =>
    call<void>("tools_resume_process", { pid }),
  resumeAll: () => call<number>("tools_resume_all"),
  softwareScan: () => call<SoftwareUpdateReport>("tools_software_scan"),
  softwareInstall: (ids: string[], windowsUpdateIds: string[]) =>
    call<InstallReport>("tools_software_install", { ids, windowsUpdateIds }),
  driverScan: () => call<DriverUpdateReport>("tools_driver_scan"),
  driverInstall: (ids: string[]) =>
    call<InstallReport>("tools_driver_install", { ids }),
  driverCatalogueStatus: () =>
    call<DriverCatalogueStatus>("tools_driver_catalogue_status"),
  driverCatalogueRefresh: () =>
    call<DriverCatalogueStatus>("tools_driver_catalogue_refresh"),
  driverVulnerableScan: (refresh: boolean) =>
    call<DriverCatalogueReport>("tools_driver_vulnerable_scan", { refresh }),
  driverInventory: () => call<DriverInventory>("tools_driver_inventory"),
  wipeFreeSpace: (
    drive: string,
    passes: number,
    capMb: number,
    confirm: boolean,
  ) =>
    call<WipeProgress>("tools_wipe_free_space", {
      drive,
      passes,
      capMb,
      confirm,
    }),
  cancelWipe: () => call<void>("tools_cancel_wipe"),

  schedulerStatus: () => call<SchedulerStatus>("scheduler_status"),
  schedulerCreate: (schedulerSettings: SchedulerSettings) =>
    call<SchedulerStatus>("scheduler_create", { schedulerSettings }),
  schedulerDelete: () => call<void>("scheduler_delete"),
  schedulerRun: () => call<string>("scheduler_run"),
  schedulerSetEnabled: (enabled: boolean) =>
    call<void>("scheduler_set_enabled", { enabled }),

  monitorStart: () => call<MonitorSnapshot>("monitor_start"),
  monitorStop: () => call<MonitorSnapshot>("monitor_stop"),

  logs: (limit = 250) => call<LogEntry[]>("get_logs", { limit }),
  clearLogs: () => call<void>("clear_logs"),
  openLogs: () => call<void>("open_logs_folder"),
  openBackup: () => call<void>("open_backup_folder"),
  openRules: () => call<void>("open_rules_folder"),
  openAppData: () => call<void>("open_app_data_folder"),
  openPath: (path: string) => call<void>("open_path", { path }),
  revealPath: (path: string) => call<void>("reveal_path", { path }),
  openUrl: (url: string) => call<void>("open_url", { url }),
  setUiZoom: (scale: number) => call<void>("set_ui_zoom", { scale }),
  restartAsAdmin: () => call<void>("restart_as_admin"),
};

export function onMonitorUpdate(
  handler: (snapshot: MonitorSnapshot) => void,
): Promise<UnlistenFn> {
  if (!isTauri()) return Promise.resolve(() => {});
  return listen<MonitorSnapshot>("monitor-update", (event) =>
    handler(event.payload),
  );
}

export function onCleanProgress(
  handler: (progress: CleanProgress) => void,
): Promise<UnlistenFn> {
  if (!isTauri()) return Promise.resolve(() => {});
  return listen<CleanProgress>("clean-progress", (event) =>
    handler(event.payload),
  );
}

export function onTrayHealth(handler: () => void): Promise<UnlistenFn> {
  if (!isTauri()) return Promise.resolve(() => {});
  return listen("tray-health", handler);
}

export function onWinsxsProgress(
  handler: (percent: number) => void,
): Promise<UnlistenFn> {
  if (!isTauri()) return Promise.resolve(() => {});
  return listen<number>("winsxs-progress", (event) => handler(event.payload));
}

export function onWipeProgress(
  handler: (progress: WipeProgress) => void,
): Promise<UnlistenFn> {
  if (!isTauri()) return Promise.resolve(() => {});
  return listen<WipeProgress>("wipe-progress", (event) => handler(event.payload));
}

export function onSecurityProgress(
  handler: (phase: string) => void,
): Promise<UnlistenFn> {
  if (!isTauri()) return Promise.resolve(() => {});
  return listen<string>("security-progress", (event) => handler(event.payload));
}

export function onDriverCatalogueProgress(
  handler: (phase: string) => void,
): Promise<UnlistenFn> {
  if (!isTauri()) return Promise.resolve(() => {});
  return listen<string>("driver-catalogue-progress", (event) =>
    handler(event.payload),
  );
}
