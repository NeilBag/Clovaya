import { useEffect, useMemo, useRef, useState } from "react";
import { api, isTauri, onMonitorUpdate, onTrayHealth } from "./api";
import {
  AppContext,
  type AppContextValue,
  type ConfirmSpec,
  type ReviewOptions,
  type ToastTone,
  type ToolId,
} from "./app-context";
import { ConfirmDialog, Icon, Toast } from "./components/ui";
import { formatCount, formatDate, formatShortDate } from "./format";
import type {
  Bootstrap,
  CleanPayload,
  HealthPayload,
  MonitorSnapshot,
  SaveSettingsResult,
  ScanReport,
  Settings,
  View,
} from "./types";
import { ReviewDrawer } from "./components/ReviewDrawer";
import { HealthView } from "./views/HealthView";
import { CustomCleanView } from "./views/CustomCleanView";
import { RegistryView } from "./views/RegistryView";
import { ToolsView } from "./views/ToolsView";
import { OptionsView } from "./views/OptionsView";
import { ServiceLogView } from "./views/ServiceLogView";
import { HelpView } from "./views/HelpView";

const TOOL_IDS: ToolId[] = [
  "uninstaller",
  "startup",
  "disk",
  "duplicates",
  "plugins",
  "restore",
  "wipe",
  "software",
  "drivers",
  "monitor",
  "cloud",
  "processes",
  "largefiles",
  "emptyfolders",
  "portable",
  "maintenance",
  "sysmanagers",
  "quarantine",
  "systemhealth",
  "privacy",
  "security",
  "scanhistory",
  "ruleauthoring",
];

const VIEWS: View[] = ["health", "custom", "registry", "tools", "options", "log", "help"];

const TOOL_LABELS: { id: ToolId; label: string; icon: Parameters<typeof Icon>[0]["name"] }[] = [
  { id: "uninstaller", label: "Uninstaller", icon: "software" },
  { id: "startup", label: "Startup", icon: "startup" },
  { id: "disk", label: "Disk analyzer", icon: "disk" },
  { id: "duplicates", label: "Duplicate finder", icon: "duplicate" },
  { id: "plugins", label: "Browser plugins", icon: "plugin" },
  { id: "restore", label: "Restore points", icon: "restore" },
  { id: "wipe", label: "Drive wiper", icon: "wipe" },
  { id: "software", label: "Software updater", icon: "download" },
  { id: "drivers", label: "Driver updater", icon: "driver" },
  { id: "monitor", label: "Monitor", icon: "monitor" },
  { id: "cloud", label: "Cloud cleaner", icon: "cloud" },
  { id: "processes", label: "Process manager", icon: "cpu" },
  { id: "largefiles", label: "Large files", icon: "disk" },
  { id: "emptyfolders", label: "Empty folders", icon: "disk" },
  { id: "portable", label: "Portable apps", icon: "software" },
  { id: "maintenance", label: "Maintenance", icon: "disk" },
  { id: "sysmanagers", label: "System managers", icon: "startup" },
  { id: "quarantine", label: "Quarantine", icon: "restore" },
  { id: "systemhealth", label: "System health", icon: "disk" },
  { id: "privacy", label: "Privacy", icon: "plugin" },
  { id: "security", label: "Security scan", icon: "shield" },
  { id: "scanhistory", label: "Scan history", icon: "disk" },
  { id: "ruleauthoring", label: "Rule authoring", icon: "disk" },
];

function isToolId(value: string): value is ToolId {
  return TOOL_IDS.includes(value as ToolId);
}

function isView(value: string): value is View {
  return VIEWS.includes(value as View);
}

interface ReviewState {
  scan: ScanReport;
  options?: ReviewOptions;
}

export function App() {
  const [bootstrap, setBootstrap] = useState<Bootstrap | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [view, setView] = useState<View>("health");
  const [tool, setTool] = useState<ToolId>("uninstaller");
  const [health, setHealth] = useState<HealthPayload | null>(null);
  const [customScan, setCustomScan] = useState<ScanReport | null>(null);
  const [lastClean, setLastClean] = useState<CleanPayload | null>(null);
  const [monitor, setMonitor] = useState<MonitorSnapshot>({
    running: false,
    last_check: null,
    savings_bytes: 0,
    savings_items: 0,
    note: "Monitoring is off.",
  });
  const [busy, setBusy] = useState<string | null>(null);
  const [securityAlert, setSecurityAlert] = useState(0);
  const [review, setReview] = useState<ReviewState | null>(null);
  const [confirmSpec, setConfirmSpec] = useState<ConfirmSpec | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);
  const [toast, setToast] = useState<{ id: number; message: string; tone: ToastTone } | null>(null);
  const mainRef = useRef<HTMLElement>(null);

  const settings = bootstrap?.settings;

  useEffect(() => {
    const dark = bootstrap?.settings?.dark_theme ?? false;
    document.documentElement.dataset.theme = dark ? "dark" : "light";
  }, [bootstrap]);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        if (!isTauri()) {
          throw new Error(
            "The interface is open outside its desktop shell. Start Clovaya with `npm run tauri dev` or from the installed app.",
          );
        }
        const boot = await api.bootstrap();
        if (cancelled) return;
        setBootstrap(boot);
        setMonitor(boot.monitor);
        try {
          const previousHealth = await api.lastHealth();
          if (!cancelled && previousHealth) setHealth(previousHealth);
        } catch {
          // A previous health reading is optional; the scan remains the source of truth.
        }
        const startView = isView(boot.settings.default_screen)
          ? boot.settings.default_screen
          : "health";
        setView(startView);
        if (startView === "tools" && isToolId(boot.settings.ui.last_tools_tab)) {
          setTool(boot.settings.ui.last_tools_tab);
        }
        // Opt-in boot-time quick check: read-only startup-impact summary.
        // Runs once per launch, never deletes, and only shows a toast.
        if (boot.settings.boot_check_enabled) {
          try {
            const impact = await api.startupImpact();
            if (!cancelled) {
              const count = impact.reduce((sum, [text]) => {
                try {
                  const parsed = JSON.parse(text);
                  return sum + (Array.isArray(parsed) ? parsed.length : 1);
                } catch {
                  return sum + (text.trim() ? 1 : 0);
                }
              }, 0);
              notify(
                count > 0
                  ? `Boot-time quick check: ${count} startup-impact event${count === 1 ? "" : "s"} in the log. Open System health in Tools for details.`
                  : "Boot-time quick check: no startup-impact events found.",
                "info",
              );
            }
          } catch {
            // The quick check is best-effort; a failed read changes nothing.
          }
        }
        // Surface anything the last security review flagged, so it is not forgotten.
        try {
          const lastSecurity = await api.securityLast();
          const alertCount = lastSecurity
            ? lastSecurity.counts.critical + lastSecurity.counts.high
            : 0;
          if (!cancelled) {
            setSecurityAlert(alertCount);
            if (alertCount > 0) {
              notify(
                `The last security review found ${alertCount} indicator(s) that still need attention. Open Security scan in Tools.`,
                "error",
              );
            }
          }
        } catch {
          // A missing review is not an error; the tool simply starts empty.
        }
      } catch (error) {
        if (!cancelled) setLoadError(error instanceof Error ? error.message : String(error));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!bootstrap) return;
    let disposed = false;
    let unlistenMonitor: (() => void) | undefined;
    let unlistenTray: (() => void) | undefined;
    void onMonitorUpdate((snapshot) => {
      if (!disposed) setMonitor(snapshot);
    }).then((unlisten) => {
      unlistenMonitor = unlisten;
    });
    void onTrayHealth(() => {
      if (disposed) return;
      navigate("health");
      notify("Health check opened from the tray. Nothing has been read yet.", "info");
    }).then((unlisten) => {
      unlistenTray = unlisten;
    });
    return () => {
      disposed = true;
      unlistenMonitor?.();
      unlistenTray?.();
    };
  }, [bootstrap]);

  useEffect(() => {
    if (!settings) return;
    void api.setUiZoom(settings.webview_zoom).catch(() => {
      // Older webviews can refuse a zoom command; layout stays at 100% rather than breaking.
    });
  }, [settings?.webview_zoom]);

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 7000);
    return () => window.clearTimeout(timer);
  }, [toast]);

  function notify(message: string, tone: ToastTone = "info") {
    setToast({ id: Date.now(), message, tone });
  }

  function navigate(next: View) {
    setView(next);
    setReview(null);
    window.requestAnimationFrame(() => {
      mainRef.current?.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
    });
  }

  function selectTool(next: ToolId) {
    setTool(next);
    setView("tools");
    setReview(null);
    if (bootstrap && bootstrap.settings.ui.last_tools_tab !== next) {
      const nextSettings: Settings = {
        ...bootstrap.settings,
        ui: { ...bootstrap.settings.ui, last_tools_tab: next },
      };
      void saveSettings(nextSettings).catch(() => {
        // saveSettings already reported the failure; the tool still opens.
      });
    }
    window.requestAnimationFrame(() => {
      mainRef.current?.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
    });
  }

  async function saveSettings(next: Settings): Promise<SaveSettingsResult> {
    try {
      const result = await api.saveSettings(next);
      setBootstrap((current) =>
        current ? { ...current, settings: result.settings } : current,
      );
      return result;
    } catch (error) {
      notify(error instanceof Error ? error.message : String(error), "error");
      throw error;
    }
  }

  function patchSettings(patch: Partial<Settings>) {
    setBootstrap((current) =>
      current ? { ...current, settings: { ...current.settings, ...patch } } : current,
    );
  }

  async function refreshBootstrap() {    try {
      const boot = await api.bootstrap();
      setBootstrap(boot);
      setMonitor(boot.monitor);
    } catch (error) {
      notify(error instanceof Error ? error.message : String(error), "error");
      throw error;
    }
  }

  async function refreshSecurityAlert() {
    try {
      const last = await api.securityLast();
      setSecurityAlert(last ? last.counts.critical + last.counts.high : 0);
    } catch {
      // A missing or unreadable review simply means there is no alert to show.
    }
  }

  function openReview(scan: ScanReport, options?: ReviewOptions) {
    setReview({ scan, options });
  }

  async function handleClean(scan: ScanReport, ids: string[]) {
    setBusy("clean");
    try {
      const result = await api.clean(scan.id, ids, bootstrap?.settings?.clean_default_dry_run);
      setLastClean(result);
      if (result.report.cancelled) {
        notify(
          `Cleaning stopped before every selected item was removed. ${result.report.removed_items > 0 ? `${result.report.removed_items.toLocaleString()} ${result.report.removed_items === 1 ? "item" : "items"} removed so far.` : "Nothing was removed."} The reviewed scan is still open.`,
          "info",
        );
        return;
      }
      setHealth(null);
      setCustomScan(null);
      setReview(null);
      navigate("health");
      notify(
        `${result.report.failed.length > 0 ? "Clean finished with items left in place." : "Reviewed clean complete."} ${result.report.removed_bytes > 0 ? `${result.report.removed_items.toLocaleString()} ${result.report.removed_items === 1 ? "item" : "items"} reported.` : ""}`,
        result.report.failed.length > 0 ? "info" : "success",
      );
    } catch (error) {
      notify(error instanceof Error ? error.message : String(error), "error");
      throw error;
    } finally {
      setBusy(null);
    }
  }

  function requestConfirm(spec: ConfirmSpec) {
    setConfirmSpec(spec);
  }

  async function runConfirm() {
    if (!confirmSpec) return;
    setConfirmBusy(true);
    try {
      await confirmSpec.onConfirm();
      setConfirmSpec(null);
    } catch (error) {
      notify(error instanceof Error ? error.message : String(error), "error");
    } finally {
      setConfirmBusy(false);
    }
  }

  const contextValue = useMemo<AppContextValue | null>(() => {
    if (!bootstrap || !settings) return null;
    return {
      bootstrap,
      settings,
      health,
      lastClean,
      customScan,
      monitor,
      busy,
      setBusy,
      securityAlert,
      refreshSecurityAlert,
      isAdmin: Boolean(bootstrap.system?.is_admin),
      view,
      tool,
      navigate,
      setTool: selectTool,
      setHealth,
      setCustomScan,
      setLastClean,
      setMonitor,
      saveSettings,
      patchSettings,
      refreshBootstrap,
      notify,
      confirm: requestConfirm,
      openReview,
    };
  }, [
    bootstrap,
    settings,
    health,
    lastClean,
    customScan,
    monitor,
    busy,
    view,
    tool,
    securityAlert,
  ]);

  if (loading) {
    return <LoadingScreen />;
  }

  if (loadError || !bootstrap || !settings || !contextValue) {
    return (
      <LoadError
        message={
          loadError ??
          "Clovaya could not read its local service record. Close and reopen the desktop app."
        }
      />
    );
  }

  const activeTool = TOOL_LABELS.find((item) => item.id === tool);
  const lastScanDate =
    health?.summary.report.finished ?? bootstrap.last_scan?.finished ?? null;
  const osName = bootstrap.system?.os_name ?? "Windows";
  const osVersion = bootstrap.system?.os_version ?? "";
  const osLabel =
    !osVersion || osName.includes(osVersion)
      ? osName
      : osVersion.includes(osName)
        ? osVersion
        : `${osName} ${osVersion}`;

  return (
    <AppContext.Provider value={contextValue}>
      <a className="skip-link" href="#main-content">
        Skip to the service screen
      </a>
      <div className="app-shell">
        <aside className="sidebar">
          <div className="brand">
            <img src="/clovaya-mark.svg" alt="" width={34} height={34} />
            <div>
              <span className="brand-word">Clovaya</span>
              <span className="brand-sub">Service console</span>
            </div>
          </div>

          <div className="nav-scroll">
            <nav aria-label="Service screens">
              <p className="nav-group-label">Service</p>
              <button
                className={`nav-item ${view === "health" ? "active" : ""}`}
                onClick={() => navigate("health")}
                title="Health check"
                aria-current={view === "health" ? "page" : undefined}
              >
                <Icon name="health" />
                <span>Health check</span>
                {health ? <em className="nav-count">{formatCount(health.summary.selected_items)}</em> : null}
              </button>
              <button
                className={`nav-item ${view === "custom" ? "active" : ""}`}
                onClick={() => navigate("custom")}
                title="Custom clean"
                aria-current={view === "custom" ? "page" : undefined}
              >
                <Icon name="clean" />
                <span>Custom clean</span>
              </button>
              <button
                className={`nav-item ${view === "registry" ? "active" : ""}`}
                onClick={() => navigate("registry")}
                title="Registry review"
                aria-current={view === "registry" ? "page" : undefined}
              >
                <Icon name="registry" />
                <span>Registry review</span>
              </button>
            </nav>

            <nav aria-label="Tools">
              <p className="nav-group-label">Tools</p>
              {TOOL_LABELS.map((item) => (
                <button
                  key={item.id}
                  className={`nav-item tool-nav ${view === "tools" && tool === item.id ? "active" : ""}`}
                  onClick={() => selectTool(item.id)}
                  title={item.label}
                  aria-current={
                    view === "tools" && tool === item.id ? "page" : undefined
                  }
                >
                  <Icon name={item.icon} />
                  <span>{item.label}</span>
                  {item.id === "security" && securityAlert > 0 ? (
                    <em className="nav-count">{formatCount(securityAlert)}</em>
                  ) : null}
                </button>
              ))}
            </nav>

            <nav aria-label="System">
              <p className="nav-group-label">System</p>
              <button
                className={`nav-item ${view === "options" ? "active" : ""}`}
                onClick={() => navigate("options")}
                title="Options"
                aria-current={view === "options" ? "page" : undefined}
              >
                <Icon name="settings" />
                <span>Options</span>
              </button>
              <button
                className={`nav-item ${view === "log" ? "active" : ""}`}
                onClick={() => navigate("log")}
                title="Service log"
                aria-current={view === "log" ? "page" : undefined}
              >
                <Icon name="log" />
                <span>Service log</span>
              </button>
              <button
                className={`nav-item ${view === "help" ? "active" : ""}`}
                onClick={() => navigate("help")}
                title="Help manual"
                aria-current={view === "help" ? "page" : undefined}
              >
                <Icon name="info" />
                <span>Help manual</span>
              </button>
            </nav>
          </div>

          <div className="sidebar-foot">
            <div className="local-badge">
              <span aria-hidden="true" />
              Local instrument
            </div>
            <span>
              v{bootstrap.system?.app_version ?? "1.0.0"} · rules r{bootstrap.rules.revision}
            </span>
            <span>{bootstrap.rules.section_count} sections on this PC</span>
          </div>
        </aside>

        <div className="app-body">
          <header className="topbar">
            <div className="topbar-host">
              <span className="kicker">Service record</span>
              <strong>{bootstrap.system?.hostname ?? "This PC"}</strong>
              <span className="topbar-separator" aria-hidden="true">
                /
              </span>
              <span>
                {osLabel}
              </span>
            </div>
            <div className="topbar-actions">
              <span className="topbar-status">
                <span className="status-square" aria-hidden="true" />
                No upload path
              </span>
              <button
                className={`authority ${bootstrap.system?.is_admin ? "is-admin" : ""}`}
                onClick={() => navigate("health")}
                title={
                  bootstrap.system?.is_admin
                    ? "Clovaya is running with administrator rights."
                    : "Some machine-wide work needs an administrator. Open Health check to restart elevated."
                }
              >
                <Icon name="shield" />
                {bootstrap.system?.is_admin ? "Administrator" : "Standard user"}
              </button>
              <button
                className="icon-button"
                aria-label="Open options"
                onClick={() => navigate("options")}
              >
                <Icon name="settings" />
              </button>
            </div>
          </header>

          <main id="main-content" className="main-scroll" tabIndex={-1} ref={mainRef}>
            <div className="page">
              {view === "health" ? <HealthView /> : null}
              {view === "custom" ? <CustomCleanView /> : null}
              {view === "registry" ? <RegistryView /> : null}
              {view === "tools" ? <ToolsView /> : null}
              {view === "options" ? <OptionsView /> : null}
              {view === "log" ? <ServiceLogView /> : null}
               {view === "help" ? <HelpView /> : null}
            </div>
          </main>

          <footer className="service-bar">
            <span className="service-bar-local">
              <span aria-hidden="true" />
              Cleaning stays local
            </span>
            <span>Rule revision {bootstrap.rules.revision}</span>
            <span className="service-bar-hide">
              {activeTool && view === "tools" ? `Tool / ${activeTool.label}` : `Screen / ${view}`}
            </span>
            <span>
              {lastScanDate ? `Last read ${formatShortDate(lastScanDate)}` : "No recorded read"}
            </span>
            {health?.summary.report.cancelled ? <span className="bar-warning">Partial read</span> : null}
          </footer>
        </div>
      </div>

      {review ? (
        <ReviewDrawer
          scan={review.scan}
          initialGroup={review.options?.group}
          onClose={() => setReview(null)}
          onClean={handleClean}
        />
      ) : null}

      {confirmSpec ? (
        <ConfirmDialog
          title={confirmSpec.title}
          consequence={confirmSpec.consequence}
          details={confirmSpec.details}
          confirmLabel={confirmSpec.confirmLabel}
          destructive={confirmSpec.destructive}
          busy={confirmBusy}
          onClose={() => {
            if (!confirmBusy) setConfirmSpec(null);
          }}
          onConfirm={runConfirm}
        />
      ) : null}

      {toast ? (
        <Toast
          key={toast.id}
          message={toast.message}
          tone={toast.tone}
          onClose={() => setToast(null)}
        />
      ) : null}
    </AppContext.Provider>
  );
}

function LoadingScreen() {
  return (
    <div className="launch-screen">
      <img src="/clovaya-mark.svg" alt="" width={54} height={54} />
      <h1>Opening the service record…</h1>
      <div className="line-progress launch-progress" aria-hidden="true">
        <span />
      </div>
      <p className="muted">Reading local settings, rule revision and the last health record.</p>
    </div>
  );
}

function LoadError({ message }: { message: string }) {
  return (
    <div className="launch-screen">
      <img src="/clovaya-mark.svg" alt="" width={54} height={54} />
      <h1>The desktop shell is not available.</h1>
      <p className="lede">{message}</p>
      <div className="launch-error">
        <p>
          Clovaya uses a Rust backend for every filesystem, registry and process action. A plain
          browser page cannot read the service record safely.
        </p>
        <code>npm run tauri dev</code>
      </div>
      <button className="btn primary" onClick={() => window.location.reload()}>
        Try again
      </button>
    </div>
  );
}
