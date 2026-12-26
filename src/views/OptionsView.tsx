import { useEffect, useState } from "react";
import { api } from "../api";
import { useApp } from "../app-context";
import { Icon, RiskBadge } from "../components/ui";
import {
  domainFromUrl,
  formatCount,
  formatDate,
  formatShortDate,
} from "../format";
import type {
  CookieEntry,
  ExcludeRule,
  SchedulerStatus,
  Settings,
} from "../types";

type SettingsTab =
  | "general"
  | "monitoring"
  | "schedule"
  | "exclusions"
  | "cookies"
  | "rules"
  | "about";

const TABS: { id: SettingsTab; label: string; icon: Parameters<typeof Icon>[0]["name"] }[] = [
  { id: "general", label: "General", icon: "settings" },
  { id: "monitoring", label: "Monitoring", icon: "monitor" },
  { id: "schedule", label: "Schedule", icon: "restore" },
  { id: "exclusions", label: "Exclusions", icon: "folder" },
  { id: "cookies", label: "Kept cookies", icon: "shield" },
  { id: "rules", label: "Rules", icon: "registry" },
  { id: "about", label: "About", icon: "info" },
];

const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

function Toggle({
  checked,
  onChange,
  label,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: string;
}) {
  return (
    <label className="switch">
      <input
        type="checkbox"
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
        aria-label={label}
      />
      <span aria-hidden="true" />
      <em>{checked ? "On" : "Off"}</em>
    </label>
  );
}

function errorText(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

export function OptionsView() {
  const {
    bootstrap,
    settings,
    saveSettings,
    patchSettings,
    notify,
    confirm,
    monitor,
    isAdmin,
    navigate,
    setTool,
  } = useApp();
  const [tab, setTab] = useState<SettingsTab>("general");
  const [draft, setDraft] = useState<Settings>(settings);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [scheduleStatus, setScheduleStatus] = useState<SchedulerStatus | null>(null);
  const [excludeKind, setExcludeKind] = useState("file");
  const [excludePath, setExcludePath] = useState("");
  const [excludePattern, setExcludePattern] = useState("");
  const [excludeRecurse, setExcludeRecurse] = useState(false);
  const [watchInput, setWatchInput] = useState("");
  const [cookieInput, setCookieInput] = useState("");

  useEffect(() => {
    if (!dirty) setDraft(settings);
  }, [settings, dirty]);

  useEffect(() => {
    let cancelled = false;
    api
      .schedulerStatus()
      .then((status) => {
        if (!cancelled) setScheduleStatus(status);
      })
      .catch(() => {
        // A missing task is not a page error; the stored settings still show the last status.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  function update(patch: Partial<Settings>) {
    setDraft((current) => ({ ...current, ...patch }));
    setDirty(true);
  }

  function updateExcludes(excludes: ExcludeRule[]) {
    update({ excludes });
  }

  function updateCookies(cookies: CookieEntry[]) {
    update({ cookies_to_save: cookies });
  }

  async function save() {
    setSaving(true);
    try {
      const result = await saveSettings(draft);
      setDraft(result.settings);
      setDirty(false);
      notify(
        result.warnings.length > 0
          ? result.warnings.join(" ")
          : "Settings saved to this PC.",
        result.warnings.length > 0 ? "info" : "success",
      );
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setSaving(false);
    }
  }

  function addExclude() {
    if (!excludePath.trim()) {
      notify("Enter a file or folder path to exclude.", "error");
      return;
    }
    updateExcludes([
      ...draft.excludes,
      {
        kind: excludeKind,
        path: excludePath.trim(),
        pattern: excludePattern.trim() || null,
        recurse: excludeRecurse,
        enabled: true,
      },
    ]);
    setExcludePath("");
    setExcludePattern("");
    setExcludeRecurse(false);
    notify("Exclusion added to the draft. Save changes to apply it.", "info");
  }

  function addCookie() {
    const domain = domainFromUrl(cookieInput);
    if (!domain) {
      notify("Enter a valid site address, such as example.com.", "error");
      return;
    }
    if (draft.cookies_to_save.some((cookie) => cookie.url.toLowerCase() === domain)) {
      notify("That site is already in the kept list.", "info");
      return;
    }
    updateCookies([
      ...draft.cookies_to_save,
      {
        url: domain,
        match_kind: "domain",
        added: new Date().toISOString(),
        source: "user",
      },
    ]);
    setCookieInput("");
    notify("Site added to the kept-cookie list. Save changes to apply it.", "info");
  }

  async function createSchedule() {
    if (draft.scheduler.frequency === 1 && draft.scheduler.days.length === 0) {
      notify("Choose at least one weekday for a weekly schedule.", "error");
      return;
    }
    try {
      await saveSettings(draft);
      const status = await api.schedulerCreate(draft.scheduler);
      setScheduleStatus(status);
      setDirty(false);
      const nextScheduler = {
        ...draft.scheduler,
        task_exists: status.exists,
        task_status: status.status,
      };
      setDraft((current) => ({ ...current, scheduler: nextScheduler }));
      patchSettings({ scheduler: nextScheduler });
      notify("Scheduled task created or updated.", "success");
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  function deleteSchedule() {
    confirm({
      title: "Delete the scheduled clean?",
      consequence:
        "The Windows task is removed. It can be recreated from this page. No files are removed by deleting the task.",
      confirmLabel: "Delete scheduled task",
      destructive: true,
      details: (
        <p className="muted">
          Task <code>\\Clovaya\\ClovayaClean</code> is removed from Windows Task Scheduler.
        </p>
      ),
      onConfirm: async () => {
        await api.schedulerDelete();
        const empty: SchedulerStatus = {
          exists: false,
          status: "Not scheduled",
          next_run: "",
          last_run: "",
          task_name: "ClovayaClean",
          command: "",
        };
        setScheduleStatus(empty);
        const nextScheduler = {
          ...draft.scheduler,
          task_exists: false,
          task_status: "Not created",
        };
        setDraft((current) => ({ ...current, scheduler: nextScheduler }));
        patchSettings({ scheduler: nextScheduler });
        notify("Scheduled task removed.", "success");
      },
    });
  }

  function runScheduleNow() {
    confirm({
      title: "Run the saved automatic clean now?",
      consequence:
        "This runs the scheduled routine immediately. It analyzes and then cleans the saved selection without a review screen. Use it only if you have reviewed that same selection.",
      confirmLabel: "Run automatic clean now",
      destructive: true,
      details: (
        <div className="confirm-stack">
          <p>
            Routine:{" "}
            <strong>
              {draft.scheduler.cleaning_type === 1
                ? "Saved custom selection (/AUTOSC)"
                : draft.scheduler.cleaning_type === 2
                  ? "Compact browsers only"
                  : "Safe defaults (/AUTO)"}
            </strong>
          </p>
          <p className="warning-copy">
            <Icon name="warning" />
            A scheduled clean has no per-item review. Clovaya still writes results to the Service log
            and keeps its exclusions.
          </p>
        </div>
      ),
      onConfirm: async () => {
        const message = await api.schedulerRun();
        notify(message, "success");
      },
    });
  }

  async function setTaskEnabled(enabled: boolean) {
    try {
      await api.schedulerSetEnabled(enabled);
      const status = await api.schedulerStatus();
      setScheduleStatus(status);
      notify(`Scheduled task ${enabled ? "enabled" : "disabled"}.`, "success");
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  const taskExists = scheduleStatus?.exists ?? draft.scheduler.task_exists;
  const scheduleFrequency = draft.scheduler.frequency;
  const selectedCount = draft.selected_sections.length;

  return (
    <div>
      <section className="page-head compact-head">
        <div className="page-head-copy">
          <h1>Set the boundaries before the work.</h1>
          <p className="lede">
            These settings are stored locally. Safety options change what a reviewed clean may do;
            they are never a hidden permission for automatic deletion.
          </p>
        </div>
        <div className="head-actions">
          <span className={`save-state ${dirty ? "is-dirty" : ""}`}>
            {dirty ? "Unsaved changes" : "Saved"}
          </span>
          <button className="btn primary" onClick={save} disabled={!dirty || saving}>
            {saving ? "Saving…" : "Save changes"}
          </button>
        </div>
      </section>

      <div className="settings-layout">
        <nav className="settings-nav" aria-label="Settings sections">
          {TABS.map((item) => (
            <button
              key={item.id}
              className={tab === item.id ? "active" : ""}
              onClick={() => setTab(item.id)}
              aria-current={tab === item.id ? "page" : undefined}
            >
              <Icon name={item.icon} />
              {item.label}
            </button>
          ))}
          <div className="settings-nav-foot">
            <RiskBadge risk={isAdmin ? "safe" : "caution"} />
            <span>{isAdmin ? "Administrator" : "Standard user"}</span>
          </div>
        </nav>

        <div className="settings-content">
          {tab === "general" ? (
            <div className="settings-section-stack">
              <section className="panel settings-section">
                <div className="settings-section-head">
                  <span className="kicker">Application</span>
                  <h2>Window and start-up</h2>
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Start with Windows</strong>
                    <p>Writes a per-user Run entry. It does not require administrator rights.</p>
                  </div>
                  <Toggle
                    checked={draft.start_with_windows}
                    onChange={(value) => update({ start_with_windows: value })}
                    label="Start Clovaya with Windows"
                  />
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Minimize to the notification area</strong>
                    <p>The taskbar button is hidden while the tray icon stays available.</p>
                  </div>
                  <Toggle
                    checked={draft.minimize_to_tray}
                    onChange={(value) => update({ minimize_to_tray: value })}
                    label="Minimize to tray"
                  />
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Close to the notification area</strong>
                    <p>Closing the window keeps Clovaya running. Quit from the tray menu to exit.</p>
                  </div>
                  <Toggle
                    checked={draft.close_to_tray}
                    onChange={(value) => update({ close_to_tray: value })}
                    label="Close to tray"
                  />
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Open on this screen</strong>
                    <p>The first service screen shown at launch.</p>
                  </div>
                  <select
                    value={draft.default_screen}
                    onChange={(event) => update({ default_screen: event.target.value })}
                  >
                    <option value="health">Health check</option>
                    <option value="custom">Custom clean</option>
                    <option value="registry">Registry review</option>
                    <option value="tools">Tools</option>
                    <option value="options">Options</option>
                  </select>
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Interface scale</strong>
                    <p>Scales type and controls for a 125–200% display.</p>
                  </div>
                  <select
                    value={String(draft.webview_zoom)}
                    onChange={(event) => update({ webview_zoom: Number(event.target.value) })}
                  >
                    <option value="0.9">90%</option>
                    <option value="1">100%</option>
                    <option value="1.1">110%</option>
                    <option value="1.25">125%</option>
                    <option value="1.5">150%</option>
                    <option value="1.75">175%</option>
                    <option value="2">200%</option>
                  </select>
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Help manual language</strong>
                    <p>The bundled Help manual is localized. The rest of the interface stays in English.</p>
                  </div>
                  <select
                    value={draft.language}
                    onChange={(event) => update({ language: event.target.value })}
                  >
                    <option value="en-US">English (US)</option>
                    <option value="de-DE">Deutsch</option>
                    <option value="es-ES">Español</option>
                    <option value="fr-FR">Français</option>
                  </select>
                </div>
              </section>

              <section className="panel settings-section">
                <div className="settings-section-head">
                  <span className="kicker">Deletion</span>
                  <h2>How reviewed items are removed</h2>
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Overwrite files before deletion</strong>
                    <p>
                      Slower, and not a guarantee on SSDs because of wear-levelling and TRIM. It applies
                      only to files selected in a review.
                    </p>
                  </div>
                  <Toggle
                    checked={draft.secure_delete_files}
                    onChange={(value) => update({ secure_delete_files: value })}
                    label="Overwrite files before deletion"
                  />
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Overwrite mode</strong>
                    <p>Passes are performed in order. More passes take longer.</p>
                  </div>
                  <select
                    value={draft.secure_delete}
                    onChange={(event) =>
                      update({ secure_delete: event.target.value as Settings["secure_delete"] })
                    }
                    disabled={!draft.secure_delete_files}
                  >
                    <option value="simple">Simple · 1 pass</option>
                    <option value="advanced">Advanced · 3 passes</option>
                    <option value="complex">Complex · 7 passes</option>
                    <option value="very_complex">Very complex · 35 passes</option>
                  </select>
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Try a System Restore point first</strong>
                    <p>
                      Only before a reviewed clean that includes caution or warning areas. It needs
                      administrator rights and Windows System Protection.
                    </p>
                  </div>
                  <Toggle
                    checked={draft.create_restore_point}
                    onChange={(value) => update({ create_restore_point: value })}
                    label="Create a restore point before advanced cleaning"
                  />
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Write per-item clean log</strong>
                    <p>Records each reviewed result in the JSONL Service log. The file stays on this PC.</p>
                  </div>
                  <Toggle
                    checked={draft.log_cleaning}
                    onChange={(value) => update({ log_cleaning: value })}
                    label="Write per-item clean log"
                  />
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Night manual (dark theme)</strong>
                    <p>Switch the Service Manual to a dark paper/ink palette. Restart not required.</p>
                  </div>
                  <Toggle
                    checked={draft.dark_theme}
                    onChange={(value) => update({ dark_theme: value })}
                    label="Night manual (dark theme)"
                  />
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Boot-time quick check</strong>
                    <p>Run a read-only health summary at login and show a toast on next open. No auto-delete.</p>
                  </div>
                  <Toggle
                    checked={draft.boot_check_enabled}
                    onChange={(value) => update({ boot_check_enabled: value })}
                    label="Boot-time quick check"
                  />
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Dry run by default</strong>
                    <p>
                      Preview what a clean would remove without deleting anything. You can still run a real
                      clean by turning this off for a single run.
                    </p>
                  </div>
                  <Toggle
                    checked={draft.clean_default_dry_run}
                    onChange={(value) => update({ clean_default_dry_run: value })}
                    label="Dry run by default"
                  />
                </div>
                <div className="setting-note">
                  <Icon name="info" />
                  <p>
                    Clovaya does not close browsers. If a browser cache is open, the affected file is
                    left in place and listed in the result. There is no hidden “close apps” setting.
                  </p>
                </div>
              </section>

              <section className="panel settings-section">
                <div className="settings-section-head">
                  <span className="kicker">Privacy</span>
                  <h2>What stays local</h2>
                </div>
                <div className="privacy-grid">
                  <div>
                    <strong>No account</strong>
                    <p>Clovaya has no sign-in, licence server or usage profile.</p>
                  </div>
                  <div>
                    <strong>No telemetry</strong>
                    <p>Scan paths, counts and findings are not uploaded.</p>
                  </div>
                  <div>
                    <strong>Network only on request</strong>
                    <p>winget and Windows Update run only when you open those tools.</p>
                  </div>
                </div>
              </section>
            </div>
          ) : null}

          {tab === "monitoring" ? (
            <div className="settings-section-stack">
              <section className="panel settings-section">
                <div className="settings-section-head">
                  <span className="kicker">Performance monitor</span>
                  <h2>Read-only background checks</h2>
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Watch browser and session traces</strong>
                    <p>Cookie stores, history, caches and session files in supported browsers.</p>
                  </div>
                  <Toggle
                    checked={draft.monitoring.browser}
                    onChange={(value) =>
                      update({ monitoring: { ...draft.monitoring, browser: value } })
                    }
                    label="Monitor browser traces"
                  />
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Watch system and application leftovers</strong>
                    <p>Temporary folders, logs and application cleanup locations.</p>
                  </div>
                  <Toggle
                    checked={draft.monitoring.system}
                    onChange={(value) =>
                      update({ monitoring: { ...draft.monitoring, system: value } })
                    }
                    label="Monitor system leftovers"
                  />
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Check interval</strong>
                    <p>Monitoring runs only while Clovaya is open.</p>
                  </div>
                  <select
                    value={draft.monitoring.interval_minutes}
                    onChange={(event) =>
                      update({
                        monitoring: {
                          ...draft.monitoring,
                          interval_minutes: Number(event.target.value),
                        },
                      })
                    }
                  >
                    <option value={15}>Every 15 minutes</option>
                    <option value={30}>Every 30 minutes</option>
                    <option value={60}>Every hour</option>
                    <option value={240}>Every 4 hours</option>
                    <option value={1440}>Once a day</option>
                  </select>
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Watch folders</strong>
                    <p>
                      Folders whose total size is checked during monitoring. When they grow past the
                      threshold, the monitor reports them — it never deletes.
                    </p>
                  </div>
                  <div className="watch-folders">
                    {draft.watch_folders.length === 0 ? (
                      <span className="muted">No folders watched.</span>
                    ) : (
                      draft.watch_folders.map((folder) => (
                        <span className="exclude-row" key={folder}>
                          <span className="exclude-copy">
                            <strong>{folder}</strong>
                          </span>
                          <button
                            className="text-button"
                            onClick={() =>
                              update({
                                watch_folders: draft.watch_folders.filter((f) => f !== folder),
                              })
                            }
                          >
                            Remove
                          </button>
                        </span>
                      ))
                    )}
                    <span className="inline-form">
                      <input
                        value={watchInput}
                        onChange={(event) => setWatchInput(event.target.value)}
                        placeholder="C:\Users\Name\Downloads"
                      />
                      <button
                        className="btn secondary"
                        onClick={() => {
                          const folder = watchInput.trim();
                          if (!folder) return;
                          if (draft.watch_folders.includes(folder)) {
                            notify("That folder is already watched.", "info");
                            return;
                          }
                          update({ watch_folders: [...draft.watch_folders, folder] });
                          setWatchInput("");
                        }}
                      >
                        Watch folder
                      </button>
                    </span>
                  </div>
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Watch threshold</strong>
                    <p>Alert in the monitor note when watched folders exceed this size.</p>
                  </div>
                  <input
                    type="number"
                    min={1}
                    value={draft.watch_threshold_mb}
                    onChange={(event) =>
                      update({ watch_threshold_mb: Math.max(1, Number(event.target.value) || 1) })
                    }
                  />
                </div>
                <div className="setting-note">
                  <Icon name="info" />
                  <p>
                    Monitoring never deletes a file. It reports potential findings so you can open a
                    review. The monitor currently {monitor.running ? "is running" : "is stopped"}.
                    <button
                      className="text-button"
                      onClick={() => {
                        setTool("monitor");
                        navigate("tools");
                      }}
                    >
                      Open the monitor
                    </button>
                  </p>
                </div>
              </section>
            </div>
          ) : null}

          {tab === "schedule" ? (
            <div className="settings-section-stack">
              <div className="warning-panel compact-warning">
                <Icon name="warning" size={22} />
                <div>
                  <h2>Scheduled cleaning has no review step.</h2>
                  <p>
                    The Windows task runs <code>/AUTOSC</code> and cleans the saved selection after
                    analyzing it. Review that selection in Custom clean first. Use the task only after
                    you trust the same set of categories.
                  </p>
                </div>
              </div>

              <section className="panel settings-section">
                <div className="settings-section-head">
                  <span className="kicker">Windows Task Scheduler</span>
                  <h2>Saved routine</h2>
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Routine type</strong>
                    <p>Safe defaults uses all valid built-in sections. Saved custom uses your Custom clean selection.</p>
                  </div>
                  <select
                    value={draft.scheduler.cleaning_type}
                    onChange={(event) =>
                      update({
                        scheduler: {
                          ...draft.scheduler,
                          cleaning_type: Number(event.target.value),
                        },
                      })
                    }
                  >
                    <option value={1}>Saved custom selection (/AUTOSC)</option>
                    <option value={0}>Safe defaults (/AUTO)</option>
                    <option value={2}>Compact browsers only</option>
                  </select>
                </div>
                <div className="setting-row">
                  <div>
                    <strong>Frequency</strong>
                    <p>Windows Task Scheduler runs the task only while this user is signed in.</p>
                  </div>
                  <select
                    value={scheduleFrequency}
                    onChange={(event) =>
                      update({
                        scheduler: {
                          ...draft.scheduler,
                          frequency: Number(event.target.value),
                        },
                      })
                    }
                  >
                    <option value={0}>Daily</option>
                    <option value={1}>Weekly</option>
                    <option value={2}>Monthly</option>
                    <option value={3}>At sign-in</option>
                  </select>
                </div>
                {scheduleFrequency === 1 ? (
                  <div className="setting-row align-top">
                    <div>
                      <strong>Weekdays</strong>
                      <p>Choose one or more days.</p>
                    </div>
                    <div className="weekday-grid">
                      {WEEKDAYS.map((day, index) => (
                        <label key={day} className="day-check">
                          <input
                            type="checkbox"
                            checked={draft.scheduler.days.includes(index)}
                            onChange={() => {
                              const days = draft.scheduler.days.includes(index)
                                ? draft.scheduler.days.filter((value) => value !== index)
                                : [...draft.scheduler.days, index].sort();
                              update({
                                scheduler: { ...draft.scheduler, days },
                              });
                            }}
                          />
                          <span>{day}</span>
                        </label>
                      ))}
                    </div>
                  </div>
                ) : null}
                {scheduleFrequency === 2 ? (
                  <div className="setting-row">
                    <div>
                      <strong>Day of month</strong>
                      <p>Windows schedules days 1–28 to avoid short months.</p>
                    </div>
                    <select
                      value={draft.scheduler.days[0] ?? 1}
                      onChange={(event) =>
                        update({
                          scheduler: {
                            ...draft.scheduler,
                            days: [Number(event.target.value)],
                          },
                        })
                      }
                    >
                      {Array.from({ length: 28 }, (_, index) => index + 1).map((day) => (
                        <option value={day} key={day}>
                          Day {day}
                        </option>
                      ))}
                    </select>
                  </div>
                ) : null}
                {scheduleFrequency !== 3 ? (
                  <div className="setting-row">
                    <div>
                      <strong>Start time</strong>
                      <p>Local time. If the PC is asleep, Windows may start when it wakes.</p>
                    </div>
                    <input
                      type="time"
                      value={draft.scheduler.start_time}
                      onChange={(event) =>
                        update({
                          scheduler: { ...draft.scheduler, start_time: event.target.value },
                        })
                      }
                    />
                  </div>
                ) : null}
                <div className="schedule-actions">
                  <button className="btn primary" onClick={createSchedule}>
                    <Icon name="restore" />
                    {taskExists ? "Update scheduled task" : "Create scheduled task"}
                  </button>
                  {taskExists ? (
                    <>
                      <button
                        className="btn secondary"
                        onClick={() => setTaskEnabled(scheduleStatus?.status !== "Disabled")}
                      >
                        {scheduleStatus?.status === "Disabled" ? "Enable task" : "Disable task"}
                      </button>
                      <button className="btn ghost" onClick={runScheduleNow}>
                        Run now
                      </button>
                      <button className="danger-link" onClick={deleteSchedule}>
                        Delete task
                      </button>
                    </>
                  ) : null}
                </div>
              </section>

              <section className="panel task-status">
                <div className="panel-head compact">
                  <span className="kicker">Task status</span>
                  <RiskBadge risk={taskExists ? "caution" : "safe"} />
                </div>
                <div className="task-grid">
                  <div>
                    <span className="kicker">State</span>
                    <strong>{scheduleStatus?.status ?? draft.scheduler.task_status}</strong>
                  </div>
                  <div>
                    <span className="kicker">Task</span>
                    <strong>{scheduleStatus?.task_name ?? "ClovayaClean"}</strong>
                  </div>
                  <div>
                    <span className="kicker">Next run</span>
                    <strong>{scheduleStatus?.next_run ? formatDate(scheduleStatus.next_run) : "Not reported"}</strong>
                  </div>
                  <div>
                    <span className="kicker">Last run</span>
                    <strong>{scheduleStatus?.last_run ? formatDate(scheduleStatus.last_run) : "Not reported"}</strong>
                  </div>
                </div>
                {scheduleStatus?.command ? <code className="task-command">{scheduleStatus.command}</code> : null}
              </section>
            </div>
          ) : null}

          {tab === "exclusions" ? (
            <div className="settings-section-stack">
              <section className="panel settings-section">
                <div className="settings-section-head">
                  <span className="kicker">Leave alone</span>
                  <h2>File and folder exclusions</h2>
                  <p className="muted">
                    Exclusions apply to file and folder scanning. They do not prevent a registry fix
                    or an updater. A review also lets you exclude one path at a time.
                  </p>
                </div>
                <div className="exclude-form">
                  <label className="field">
                    <span>Kind</span>
                    <select value={excludeKind} onChange={(event) => setExcludeKind(event.target.value)}>
                      <option value="file">File</option>
                      <option value="folder">Folder</option>
                    </select>
                  </label>
                  <label className="field grow">
                    <span>Path</span>
                    <input
                      value={excludePath}
                      onChange={(event) => setExcludePath(event.target.value)}
                      placeholder="C:\\Users\\Name\\AppData\\Local\\Example"
                    />
                  </label>
                  <label className="field compact-field">
                    <span>Pattern (optional)</span>
                    <input
                      value={excludePattern}
                      onChange={(event) => setExcludePattern(event.target.value)}
                      placeholder="*.log"
                    />
                  </label>
                  <label className="inline-check exclude-recurse">
                    <input
                      type="checkbox"
                      checked={excludeRecurse}
                      onChange={(event) => setExcludeRecurse(event.target.checked)}
                    />
                    <span>Include subfolders</span>
                  </label>
                  <button className="btn secondary" onClick={addExclude}>
                    <Icon name="plus" />
                    Add exclusion
                  </button>
                </div>

                <div className="exclude-list">
                  {draft.excludes.length === 0 ? (
                    <p className="muted">No exclusions yet.</p>
                  ) : (
                    draft.excludes.map((rule, index) => (
                      <div className={`exclude-row ${rule.enabled ? "" : "is-off"}`} key={`${rule.path}-${index}`}>
                        <span className="tag">{rule.kind}</span>
                        <div className="exclude-copy">
                          <strong>{rule.path}</strong>
                          <span>
                            {rule.pattern ? `${rule.pattern} · ` : ""}
                            {rule.recurse ? "with subfolders" : "this path only"}
                          </span>
                        </div>
                        <label className="inline-check">
                          <input
                            type="checkbox"
                            checked={rule.enabled}
                            onChange={() =>
                              updateExcludes(
                                draft.excludes.map((item, itemIndex) =>
                                  itemIndex === index ? { ...item, enabled: !item.enabled } : item,
                                ),
                              )
                            }
                          />
                          <span>{rule.enabled ? "On" : "Off"}</span>
                        </label>
                        <button
                          className="text-button"
                          onClick={() =>
                            updateExcludes(draft.excludes.filter((_, itemIndex) => itemIndex !== index))
                          }
                        >
                          Remove
                        </button>
                      </div>
                    ))
                  )}
                </div>
              </section>
            </div>
          ) : null}

          {tab === "cookies" ? (
            <div className="settings-section-stack">
              <section className="panel settings-section">
                <div className="settings-section-head">
                  <span className="kicker">Browser privacy</span>
                  <h2>Keep cookies for these sites</h2>
                  <p className="muted">
                    Matching cookies are kept during a browser clean. The rule is a domain, not a
                    full page URL. This does not sign you in anywhere.
                  </p>
                </div>
                <div className="inline-form cookie-form">
                  <label className="field grow">
                    <span>Site or domain</span>
                    <input
                      value={cookieInput}
                      onChange={(event) => setCookieInput(event.target.value)}
                      placeholder="example.com"
                      onKeyDown={(event) => {
                        if (event.key === "Enter") addCookie();
                      }}
                    />
                  </label>
                  <button className="btn secondary" onClick={addCookie}>
                    <Icon name="plus" />
                    Keep site
                  </button>
                </div>
                <div className="cookie-list">
                  {draft.cookies_to_save.length === 0 ? (
                    <p className="muted">
                      No sites are kept. All selected browser cookie stores are cleaned on review.
                    </p>
                  ) : (
                    draft.cookies_to_save.map((cookie, index) => (
                      <div className="cookie-row" key={`${cookie.url}-${index}`}>
                        <Icon name="shield" />
                        <div>
                          <strong>{cookie.url}</strong>
                          <span>
                            {cookie.match_kind} · added {formatShortDate(cookie.added)} · {cookie.source}
                          </span>
                        </div>
                        <button
                          className="text-button"
                          onClick={() =>
                            updateCookies(
                              draft.cookies_to_save.filter((_, itemIndex) => itemIndex !== index),
                            )
                          }
                        >
                          Remove
                        </button>
                      </div>
                    ))
                  )}
                </div>
              </section>
            </div>
          ) : null}

          {tab === "rules" ? (
            <div className="settings-section-stack">
              <section className="panel settings-section">
                <div className="settings-section-head">
                  <span className="kicker">Rule set</span>
                  <h2>Clean-room Clovaya rules</h2>
                  <p className="muted">
                    These rules are authored for Clovaya. They are loaded at startup. Files placed in
                    the local Rules folder are read on the next launch.
                  </p>
                </div>
                <div className="task-grid">
                  <div>
                    <span className="kicker">Revision</span>
                    <strong>{bootstrap.rules.revision}</strong>
                  </div>
                  <div>
                    <span className="kicker">Sections</span>
                    <strong>{formatCount(bootstrap.rules.section_count)}</strong>
                  </div>
                  <div>
                    <span className="kicker">Categories</span>
                    <strong>{formatCount(Object.keys(bootstrap.rules.categories).length)}</strong>
                  </div>
                  <div>
                    <span className="kicker">Saved selection</span>
                    <strong>{selectedCount > 0 ? formatCount(selectedCount) : "Rules default"}</strong>
                  </div>
                </div>
                <div className="rule-categories">
                  {Object.entries(bootstrap.rules.categories)
                    .sort(([, a], [, b]) => b - a)
                    .map(([category, count]) => (
                      <div key={category}>
                        <span>{category}</span>
                        <strong>{formatCount(count)}</strong>
                      </div>
                    ))}
                </div>
                <div className="schedule-actions">
                  <button className="btn secondary" onClick={() => api.openRules()}>
                    <Icon name="folder" />
                    Open Rules folder
                  </button>
                  <button className="btn ghost" onClick={() => api.openAppData()}>
                    <Icon name="folder" />
                    Open app data
                  </button>
                </div>
                <div className="setting-note">
                  <Icon name="info" />
                  <p>
                    Rule content is part of Clovaya, not a copy of another cleaner's assets. A user
                    supplied rule file can override a built-in section by using the same section
                    header. New rule files require a restart before they appear.
                  </p>
                </div>
              </section>
            </div>
          ) : null}

          {tab === "about" ? (
            <div className="settings-section-stack">
              <section className="panel settings-section about-panel">
                <div className="about-mark" aria-hidden="true">
                  <Icon name="shield" size={36} />
                </div>
                <div>
                  <span className="kicker">Clovaya desktop</span>
                  <h2>An inspectable Windows service manual.</h2>
                  <p className="muted">
                    Local cleaning, registry review, startup review and explicit updaters for Windows
                    10 and 11. Every destructive action starts with analysed evidence and a human
                    confirmation.
                  </p>
                  <div className="about-grid">
                    <div>
                      <span className="kicker">Version</span>
                      <strong>{bootstrap.system?.app_version ?? "1.0.0"}</strong>
                    </div>
                    <div>
                      <span className="kicker">Host</span>
                      <strong>{bootstrap.system?.hostname ?? "This PC"}</strong>
                    </div>
                    <div>
                      <span className="kicker">Windows</span>
                      <strong>{bootstrap.system?.os_name ?? "Windows"} {bootstrap.system?.os_version ?? ""}</strong>
                    </div>
                    <div>
                      <span className="kicker">Architecture</span>
                      <strong>{bootstrap.system?.arch ?? "—"}</strong>
                    </div>
                  </div>
                  <div className="schedule-actions">
                    <button className="btn secondary" onClick={() => api.openAppData()}>
                      <Icon name="folder" />
                      Open local data
                    </button>
                    <button className="btn ghost" onClick={() => api.openLogs()}>
                      <Icon name="log" />
                      Open Service logs
                    </button>
                  </div>
                  <p className="about-fineprint">
                    No Piriform rule or UI assets are redistributed. Clovaya is an independent
                    implementation. The clean-room rule file is local and inspectable. Network access
                    is limited to winget and Windows Update actions you start.
                  </p>
                </div>
              </section>
            </div>
          ) : null}

          <div className="settings-savebar">
            <div>
              <span className={`save-state ${dirty ? "is-dirty" : ""}`}>
                {dirty ? "Unsaved changes" : "All changes saved"}
              </span>
              <p className="muted">
                {draft.excludes.length} exclusions · {draft.cookies_to_save.length} kept sites ·{" "}
                {draft.secure_delete_files ? "overwrite on delete" : "standard delete"}
              </p>
            </div>
            <div className="savebar-actions">
              <button
                className="btn ghost"
                onClick={() => {
                  setDraft(settings);
                  setDirty(false);
                }}
                disabled={!dirty || saving}
              >
                Reset
              </button>
              <button className="btn primary" onClick={save} disabled={!dirty || saving}>
                {saving ? "Saving…" : "Save changes"}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
