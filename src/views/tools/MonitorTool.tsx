import { useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Dot, Icon, RiskBadge } from "../../components/ui";
import { formatBytes, formatCount, formatDate } from "../../format";
import type { MonitoringSettings } from "../../types";
import { ToolHeader, ToolNote, SummaryStrip, errorText } from "./shared";

export function MonitorTool() {
  const { settings, monitor, setMonitor, saveSettings, notify } = useApp();
  const [working, setWorking] = useState(false);

  async function updateMonitoring(patch: Partial<MonitoringSettings>) {
    try {
      await saveSettings({
        ...settings,
        monitoring: { ...settings.monitoring, ...patch },
      });
    } catch {
      // saveSettings reports the error.
    }
  }

  async function start() {
    setWorking(true);
    try {
      const snapshot = await api.monitorStart();
      setMonitor(snapshot);
      notify("Monitoring started. It reports potential findings; it never cleans.", "success");
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setWorking(false);
    }
  }

  async function stop() {
    setWorking(true);
    try {
      const snapshot = await api.monitorStop();
      setMonitor(snapshot);
      notify("Monitoring stopped.", "info");
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setWorking(false);
    }
  }

  const configured = settings.monitoring.system || settings.monitoring.browser;

  return (
    <div>
      <ToolHeader
        title="Watch for buildup without touching anything."
        lede="Monitoring runs local read-only checks while Clovaya is open. It reports what a reviewed clean could find. It never deletes a file on its own."
        actions={
          monitor.running ? (
            <button className="btn secondary" onClick={stop} disabled={working}>
              <Icon name="stop" />
              Stop monitoring
            </button>
          ) : (
            <button className="btn primary" onClick={start} disabled={working || !configured}>
              <Icon name="play" />
              {working ? "Starting…" : "Start monitoring"}
            </button>
          )
        }
      />

      <SummaryStrip
        items={[
          { label: "State", value: monitor.running ? "Monitoring" : "Stopped" },
          {
            label: "Last check",
            value: monitor.last_check ? formatDate(monitor.last_check) : "Not yet",
          },
          { label: "Potential items", value: formatCount(monitor.savings_items) },
          { label: "Potential size", value: formatBytes(monitor.savings_bytes) },
        ]}
      />

      {!configured ? (
        <ToolNote tone="warning" icon="warning">
          No monitoring category is selected. Choose system leftovers, browser traces, or both below
          before starting.
        </ToolNote>
      ) : null}

      <div className="monitor-grid">
        <section className={`panel monitor-status ${monitor.running ? "is-running" : ""}`}>
          <div className="monitor-status-head">
            <div>
              <span className="kicker">Monitor status</span>
              <h2>{monitor.running ? "Reading quietly in the background." : "Monitoring is stopped."}</h2>
            </div>
            <Dot tone={monitor.running ? "green" : "muted"} label={monitor.running ? "On" : "Off"} />
          </div>
          <p className="monitor-note">{monitor.note}</p>
          <div className="monitor-readout">
            <div>
              <span className="kicker">Potential findings</span>
              <strong>{formatBytes(monitor.savings_bytes)}</strong>
              <span>{formatCount(monitor.savings_items)} items · not removed</span>
            </div>
            <div>
              <span className="kicker">Last local read</span>
              <strong>{monitor.last_check ? formatDate(monitor.last_check) : "Not yet"}</strong>
              <span>No data leaves this PC</span>
            </div>
          </div>
          <div className="monitor-disclaimer">
            <RiskBadge risk="caution" />
            <p>
              A monitored figure is an estimate of what is currently readable. It is not “cleaned”
              bytes and does not change unless you run a reviewed clean.
            </p>
          </div>
        </section>

        <section className="panel monitor-settings">
          <div className="panel-head compact">
            <span className="kicker">What to watch</span>
            <span className="panel-stamp">Read-only</span>
          </div>
          <label className="toggle-row">
            <span>
              <strong>Browser and session traces</strong>
              <small>Cookies, history, caches and session files in supported browsers.</small>
            </span>
            <span className="switch">
              <input
                type="checkbox"
                checked={settings.monitoring.browser}
                onChange={(event) => updateMonitoring({ browser: event.target.checked })}
                aria-label="Monitor browser traces"
              />
              <span aria-hidden="true" />
              <em>{settings.monitoring.browser ? "On" : "Off"}</em>
            </span>
          </label>
          <label className="toggle-row">
            <span>
              <strong>System and application leftovers</strong>
              <small>Temporary folders, logs and application cleanup locations.</small>
            </span>
            <span className="switch">
              <input
                type="checkbox"
                checked={settings.monitoring.system}
                onChange={(event) => updateMonitoring({ system: event.target.checked })}
                aria-label="Monitor system leftovers"
              />
              <span aria-hidden="true" />
              <em>{settings.monitoring.system ? "On" : "Off"}</em>
            </span>
          </label>
          <label className="field">
            <span>Check interval</span>
            <select
              value={settings.monitoring.interval_minutes}
              onChange={(event) =>
                updateMonitoring({ interval_minutes: Number(event.target.value) })
              }
            >
              <option value={15}>Every 15 minutes</option>
              <option value={30}>Every 30 minutes</option>
              <option value={60}>Every hour</option>
              <option value={240}>Every 4 hours</option>
              <option value={1440}>Once a day</option>
            </select>
          </label>
          <p className="muted">
            Monitoring is active only while Clovaya is open. It does not create a Windows task and
            does not run a clean.
          </p>
        </section>
      </div>

      <section className="panel monitor-log">
        <div className="panel-head compact">
          <span className="kicker">Service boundary</span>
          <span className="panel-stamp">No automatic action</span>
        </div>
        <div className="boundary-grid">
          <div>
            <span className="kicker">Can do</span>
            <p>Read selected cleanup locations on an interval and report potential items.</p>
          </div>
          <div>
            <span className="kicker">Cannot do</span>
            <p>Delete files, change the registry, close apps, or claim a savings figure.</p>
          </div>
          <div>
            <span className="kicker">You do</span>
            <p>Open Health check, review the evidence and confirm a clean.</p>
          </div>
        </div>
      </section>
    </div>
  );
}
