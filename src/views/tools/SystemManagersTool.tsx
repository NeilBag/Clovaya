import { useEffect, useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { formatCount } from "../../format";
import type { ContextMenuEntry, ScheduledTaskEntry, ServiceEntry } from "../../types";
import { ToolHeader, ToolNote, errorText } from "./shared";

export function SystemManagersTool() {
  const { notify, confirm } = useApp();
  const [tab, setTab] = useState<"context" | "services" | "tasks">("context");
  const [context, setContext] = useState<ContextMenuEntry[]>([]);
  const [services, setServices] = useState<ServiceEntry[]>([]);
  const [tasks, setTasks] = useState<ScheduledTaskEntry[]>([]);
  const [loading, setLoading] = useState(false);

  async function load() {
    setLoading(true);
    try {
      if (tab === "context") setContext(await api.contextMenu());
      if (tab === "services") setServices(await api.services());
      if (tab === "tasks") setTasks(await api.scheduledTasks());
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab]);

  function setService(entry: ServiceEntry, startType: "auto" | "disabled") {
    const disabling = startType === "disabled";
    confirm({
      title: disabling ? `Disable ${entry.display_name}?` : `Set ${entry.display_name} to Automatic?`,
      consequence: disabling
        ? "The service keeps its files and registration but will not start automatically or on demand. Features that depend on it may stop working until you set it back."
        : "The service will start automatically with Windows. This can increase boot time or re-enable a feature you turned off.",
      confirmLabel: disabling ? "Disable service" : "Set Automatic",
      details: (
        <div className="confirm-stack">
          <p>
            <strong>{entry.display_name}</strong> (<code>{entry.name}</code>) is currently{" "}
            {entry.state || "in an unknown state"}.
          </p>
          <p className="muted">Start type only; the service is never deleted. Requires elevation.</p>
        </div>
      ),
      onConfirm: async () => {
        await api.setServiceStart(entry.name, startType);
        notify(
          `Service ${entry.name} set to ${startType === "auto" ? "Automatic" : "Disabled"}.`,
          "success",
        );
        await load();
      },
    });
  }

  function setTask(entry: ScheduledTaskEntry, enabled: boolean) {
    confirm({
      title: `${enabled ? "Enable" : "Disable"} ${entry.name}?`,
      consequence: enabled
        ? "Windows may run this task on its schedule again. Review the task action first if you did not create it."
        : "The task stays registered but Windows will not run it until it is enabled again.",
      confirmLabel: enabled ? "Enable task" : "Disable task",
      details: (
        <div className="confirm-stack">
          <p>
            <strong>{entry.name}</strong>
          </p>
          <p className="muted">
            Status: {entry.status || "unknown"} · Next run: {entry.next_run || "not scheduled"}
          </p>
        </div>
      ),
      onConfirm: async () => {
        await api.setTaskEnabled(entry.name, enabled);
        notify(`Task ${entry.name} ${enabled ? "enabled" : "disabled"}.`, "success");
        await load();
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="System managers."
        lede="Context-menu entries are read-only. Service start types and scheduled-task state can be changed here, each behind a confirmation that names the item and what will happen."
      />
      <div className="segmented">
        <button className={tab === "context" ? "active" : ""} onClick={() => setTab("context")}>
          Context menu
        </button>
        <button className={tab === "services" ? "active" : ""} onClick={() => setTab("services")}>
          Services
        </button>
        <button className={tab === "tasks" ? "active" : ""} onClick={() => setTab("tasks")}>
          Scheduled tasks
        </button>
      </div>
      <button className="btn ghost" onClick={load} disabled={loading}>
        {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
        {loading ? "Loading…" : "Refresh"}
      </button>

      {tab === "context" && (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Scope</th>
                <th>Name</th>
                <th>Command</th>
              </tr>
            </thead>
            <tbody>
              {context.map((c) => (
                <tr key={c.key_path}>
                  <td>{c.scope}</td>
                  <td>{c.name}</td>
                  <td className="path-cell">{c.command}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="tool-note">{formatCount(context.length)} entries.</p>
        </div>
      )}

      {tab === "services" && (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Display name</th>
                <th>State</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {services.map((s) => (
                <tr key={s.name}>
                  <td>{s.name}</td>
                  <td>{s.display_name}</td>
                  <td>{s.state}</td>
                  <td>
                    <button className="btn ghost" onClick={() => setService(s, "disabled")}>
                      Disable
                    </button>
                    <button className="btn ghost" onClick={() => setService(s, "auto")}>
                      Automatic
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="tool-note">{formatCount(services.length)} services. Disable/enable changes the start type; services are never deleted. Requires elevation.</p>
        </div>
      )}

      {tab === "tasks" && (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Status</th>
                <th>Next run</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {tasks.map((t) => (
                <tr key={t.name}>
                  <td className="path-cell">{t.name}</td>
                  <td>{t.status}</td>
                  <td>{t.next_run}</td>
                  <td>
                    {t.status.toLowerCase().includes("disabled") ? (
                      <button className="btn ghost" onClick={() => setTask(t, true)}>
                        Enable
                      </button>
                    ) : (
                      <button className="btn ghost" onClick={() => setTask(t, false)}>
                        Disable
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="tool-note">{formatCount(tasks.length)} tasks. Enable/disable only; tasks are never deleted. Requires elevation.</p>
        </div>
      )}
      <ToolNote>
        Context menu is read-only. Service and task changes require elevation; Windows also checks
        your rights. Clovaya never deletes a service or task.
      </ToolNote>
    </div>
  );
}