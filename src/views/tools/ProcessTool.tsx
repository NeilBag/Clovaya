import { useEffect, useMemo, useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { formatBytes, formatCount } from "../../format";
import type { ProcessEntry } from "../../types";
import { ToolHeader, ToolNote, SummaryStrip, errorText } from "./shared";

const IMPACT_LABEL = ["Low", "Moderate", "High", "Very high"];

function impactText(value: number) {
  return IMPACT_LABEL[Math.max(0, Math.min(IMPACT_LABEL.length - 1, value))] ?? "Low";
}

export function ProcessTool() {
  const { notify, confirm } = useApp();
  const [entries, setEntries] = useState<ProcessEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState("");
  const [working, setWorking] = useState<number | null>(null);

  async function load() {
    setLoading(true);
    try {
      setEntries(await api.processes());
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return entries;
    return entries.filter(
      (entry) =>
        entry.name.toLowerCase().includes(needle) ||
        String(entry.pid).includes(needle) ||
        entry.reason.toLowerCase().includes(needle),
    );
  }, [entries, query]);

  const suspended = entries.filter((entry) => entry.state === "Sleeping");
  const totalMemory = entries.reduce((sum, entry) => sum + entry.memory_bytes, 0);

  async function resume(entry: ProcessEntry) {
    setWorking(entry.pid);
    try {
      await api.resumeProcess(entry.pid);
      notify(`${entry.name} (${entry.pid}) was resumed.`, "success");
      await load();
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setWorking(null);
    }
  }

  function suspend(entry: ProcessEntry) {
    confirm({
      title: `Suspend ${entry.name}?`,
      consequence:
        "Suspending pauses every thread in this process. It keeps its memory but stops responding until you resume it or Clovaya closes.",
      confirmLabel: "Suspend process",
      details: (
        <div className="confirm-stack">
          <p>
            <strong>{entry.name}</strong> uses about {formatBytes(entry.memory_bytes)} and is
            currently {entry.state.toLowerCase()}.
          </p>
          <p className="muted">{entry.reason}</p>
          <p className="muted">
            Clovaya resumes anything it suspends when the app quits. A suspended program may look
            frozen or lose unsaved work, so save first.
          </p>
        </div>
      ),
      onConfirm: async () => {
        setWorking(entry.pid);
        try {
          await api.suspendProcess(entry.pid);
          notify(`${entry.name} (${entry.pid}) is suspended. Resume it when you are done.`, "success");
          await load();
        } finally {
          setWorking(null);
        }
      },
    });
  }

  function resumeAll() {
    confirm({
      title: "Resume every suspended process?",
      consequence:
        "Clovaya will unfreeze each process it suspended in this session. Nothing else is changed.",
      confirmLabel: `Resume ${formatCount(suspended.length)}`,
      onConfirm: async () => {
        try {
          const count = await api.resumeAll();
          notify(`Resumed ${formatCount(count)} process${count === 1 ? "" : "es"}.`, "success");
          await load();
        } catch (error) {
          notify(errorText(error), "error");
          throw error;
        }
      },
    });
  }

  return (
    <div className="tool">
      <ToolHeader
        title="Process manager"
        lede="Pause a running program temporarily to free the CPU it is using. Clovaya tracks every process it suspends and never touches Windows, security or its own processes."
        actions={
          <>
            <button className="btn small" onClick={() => void load()} disabled={loading}>
              {loading ? <span className="spinner" aria-hidden="true" /> : "Refresh list"}
            </button>
            {suspended.length > 0 ? (
              <button className="btn small" onClick={resumeAll}>
                Resume all ({formatCount(suspended.length)})
              </button>
            ) : null}
          </>
        }
      />

      <SummaryStrip
        items={[
          { label: "Processes read", value: formatCount(entries.length) },
          { label: "Suspended here", value: formatCount(suspended.length) },
          { label: "Working set", value: formatBytes(totalMemory), detail: "Sum of process memory" },
        ]}
      />

      <section className="panel">
        <div className="toolbar">
          <label className="field">
            <span>Search</span>
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search process name or PID"
            />
          </label>
        </div>

        <div className="data-table" role="table" aria-label="Running processes">
          <div className="data-row data-head process-grid" role="row">
            <span role="columnheader">Process</span>
            <span role="columnheader">PID</span>
            <span role="columnheader">Memory</span>
            <span role="columnheader">Status</span>
            <span role="columnheader">Action</span>
          </div>
          {shown.map((entry) => (
            <div className="data-row process-grid" role="row" key={entry.pid}>
              <span role="cell" className="data-primary">
                <strong>{entry.name}</strong>
                <small>{entry.reason}</small>
              </span>
              <span role="cell" className="num">
                {entry.pid}
              </span>
              <span role="cell" className="num">
                {formatBytes(entry.memory_bytes)}
              </span>
              <span role="cell">
                {entry.state}
                <small className="cell-sub">Memory pressure: {impactText(entry.impact)}</small>
              </span>
              <span role="cell" className="row-actions">
                {entry.state === "Sleeping" ? (
                  <button
                    className="btn small"
                    onClick={() => void resume(entry)}
                    disabled={working === entry.pid}
                  >
                    Resume
                  </button>
                ) : (
                  <button
                    className="btn small"
                    onClick={() => suspend(entry)}
                    disabled={!entry.safe_to_suspend || working === entry.pid}
                    title={
                      entry.safe_to_suspend
                        ? `Suspend ${entry.name}`
                        : `Clovaya will not suspend this process: ${entry.reason}`
                    }
                  >
                    Suspend
                  </button>
                )}
              </span>
            </div>
          ))}
        </div>
        {loading ? <p className="loading-line">Reading the process table…</p> : null}
        {!loading && shown.length === 0 ? (
          <p className="muted">
            {entries.length === 0
              ? "No processes were reported by this PC."
              : `No processes match “${query}”.`}
          </p>
        ) : null}
      </section>

      <ToolNote tone="warning" icon="warning">
        Suspension is a temporary pause, not a close. A frozen program can miss timers, network
        traffic and saves, so only suspend programs you are not using. Clovaya refuses protected
        Windows, security and system processes, and it resumes everything it suspended when the app
        quits normally. If Clovaya is force-quit or crashes, Windows leaves those processes paused;
        resume them from Task Manager or restart Windows. Memory pressure is a rough band based on
        working set, not a measured CPU score.
      </ToolNote>
    </div>
  );
}
