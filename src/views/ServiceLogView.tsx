import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import { useApp } from "../app-context";
import { Icon, EmptyState } from "../components/ui";
import { formatDate } from "../format";
import type { LogEntry } from "../types";

function errorText(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

export function ServiceLogView() {
  const { bootstrap, notify, confirm, setTool, navigate } = useApp();
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [level, setLevel] = useState("all");
  const [query, setQuery] = useState("");

  async function load() {
    setLoading(true);
    try {
      setLogs(await api.logs(500));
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
    return logs
      .filter((entry) => level === "all" || entry.level === level)
      .filter(
        (entry) =>
          !needle ||
          `${entry.message} ${entry.level}`.toLowerCase().includes(needle),
      )
      .slice()
      .reverse();
  }, [level, logs, query]);

  function clear() {
    confirm({
      title: "Clear the Service log?",
      consequence:
        "Clovaya deletes the local JSONL log file. It does not affect cleaned files, settings or the registry backup folder.",
      confirmLabel: "Clear log file",
      destructive: true,
      onConfirm: async () => {
        await api.clearLogs();
        setLogs([]);
        notify("Service log cleared.", "success");
      },
    });
  }

  return (
    <div>
      <section className="page-head compact-head">
        <div className="page-head-copy">
          <h1>Every action leaves a line.</h1>
          <p className="lede">
            Read what Clovaya did, when it did it, and what it left alone. The log is local JSONL.
            It records paths and results, not file contents.
          </p>
        </div>
        <div className="head-actions">
          <button className="btn secondary" onClick={load} disabled={loading}>
            <Icon name="refresh" />
            {loading ? "Reading…" : "Refresh"}
          </button>
          <button className="btn ghost" onClick={() => api.openLogs()}>
            <Icon name="folder" />
            Open folder
          </button>
        </div>
      </section>

      <div className="log-meta">
        <div>
          <span className="kicker">Log file</span>
          <code>{bootstrap.system?.data_dir ?? "Local app data"}\\logs\\clovaya.jsonl</code>
        </div>
        <div>
          <span className="kicker">Entries shown</span>
          <strong>{logs.length}</strong>
        </div>
        <button className="danger-link" onClick={clear} disabled={logs.length === 0}>
          Clear log
        </button>
      </div>

      <section className="panel log-panel">
        <div className="tool-toolbar log-toolbar">
          <div className="segmented" role="group" aria-label="Filter log level">
            {["all", "info", "warn", "error"].map((value) => (
              <button
                key={value}
                className={level === value ? "active" : ""}
                onClick={() => setLevel(value)}
                aria-pressed={level === value}
              >
                {value === "all" ? "All" : value.charAt(0).toUpperCase() + value.slice(1)}
              </button>
            ))}
          </div>
          <label className="search-box">
            <Icon name="search" />
            <span className="sr-only">Search the service log</span>
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search log messages"
            />
          </label>
        </div>

        {shown.length === 0 && !loading ? (
          <EmptyState title="No log entries match this view.">
            <p>Try another level or clear the search. The log file may be new.</p>
          </EmptyState>
        ) : (
          <div className="log-list" role="log" aria-label="Service log entries">
            {shown.map((entry, index) => (
              <div className="log-row" key={`${entry.time}-${index}`}>
                <span className={`log-level log-${entry.level}`}>{entry.level}</span>
                <time dateTime={entry.time}>{formatDate(entry.time)}</time>
                <p>{entry.message}</p>
              </div>
            ))}
          </div>
        )}
        {loading ? <p className="loading-line">Reading the local log…</p> : null}
      </section>

      <p className="log-footnote">
        Clovaya writes the log after a scan, a reviewed clean, a registry fix, an updater action and
        a settings change. A missing network service is logged as an error, not a success.{" "}
        <button
          className="text-button"
          onClick={() => {
            setTool("quarantine");
            navigate("tools");
          }}
        >
          Open Quarantine (undo)
        </button>
      </p>
    </div>
  );
}
