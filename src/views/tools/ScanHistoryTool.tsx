import { useEffect, useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { formatBytes, formatCount, formatDate } from "../../format";
import type { ScanReport } from "../../types";
import { ToolHeader, ToolNote, errorText } from "./shared";

export function ScanHistoryTool() {
  const { notify, confirm } = useApp();
  const [files, setFiles] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState<ScanReport | null>(null);
  const [reading, setReading] = useState(false);
  const [diffRows, setDiffRows] = useState<[string, number, number][] | null>(null);
  const [csvPath, setCsvPath] = useState("");

  async function load() {
    setLoading(true);
    try {
      setFiles(await api.scanHistoryList());
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function view(path: string) {
    setReading(true);
    try {
      setSelected(await api.scanHistoryRead(path));
      setDiffRows(null);
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setReading(false);
    }
  }

  async function compareWithPrevious() {
    if (!selected) return;
    const idx = files.findIndex((f) => f.endsWith(`${selected.id}.json`));
    if (idx < 0) {
      notify("The selected report is no longer in the history list. Refresh and try again.", "info");
      return;
    }
    const previous = files[idx + 1];
    if (!previous) {
      notify("No earlier report to compare with.", "info");
      return;
    }
    const current = files[idx];
    try {
      const rows = await api.scanHistoryDiff(current, previous);
      setDiffRows(rows);
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  async function exportCsv() {
    if (!selected) return;
    const current = files.find((f) => f.endsWith(`${selected.id}.json`));
    if (!current) {
      notify("The selected report is no longer in the history list. Refresh and try again.", "info");
      return;
    }
    const output = csvPath.trim();
    if (!output) {
      notify("Choose where to save the CSV file first.", "error");
      return;
    }
    try {
      const written = await api.scanHistoryExportCsv(current, output);
      notify(`CSV exported to ${written}.`, "success");
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  function remove(path: string) {
    confirm({
      title: "Delete this scan report?",
      consequence: "The saved JSON report is deleted from this PC.",
      confirmLabel: "Delete report",
      destructive: true,
      onConfirm: async () => {
        await api.scanHistoryDelete(path);
        notify("Scan report deleted.", "success");
        if (selected && path.endsWith(`${selected.id}.json`)) setSelected(null);
        await load();
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="Scan history."
        lede="Previously saved scan reports (JSON), newest first. Each completed scan is stored locally under %LOCALAPPDATA%\Clovaya\scans (newest 100 kept)."
      />
      <button className="btn ghost" onClick={load} disabled={loading}>
        {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
        {loading ? "Loading…" : "Refresh"}
      </button>
      {files.length === 0 ? (
        <p className="tool-note">No saved scan reports found. Run a scan to create one.</p>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Report</th>
                <th>Details</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {files.map((f) => (
                <tr key={f}>
                  <td className="path-cell">{f}</td>
                  <td>
                    {selected && f.endsWith(`${selected.id}.json`) ? (
                      <>
                        {formatDate(selected.started)} · {formatBytes(selected.total_bytes)} ·{" "}
                        {formatCount(selected.findings.length)} findings
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td>
                    <button
                      className="btn ghost"
                      onClick={() => view(f)}
                      disabled={reading}
                    >
                      View
                    </button>
                    <button className="btn ghost" onClick={() => remove(f)}>
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {selected && (
        <section className="panel">
          <h3 className="title">
            Scan {formatDate(selected.started)} ({formatBytes(selected.total_bytes)})
          </h3>
          <div className="tool-actions">
            <button className="btn secondary" onClick={compareWithPrevious}>
              <Icon name="disk" /> Compare with previous
            </button>
          </div>
          <label className="field">
            <span>CSV destination</span>
            <input
              type="text"
              value={csvPath}
              onChange={(event) => setCsvPath(event.target.value)}
              placeholder="C:\Users\Name\Documents\clovaya-scan.csv"
              aria-label="CSV destination file path"
            />
          </label>
          <button className="btn secondary" onClick={exportCsv} disabled={!csvPath.trim()}>
            <Icon name="download" /> Export CSV
          </button>
          <p className="muted">
            Clovaya creates the folder if it is missing and adds a .csv extension when one is not
            given. An existing file at that path is replaced.
          </p>
          <p className="tool-note">
            {formatCount(selected.findings.length)} findings · selected{" "}
            {formatBytes(selected.selected_bytes)} across {formatCount(selected.selected_items)} items.
            {selected.cancelled ? " This scan was cancelled." : ""}
          </p>
          {diffRows && diffRows.length > 0 && (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Category</th>
                    <th>Before</th>
                    <th>Now</th>
                    <th>Change</th>
                  </tr>
                </thead>
                <tbody>
                  {diffRows.map(([name, before, now]) => (
                    <tr key={name}>
                      <td>{name}</td>
                      <td>{formatBytes(before)}</td>
                      <td>{formatBytes(now)}</td>
                      <td className={now > before ? "danger" : ""}>
                        {now >= before ? "+" : "−"}
                        {formatBytes(Math.abs(now - before))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {selected.sections.length > 0 && (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Category</th>
                    <th>Findings</th>
                    <th>Size</th>
                  </tr>
                </thead>
                <tbody>
                  {selected.sections.map((s) => (
                    <tr key={s.section_key}>
                      <td>{s.section_name}</td>
                      <td>{formatCount(s.finding_count)}</td>
                      <td>{formatBytes(s.bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
      <ToolNote>
        Scan reports are read-only history. To review the same evidence again, run a fresh scan.
      </ToolNote>
    </div>
  );
}
