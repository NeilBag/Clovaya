import { useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { formatBytes, formatCount } from "../../format";
import type { LargeFileReport } from "../../types";
import { ToolHeader, ToolNote, errorText } from "./shared";

export function LargeFilesTool() {
  const { bootstrap, notify, confirm } = useApp();
  const systemDrive =
    bootstrap.system?.drives.find((drive) => drive.is_system)?.mount ??
    bootstrap.system?.drives[0]?.mount ??
    "C:\\";
  const [roots, setRoots] = useState(systemDrive);
  const [minSizeMb, setMinSizeMb] = useState(100);
  const [olderDays, setOlderDays] = useState(0);
  const [topN, setTopN] = useState(200);
  const [report, setReport] = useState<LargeFileReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [checked, setChecked] = useState<Set<string>>(new Set());

  async function scan() {
    const rootList = roots
      .split(";")
      .map((r) => r.trim())
      .filter(Boolean);
    if (rootList.length === 0) {
      notify("Choose at least one folder or drive.", "error");
      return;
    }
    setLoading(true);
    try {
      const result = await api.largeFiles(
        rootList,
        Math.max(1, minSizeMb) * 1024 * 1024,
        olderDays,
        topN,
      );
      setReport(result);
      setChecked(new Set());
      notify(
        `Found ${formatCount(result.files.length)} large files (${formatBytes(result.total_bytes)}).`,
        "success",
      );
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  function toggleChecked(path: string) {
    setChecked((current) => {
      const next = new Set(current);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  }

  function deleteChecked() {
    if (checked.size === 0 || !report) return;
    const paths = [...checked];
    const bytes = report.files
      .filter((f) => checked.has(f.path))
      .reduce((sum, f) => sum + f.bytes, 0);
    confirm({
      title: `Delete ${paths.length} checked file${paths.length === 1 ? "" : "s"}?`,
      consequence: `${formatBytes(bytes)} will be permanently deleted (not quarantined). This cannot be undone.`,
      confirmLabel: "Delete files",
      destructive: true,
      onConfirm: async () => {
        const removed = await api.deleteLargeFiles(paths);
        notify(`Deleted ${formatBytes(removed)}.`, "success");
        setChecked(new Set());
        await scan();
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="Find large and old files."
        lede="List the biggest files (and optionally those untouched for months) so you can decide what to move or delete. Nothing is removed here; review and delete from Explorer if you choose."
        actions={
          <>
            <button className="btn primary" onClick={scan} disabled={loading}>
              {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
              {loading ? "Scanning…" : "Find large files"}
            </button>
            {checked.size > 0 && (
              <button className="btn danger" onClick={deleteChecked}>
                <Icon name="delete" />
                Delete {checked.size} checked
              </button>
            )}
          </>
        }
      />
      <section className="panel path-panel">
        <label className="field grow">
          <span>Folders or drives (semicolon-separated)</span>
          <input value={roots} onChange={(e) => setRoots(e.target.value)} />
        </label>
        <label className="field">
          <span>Minimum size (MB)</span>
          <input
            type="number"
            min={1}
            value={minSizeMb}
            onChange={(e) => setMinSizeMb(Number(e.target.value) || 1)}
          />
        </label>
        <label className="field">
          <span>Older than (days, 0 = any)</span>
          <input
            type="number"
            min={0}
            value={olderDays}
            onChange={(e) => setOlderDays(Number(e.target.value) || 0)}
          />
        </label>
        <label className="field">
          <span>Max results</span>
          <input
            type="number"
            min={1}
            max={5000}
            value={topN}
            onChange={(e) => setTopN(Number(e.target.value) || 200)}
          />
        </label>
      </section>

      {report && (
        <>
          <p className="tool-note">
            Scanned {formatCount(report.scanned)} files. Showing {formatCount(report.files.length)} of the
            largest ({formatBytes(report.total_bytes)} total).{report.truncated ? " Results truncated." : ""}
          </p>
          {report.errors.length > 0 && (
            <p className="tool-note danger">{report.errors.join(" ")}</p>
          )}
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th></th>
                  <th>File</th>
                  <th className="num">Size</th>
                  <th>Modified</th>
                </tr>
              </thead>
              <tbody>
                {report.files.map((f) => (
                  <tr key={f.path}>
                    <td>
                      <input
                        type="checkbox"
                        checked={checked.has(f.path)}
                        onChange={() => toggleChecked(f.path)}
                        aria-label={`Select ${f.path}`}
                      />
                    </td>
                    <td className="path-cell">{f.path}</td>
                    <td className="num">{formatBytes(f.bytes)}</td>
                    <td>{f.modified}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      <ToolNote>
        Large files are listed for review. Checked files are deleted permanently (not quarantined) after
        confirmation; system locations are refused. Review each row before deleting.
      </ToolNote>
    </div>
  );
}