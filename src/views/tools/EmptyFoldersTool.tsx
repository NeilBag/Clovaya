import { useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { formatCount } from "../../format";
import type { EmptyFolderReport } from "../../types";
import { ToolHeader, ToolNote, errorText } from "./shared";

export function EmptyFoldersTool() {
  const { bootstrap, notify, confirm } = useApp();
  const systemDrive =
    bootstrap.system?.drives.find((drive) => drive.is_system)?.mount ??
    bootstrap.system?.drives[0]?.mount ??
    "C:\\";
  const [roots, setRoots] = useState(systemDrive);
  const [keepHidden, setKeepHidden] = useState(false);
  const [report, setReport] = useState<EmptyFolderReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [removing, setRemoving] = useState(false);

  async function runScan(quiet = false) {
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
      const result = await api.emptyFolders(rootList, keepHidden);
      setReport(result);
      setSelected(new Set(result.folders));
      if (!quiet) notify(`Found ${formatCount(result.count)} empty folders.`, "success");
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  function scan() {
    return runScan(false);
  }

  function remove() {
    if (!report || selected.size === 0) return;
    const paths = [...selected];
    confirm({
      title: `Remove ${paths.length} empty folders?`,
      consequence:
        "Only the selected empty directories are removed. Folders that gained a file since the scan are left in place. This cannot be undone.",
      confirmLabel: `Remove ${formatCount(paths.length)} folders`,
      destructive: true,
      onConfirm: async () => {
        setRemoving(true);
        try {
          const removed = await api.deleteEmptyFolders(paths);
          if (removed === paths.length) {
            notify(`Removed ${formatCount(removed)} empty folders.`, "success");
          } else {
            notify(
              `Removed ${formatCount(removed)} of ${formatCount(paths.length)} selected folders. The rest could not be removed, so the list is being reread.`,
              "info",
            );
          }
          await runScan(true);
        } finally {
          setRemoving(false);
        }
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="Find and remove empty folders."
        lede="Folders with no files or subfolders are listed for review. Removal is explicit and only deletes empty directories."
        actions={
          <>
            <button className="btn primary" onClick={scan} disabled={loading}>
              {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
              {loading ? "Scanning…" : "Find empty folders"}
            </button>
            {report && report.folders.length > 0 && (
              <button className="btn danger" onClick={remove} disabled={selected.size === 0 || removing}>
                {removing ? <span className="spinner" aria-hidden="true" /> : <Icon name="delete" />}
                Remove {formatCount(selected.size)} selected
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
        <label className="inline-check">
          <input
            type="checkbox"
            checked={keepHidden}
            onChange={(e) => setKeepHidden(e.target.checked)}
          />
          <span>Keep hidden folders</span>
        </label>
      </section>
      {report && (
        <>
          {report.errors.length > 0 && (
            <p className="tool-note danger">{report.errors.join(" ")}</p>
          )}
          {report.folders.length === 0 ? (
            <p className="tool-note">No empty folders found.</p>
          ) : (
            <>
              <div className="toolbar">
                <button
                  className="text-button"
                  onClick={() => setSelected(new Set(report.folders))}
                  disabled={selected.size === report.folders.length}
                >
                  Select all
                </button>
                <button
                  className="text-button"
                  onClick={() => setSelected(new Set())}
                  disabled={selected.size === 0}
                >
                  Clear selection
                </button>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th aria-label="Select"></th>
                      <th>Empty folder</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.folders.map((p) => (
                      <tr key={p}>
                        <td>
                          <input
                            type="checkbox"
                            checked={selected.has(p)}
                            onChange={() =>
                              setSelected((current) => {
                                const next = new Set(current);
                                if (next.has(p)) next.delete(p);
                                else next.add(p);
                                return next;
                              })
                            }
                            aria-label={`Select ${p}`}
                          />
                        </td>
                        <td className="path-cell">{p}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </>
      )}
      <ToolNote>
        Only directories that contain no files or subdirectories are offered. Removal is permanent.
      </ToolNote>
    </div>
  );
}