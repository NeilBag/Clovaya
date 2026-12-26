import { useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { formatCount } from "../../format";
import type { PortableAppsReport } from "../../types";
import { ToolHeader, ToolNote, errorText } from "./shared";

export function PortableAppsTool() {
  const { bootstrap, notify } = useApp();
  const systemDrive =
    bootstrap.system?.drives.find((drive) => drive.is_system)?.mount ??
    bootstrap.system?.drives[0]?.mount ??
    "C:\\";
  const [roots, setRoots] = useState(systemDrive);
  const [report, setReport] = useState<PortableAppsReport | null>(null);
  const [loading, setLoading] = useState(false);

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
      const result = await api.portableApps(rootList);
      setReport(result);
      notify(`Found ${formatCount(result.apps.length)} portable apps.`, "success");
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div>
      <ToolHeader
        title="Find portable applications."
        lede="Executables in non-system folders that have no uninstaller entry are listed. Informational only; nothing is removed."
        actions={
          <button className="btn primary" onClick={scan} disabled={loading}>
            {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="software" />}
            {loading ? "Scanning…" : "Find portable apps"}
          </button>
        }
      />
      <section className="panel path-panel">
        <label className="field grow">
          <span>Folders or drives (semicolon-separated)</span>
          <input value={roots} onChange={(e) => setRoots(e.target.value)} />
        </label>
      </section>
      {report && (
        <>
          {report.errors.length > 0 && (
            <p className="tool-note danger">{report.errors.join(" ")}</p>
          )}
          {report.apps.length === 0 ? (
            <p className="tool-note">No portable apps found.</p>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Folder</th>
                    <th>Executable</th>
                  </tr>
                </thead>
                <tbody>
                  {report.apps.map((a) => (
                    <tr key={a.exe}>
                      <td>{a.name}</td>
                      <td className="path-cell">{a.path}</td>
                      <td className="path-cell">{a.exe}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
      <ToolNote>Portable apps are not uninstalled by Clovaya; remove them manually if wanted.</ToolNote>
    </div>
  );
}