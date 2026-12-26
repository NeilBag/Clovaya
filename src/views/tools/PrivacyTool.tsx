import { useEffect, useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { formatBytes } from "../../format";
import type { BrowserProfileView, PrivacyTrace } from "../../types";
import { ToolHeader, ToolNote, errorText } from "./shared";

export function PrivacyTool() {
  const { notify, refreshBootstrap } = useApp();
  const [traces, setTraces] = useState<PrivacyTrace[]>([]);
  const [loading, setLoading] = useState(false);
  const [path, setPath] = useState("");
  const [profiles, setProfiles] = useState<BrowserProfileView[]>([]);

  useEffect(() => {
    void api
      .browserProfiles()
      .then(setProfiles)
      .catch((error) => {
        notify(errorText(error), "error");
      });
  }, [notify]);

  async function scan() {
    setLoading(true);
    try {
      setTraces(await api.windowsPrivacyTraces());
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  async function exportAllowlist() {
    if (!path.trim()) {
      notify("Enter a file path to export to.", "error");
      return;
    }
    try {
      await api.cookieAllowlistExport(path.trim());
      notify("Cookie allowlist exported.", "success");
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  async function importAllowlist() {
    if (!path.trim()) {
      notify("Enter a file path to import from.", "error");
      return;
    }
    try {
      const n = await api.cookieAllowlistImport(path.trim());
      await refreshBootstrap();
      notify(
        `Imported ${n} cookie entries. Existing entries with the same URL were kept and not replaced.`,
        "success",
      );
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  return (
    <div>
      <ToolHeader
        title="Privacy traces."
        lede="Windows privacy traces and browser cookie allowlist import/export. Read-only listing; cleaning goes through Custom Clean / Health."
      />
      <button className="btn primary" onClick={scan} disabled={loading}>
        {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
        {loading ? "Scanning…" : "Scan privacy traces"}
      </button>
      {traces.length > 0 && (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Trace</th>
                <th>Path</th>
                <th>Size</th>
              </tr>
            </thead>
            <tbody>
              {traces.map((t) => (
                <tr key={t.path}>
                  <td>{t.name}</td>
                  <td className="path-cell">{t.path}</td>
                  <td>{formatBytes(t.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <section className="panel">
        <h3 className="title">Browser profiles Clovaya can reach</h3>
        <p className="tool-note">
          These are the browser profiles the local rules resolve to on this PC. They are the folders
          a reviewed browser clean would read.
        </p>
        {profiles.length === 0 ? (
          <p className="muted">No supported browser profile was found on this PC.</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Browser</th>
                  <th>Profile</th>
                  <th>Folder</th>
                </tr>
              </thead>
              <tbody>
                {profiles.map((profile) => (
                  <tr key={`${profile.browser_id}-${profile.name}`}>
                    <td>{profile.browser_name}</td>
                    <td>{profile.name}</td>
                    <td className="path-cell">{profile.root}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel">
        <h3 className="title">Cookie allowlist import / export</h3>
        <label className="field grow">
          <span>File path (JSON)</span>
          <input value={path} onChange={(e) => setPath(e.target.value)} />
        </label>
        <button className="btn" onClick={exportAllowlist}>Export</button>
        <button className="btn" onClick={importAllowlist}>Import</button>
        <p className="muted">
          Import merges entries into the kept-cookie list; it does not remove existing entries.
          Clovaya rereads the list after a successful import.
        </p>
      </section>
      <ToolNote>Privacy traces are listed for review. Cleaning uses the existing Custom Clean flow.</ToolNote>
    </div>
  );
}