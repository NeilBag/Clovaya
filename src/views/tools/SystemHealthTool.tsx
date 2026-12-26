import { useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { formatBytes, formatDate } from "../../format";
import { ToolHeader, ToolNote, errorText } from "./shared";

function startupKind(id: string) {
  switch (id) {
    case "101":
      return "Application";
    case "102":
      return "Driver";
    case "103":
      return "Service";
    default:
      return `Event ${id}`;
  }
}

export function SystemHealthTool() {
  const { notify, confirm } = useApp();
  const [diskHealth, setDiskHealth] = useState("");
  const [battery, setBattery] = useState("");
  const [minidumps, setMinidumps] = useState<{ file: string; bug_check: string; driver: string; size_bytes: number; modified: string }[]>([]);
  const [hosts, setHosts] = useState("");
  const [hostsBackup, setHostsBackup] = useState("");
  const [diagPath, setDiagPath] = useState("");
  const [startupImpact, setStartupImpact] = useState<
    { when: string; id: string; kind: string; message: string }[]
  >([]);
  const [assocResult, setAssocResult] = useState("");
  const [loading, setLoading] = useState("");

  async function run(label: string, fn: () => Promise<any>, setter: (v: any) => void) {
    setLoading(label);
    try {
      setter(await fn());
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading("");
    }
  }

  return (
    <div>
      <ToolHeader
        title="System health and repair."
        lede="Inspect disks, battery, crash dumps, startup impact and the hosts file. The inspection commands only read. The repair actions below ask for confirmation and back up before they change anything."
      />

      <section className="panel">
        <h3 className="title">Disk health (SMART)</h3>
        <button className="btn" disabled={loading === "disk"} onClick={() => run("disk", api.diskHealth, setDiskHealth)}>
          {loading === "disk" ? <span className="spinner" /> : <Icon name="disk" />} Check disks
        </button>
        {diskHealth && <pre className="code-block">{diskHealth}</pre>}
      </section>

      <section className="panel">
        <h3 className="title">Battery health report</h3>
        <button className="btn" disabled={loading === "bat"} onClick={() => run("bat", api.batteryReport, setBattery)}>
          {loading === "bat" ? <span className="spinner" /> : <Icon name="disk" />} Generate report
        </button>
        {battery && (
          <p className="tool-note">
            Report saved to: {battery}{" "}
            <button className="btn ghost" onClick={() => api.openPath(battery)}>
              <Icon name="external" /> Open report
            </button>
          </p>
        )}
      </section>

      <section className="panel">
        <h3 className="title">Crash dumps (minidumps)</h3>
        <button className="btn" disabled={loading === "md"} onClick={() => run("md", api.minidumpScan, setMinidumps)}>
          {loading === "md" ? <span className="spinner" /> : <Icon name="disk" />} Scan minidumps
        </button>
        {minidumps.length === 0 ? (
          <p className="tool-note">No minidumps found (or none readable).</p>
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Dump</th>
                    <th>Cause</th>
                    <th>Size</th>
                    <th>Modified</th>
                  </tr>
                </thead>
                <tbody>
                  {minidumps.map((m) => (
                    <tr key={m.file}>
                      <td className="path-cell">{m.file}</td>
                      <td>{m.bug_check}</td>
                      <td>{formatBytes(m.size_bytes)}</td>
                      <td>{m.modified || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <p className="tool-note">
              “Cause” is the bug-check code recorded inside each dump. It is not a driver name; use
              WinDbg or Windows’ own crash tools if you need the module that faulted.
            </p>
          </>
        )}
      </section>

      <section className="panel">
        <h3 className="title">Hosts file</h3>
        <button className="btn" disabled={loading === "hosts"} onClick={() => run("hosts", api.hostsView, setHosts)}>
          {loading === "hosts" ? <span className="spinner" /> : <Icon name="disk" />} View hosts
        </button>
        {hosts && (
          <>
            <textarea
              className="code-block"
              style={{ width: "100%", minHeight: 160 }}
              value={hosts}
              onChange={(e) => setHosts(e.target.value)}
            />
            <button
              className="btn secondary"
              disabled={loading === "hostsave"}
              onClick={() =>
                confirm({
                  title: "Save the hosts file?",
                  consequence:
                    "Clovaya copies the current hosts file to its backup folder, then writes your edited text to C:\\Windows\\System32\\drivers\\etc\\hosts. This needs administrator rights and takes effect immediately.",
                  confirmLabel: "Back up and save",
                  details: (
                    <div className="confirm-stack">
                      <p>
                        The hosts file maps host names to addresses. A malformed line or a blocked
                        host can break websites or applications.
                      </p>
                      <p className="muted">
                        The backup is kept in Clovaya’s backup folder and its path is shown after the
                        save.
                      </p>
                    </div>
                  ),
                  onConfirm: async () => {
                    setLoading("hostsave");
                    try {
                      const backup = await api.hostsSave(hosts);
                      setHostsBackup(backup);
                      notify(`Hosts file saved. Backup at ${backup}.`, "success");
                    } finally {
                      setLoading("");
                    }
                  },
                })
              }
            >
              {loading === "hostsave" ? <span className="spinner" /> : <Icon name="disk" />} Save hosts (backs up first)
            </button>
            {hostsBackup ? (
              <p className="tool-note">
                Last backup: <code>{hostsBackup}</code>{" "}
                <button
                  className="text-button"
                  onClick={() => {
                    void api.revealPath(hostsBackup).catch((error) => {
                      notify(errorText(error), "error");
                    });
                  }}
                >
                  Show in Explorer
                </button>
              </p>
            ) : null}
          </>
        )}
      </section>

      <section className="panel">
        <h3 className="title">Startup impact (event log)</h3>
        <button
          className="btn"
          disabled={loading === "si"}
          onClick={async () => {
            setLoading("si");
            try {
              const entries = await api.startupImpact();
              // The backend returns one raw JSON blob; expand it into structured rows.
              const rows: { when: string; id: string; kind: string; message: string }[] = [];
              for (const [text] of entries) {
                try {
                  const parsed = JSON.parse(text);
                  const list = Array.isArray(parsed) ? parsed : [parsed];
                  for (const item of list) {
                    if (!item || typeof item !== "object") {
                      if (String(item).trim()) {
                        rows.push({ when: "", id: "", kind: "Log", message: String(item).trim() });
                      }
                      continue;
                    }
                    const id = item.Id === undefined ? "" : String(item.Id);
                    const when = typeof item.TimeCreated === "string" ? item.TimeCreated : "";
                    const message =
                      typeof item.Message === "string" ? item.Message.trim() : JSON.stringify(item);
                    rows.push({ when, id, kind: startupKind(id), message });
                  }
                } catch {
                  if (text.trim()) {
                    rows.push({ when: "", id: "", kind: "Log", message: text.trim() });
                  }
                }
              }
              setStartupImpact(rows);
              notify(
                rows.length > 0
                  ? `Read ${rows.length} startup-impact entr${rows.length === 1 ? "y" : "ies"}.`
                  : "No startup-impact events found in the Diagnostics-Performance log.",
                "success",
              );
            } catch (error) {
              notify(errorText(error), "error");
            } finally {
              setLoading("");
            }
          }}
        >
          {loading === "si" ? <span className="spinner" /> : <Icon name="disk" />} Read startup impact
        </button>
        {startupImpact.length > 0 && (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>When</th>
                  <th>Startup item</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {startupImpact.map((row, index) => (
                  <tr key={`${row.when}-${row.id}-${index}`}>
                    <td>{row.when ? formatDate(row.when) : "—"}</td>
                    <td>{row.kind}</td>
                    <td>{row.message}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="tool-note">
          Rows come from the Windows Diagnostics-Performance event log. They describe boot events
          Windows chose to record; a short list does not prove startup is fast.
        </p>
      </section>

      <section className="panel">
        <h3 className="title">Diagnostics bundle</h3>
        <p className="tool-note">Export logs, settings, and system info to a zip for support. User-initiated, no network.</p>
        <label className="field grow">
          <span>Save to (zip path)</span>
          <input
            value={diagPath}
            onChange={(e) => setDiagPath(e.target.value)}
            placeholder="C:\Users\Name\Documents\clovaya-diagnostics.zip"
            aria-label="Diagnostics zip destination"
          />
        </label>
        <button
          className="btn"
          disabled={loading === "diag" || !diagPath.trim()}
          onClick={async () => {
            const target = diagPath.trim();
            if (!target) {
              notify("Choose where to save the diagnostics zip first.", "error");
              return;
            }
            setLoading("diag");
            try {
              const p = await api.exportDiagnostics(target);
              notify(`Diagnostics exported to ${p}.`, "success");
            } catch (error) {
              notify(errorText(error), "error");
            } finally {
              setLoading("");
            }
          }}
        >
          {loading === "diag" ? <span className="spinner" /> : <Icon name="disk" />} Export diagnostics
        </button>
        <p className="muted">
          Clovaya creates the destination folder if needed and adds a .zip extension when none is
          given.
        </p>
      </section>

      <section className="panel">
        <h3 className="title">DNS cache</h3>
        <button className="btn" disabled={loading === "dns"} onClick={() => run("dns", api.dnsFlush, (v: string) => notify(v, "success"))}>
          {loading === "dns" ? <span className="spinner" /> : <Icon name="disk" />} Flush DNS
        </button>
      </section>

      <section className="panel">
        <h3 className="title">MUI cache (icons & thumbnails)</h3>
        <button
          className="btn"
          disabled={loading === "mui"}
          onClick={async () => {
            setLoading("mui");
            try {
              const removed = await api.clearMuiCache();
              notify(`Cleared MUI cache (${removed} bytes freed).`, "success");
            } catch (error) {
              notify(errorText(error), "error");
            } finally {
              setLoading("");
            }
          }}
        >
          {loading === "mui" ? <span className="spinner" /> : <Icon name="disk" />} Clear MUI cache
        </button>
      </section>

      <section className="panel">
        <h3 className="title">File association repair</h3>
        <p className="tool-note">Reset common file associations (.txt, .html, .jpg, .png) to Windows defaults.</p>
        <button
          className="btn"
          disabled={loading === "assoc"}
          onClick={() =>
            confirm({
              title: "Reset common file associations?",
              consequence:
                "Clovaya backs up the current associations, then points .txt, .html, .htm, .jpg and .png at the Windows default handlers. Programs you chose for those files will stop opening them until you change them back.",
              confirmLabel: "Back up and reset",
              details: (
                <div className="confirm-stack">
                  <p>
                    The backup is written to Clovaya’s backup folder before any association is
                    changed. The result and backup path are shown here afterwards.
                  </p>
                </div>
              ),
              onConfirm: async () => {
                setLoading("assoc");
                try {
                  const result = await api.fixAssociations();
                  setAssocResult(result);
                  notify("File associations reset. The backup path is shown below.", "success");
                } finally {
                  setLoading("");
                }
              },
            })
          }
        >
          {loading === "assoc" ? <span className="spinner" /> : <Icon name="disk" />} Repair associations
        </button>
        {assocResult ? <pre className="code-block">{assocResult}</pre> : null}
      </section>

      <ToolNote>
        Disk, battery, crash-dump and startup-impact reads are advisors and change nothing. The
        hosts save, DNS flush, MUI cache clear and association repair are explicit actions: each one
        asks first, and the two that edit persisted data back up before writing.
      </ToolNote>
    </div>
  );
}