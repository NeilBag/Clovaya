import { useEffect, useMemo, useState } from "react";
import { api, onWipeProgress } from "../../api";
import { useApp } from "../../app-context";
import { Icon, RiskBadge } from "../../components/ui";
import { basename, formatBytes, formatCount, formatShortDate } from "../../format";
import type { DiskAnalysis, DuplicateGroup, DuplicateReport, WipeProgress } from "../../types";
import { ToolHeader, ToolNote, SummaryStrip, errorText } from "./shared";

export function DiskTool() {
  const { bootstrap, notify } = useApp();
  const systemDrive =
    bootstrap.system?.drives.find((drive) => drive.is_system)?.mount ??
    bootstrap.system?.drives[0]?.mount ??
    "C:\\";
  const user = bootstrap.system?.user ?? "";
  const [root, setRoot] = useState(systemDrive);
  const [analysis, setAnalysis] = useState<DiskAnalysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [showErrors, setShowErrors] = useState(false);

  async function analyze() {
    if (!root.trim()) {
      notify("Choose a folder or drive to analyze.", "error");
      return;
    }
    setLoading(true);
    try {
      const result = await api.analyzeDisk(root.trim());
      setAnalysis(result);
      notify(
        `Analysis complete: ${formatBytes(result.total_bytes)} across ${formatCount(result.file_count)} files.`,
        "success",
      );
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  const maxDir = analysis?.top_dirs[0]?.bytes ?? 1;
  const topTypes = analysis?.types.slice(0, 10) ?? [];

  return (
    <div>
      <ToolHeader
        title="Find where the space went."
        lede="Read folder sizes, file types and the largest files. This is an analysis only; nothing is deleted here."
        actions={
          <button className="btn primary" onClick={analyze} disabled={loading}>
            {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
            {loading ? "Reading folders…" : "Analyze folder"}
          </button>
        }
      />

      <section className="panel path-panel">
        <label className="field grow">
          <span>Folder to analyze</span>
          <input
            value={root}
            onChange={(event) => setRoot(event.target.value)}
            placeholder="C:\\Users\\Name\\Downloads"
          />
        </label>
        <div className="path-shortcuts">
          <button className="text-button" onClick={() => setRoot(systemDrive)}>
            System drive
          </button>
          {user ? (
            <button className="text-button" onClick={() => setRoot(`C:\\Users\\${user}`)}>
              Your profile
            </button>
          ) : null}
          <button className="text-button" onClick={() => api.openPath(root)}>
            Open in Explorer
          </button>
        </div>
        <p className="muted path-note">
          The whole system drive can take minutes. Reparse points are not followed and errors are
          reported, not hidden.
        </p>
      </section>

      {analysis ? (
        <>
          <SummaryStrip
            items={[
              { label: "Folder", value: basename(analysis.root) || analysis.root, detail: analysis.root },
              { label: "Total size", value: formatBytes(analysis.total_bytes) },
              { label: "Files", value: formatCount(analysis.file_count) },
              { label: "Folders", value: formatCount(analysis.dir_count) },
            ]}
          />

          {analysis.truncated ? (
            <ToolNote tone="warning">
              The walk hit its entry limit. Figures are a lower bound, not a complete total.
            </ToolNote>
          ) : null}

          <div className="analysis-columns">
            <section className="panel">
              <div className="panel-head compact">
                <span className="kicker">By folder</span>
                <span className="panel-stamp">Top {analysis.top_dirs.length}</span>
              </div>
              <div className="bar-list">
                {analysis.top_dirs.map((dir) => (
                  <div className="bar-row" key={dir.path}>
                    <div className="bar-copy">
                      <strong title={dir.path}>{basename(dir.path) || dir.path}</strong>
                      <span>{formatCount(dir.files)} files</span>
                    </div>
                    <div className="bar-track" aria-hidden="true">
                      <span style={{ width: `${Math.max(1.5, (dir.bytes / maxDir) * 100)}%` }} />
                    </div>
                    <span className="bar-value">{formatBytes(dir.bytes)}</span>
                  </div>
                ))}
                {analysis.top_dirs.length === 0 ? (
                  <p className="muted">No subfolders were readable.</p>
                ) : null}
              </div>
            </section>

            <section className="panel">
              <div className="panel-head compact">
                <span className="kicker">By file type</span>
                <span className="panel-stamp">Largest first</span>
              </div>
              <div className="type-list">
                {topTypes.map((type) => (
                  <div className="type-row" key={type.kind}>
                    <span className="type-ext">{type.kind || "none"}</span>
                    <span className="type-track" aria-hidden="true">
                      <span
                        style={{
                          width: `${Math.max(
                            1.5,
                            (type.bytes / (topTypes[0]?.bytes || 1)) * 100,
                          )}%`,
                        }}
                      />
                    </span>
                    <strong>{formatBytes(type.bytes)}</strong>
                    <span>{formatCount(type.files)} files</span>
                  </div>
                ))}
              </div>
            </section>
          </div>

          <section className="panel tool-panel">
            <div className="panel-head compact">
              <span className="kicker">Largest files</span>
              <span className="panel-stamp">{formatCount(analysis.largest.length)} listed</span>
            </div>
            <div className="data-table">
              <div className="data-row data-head disk-grid">
                <span>File</span>
                <span>Modified</span>
                <span>Size</span>
                <span>Action</span>
              </div>
              {analysis.largest.map((file) => (
                <div className="data-row disk-grid" key={file.path}>
                  <span className="data-primary">
                    <strong>{basename(file.path)}</strong>
                    <small>{file.path}</small>
                  </span>
                  <span>{formatShortDate(file.modified)}</span>
                  <span className="num">{formatBytes(file.bytes)}</span>
                  <span className="row-actions">
                    <button className="text-button" onClick={() => api.revealPath(file.path)}>
                      Show
                    </button>
                  </span>
                </div>
              ))}
            </div>
          </section>

          {analysis.errors.length > 0 ? (
            <section className="panel registry-errors">
              <button className="disclosure" onClick={() => setShowErrors((value) => !value)}>
                <span>
                  <Icon name="info" />
                  {formatCount(analysis.errors.length)} paths could not be read
                </span>
                <Icon name="chevron" />
              </button>
              {showErrors ? (
                <ul>
                  {analysis.errors.slice(0, 80).map((error) => (
                    <li key={error}>{error}</li>
                  ))}
                </ul>
              ) : null}
            </section>
          ) : null}
        </>
      ) : (
        <ToolNote>
          Clovaya reads sizes only. It does not open, hash or upload file contents in this tool.
          Reparse points are skipped.
        </ToolNote>
      )}
    </div>
  );
}

interface GroupChoice {
  keep: string;
  remove: Set<string>;
}

export function DuplicatesTool() {
  const { bootstrap, notify, confirm, settings } = useApp();
  const user = bootstrap.system?.user ?? "";
  const [rootText, setRootText] = useState(
    user ? `C:\\Users\\${user}\\Downloads` : "",
  );
  const [minMb, setMinMb] = useState(1);
  const [report, setReport] = useState<DuplicateReport | null>(null);
  const [choices, setChoices] = useState<Record<string, GroupChoice>>({});
  const [loading, setLoading] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [cleaned, setCleaned] = useState<{ deleted: number; failed: number; bytes: number } | null>(
    null,
  );

  const roots = rootText
    .split(/\r?\n|;/)
    .map((line) => line.trim())
    .filter(Boolean);

  async function search() {
    if (roots.length === 0) {
      notify("Add at least one folder to search.", "error");
      return;
    }
    setLoading(true);
    setCleaned(null);
    try {
      const result = await api.findDuplicates(roots, Math.max(1, Math.round(minMb * 1024 * 1024)));
      setReport(result);
      const next: Record<string, GroupChoice> = {};
      for (const group of result.groups) {
        next[group.id] = { keep: group.files[0]?.path ?? "", remove: new Set() };
      }
      setChoices(next);
      notify(
        `Duplicate search complete: ${formatCount(result.groups.length)} groups.`,
        "success",
      );
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  function setKeep(group: DuplicateGroup, path: string) {
    setChoices((current) => {
      const existing = current[group.id] ?? { keep: "", remove: new Set() };
      const remove = new Set(existing.remove);
      remove.delete(path);
      return { ...current, [group.id]: { keep: path, remove } };
    });
  }

  function toggleRemove(group: DuplicateGroup, path: string) {
    setChoices((current) => {
      const existing = current[group.id] ?? { keep: "", remove: new Set() };
      if (existing.keep === path) return current;
      const remove = new Set(existing.remove);
      if (remove.has(path)) remove.delete(path);
      else remove.add(path);
      return { ...current, [group.id]: { ...existing, remove } };
    });
  }

  function selectExtras(group: DuplicateGroup) {
    setChoices((current) => {
      const existing = current[group.id] ?? { keep: group.files[0]?.path ?? "", remove: new Set() };
      return {
        ...current,
        [group.id]: {
          ...existing,
          remove: new Set(
            group.files
              .map((file) => file.path)
              .filter((path) => path !== existing.keep),
          ),
        },
      };
    });
  }

  const selected = useMemo(() => {
    if (!report) return [];
    return report.groups
      .map((group) => {
        const choice = choices[group.id];
        if (!choice || choice.remove.size === 0) return null;
        return { group, keep: choice.keep, remove: Array.from(choice.remove) };
      })
      .filter((value): value is { group: DuplicateGroup; keep: string; remove: string[] } => Boolean(value));
  }, [choices, report]);

  const selectedBytes = selected.reduce(
    (sum, selection) => sum + selection.remove.length * selection.group.size,
    0,
  );
  const selectedCount = selected.reduce((sum, selection) => sum + selection.remove.length, 0);

  function requestClean() {
    if (selected.length === 0) return;
    confirm({
      title: `Remove ${formatCount(selectedCount)} duplicate files?`,
      consequence: `Clovaya will delete the checked copies and keep the copy you marked in each group. ${formatBytes(selectedBytes)} will be removed.`,
      confirmLabel: "Remove checked copies",
      destructive: true,
      details: (
        <div className="confirm-stack">
          <div className="confirm-grid">
            <span>Groups touched</span>
            <strong>{formatCount(selected.length)}</strong>
            <span>Files</span>
            <strong>{formatCount(selectedCount)}</strong>
            <span>Reported size</span>
            <strong>{formatBytes(selectedBytes)}</strong>
            <span>Delete method</span>
            <strong>{settings.secure_delete_files ? "Overwrite then delete" : "Delete"}</strong>
          </div>
          <p className="muted">
            The kept copy in each group is never in the delete request. If a file disappears between
            search and removal, Clovaya reports it instead of claiming success.
          </p>
        </div>
      ),
      onConfirm: async () => {
        setCleaning(true);
        try {
          let deleted = 0;
          let failed = 0;
          let bytes = 0;
          const errors: string[] = [];
          for (const selection of selected) {
            try {
              const result = await api.deleteDuplicates(selection.keep, selection.remove);
              deleted += result.deleted.length;
              failed += result.failed.length;
              bytes += result.saved_bytes;
            } catch (error) {
              failed += selection.remove.length;
              errors.push(errorText(error));
            }
          }
          setCleaned({ deleted, failed, bytes });
          setReport(null);
          setChoices({});
          notify(
            `Removed ${formatCount(deleted)} duplicate files. ${failed > 0 ? `${failed} were left in place${errors.length > 0 ? ` (${errors.join(" ")})` : ""}.` : ""}`,
            failed > 0 ? "info" : "success",
          );
        } finally {
          setCleaning(false);
        }
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="Compare copies before you remove one."
        lede="Clovaya hashes files of the same size, then shows each group. You choose the copy to keep. Nothing is removed during the search."
        actions={
          <button className="btn primary" onClick={search} disabled={loading || cleaning}>
            {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="duplicate" />}
            {loading ? "Hashing files…" : "Find duplicates"}
          </button>
        }
      />

      <section className="panel path-panel">
        <label className="field grow">
          <span>Folders to search, one per line</span>
          <textarea
            value={rootText}
            onChange={(event) => setRootText(event.target.value)}
            rows={3}
            placeholder={"C:\\Users\\Name\\Downloads\nD:\\Photos"}
          />
        </label>
        <label className="field compact-field">
          <span>Minimum size (MB)</span>
          <input
            type="number"
            min={1}
            max={102400}
            value={minMb}
            onChange={(event) => setMinMb(Number(event.target.value) || 1)}
          />
        </label>
        <div className="path-shortcuts">
          <button
            className="text-button"
            onClick={() =>
              setRootText((current) =>
                current ? `${current}\nC:\\Users\\${user}\\Documents` : `C:\\Users\\${user}\\Documents`,
              )
            }
          >
            Add Documents
          </button>
          <button
            className="text-button"
            onClick={() => setRootText(roots.join("\n"))}
          >
            Normalize paths
          </button>
        </div>
      </section>

      {loading ? (
        <section className="scan-progress" aria-live="polite">
          <div className="scan-progress-head">
            <span className="kicker">Hashing candidate files</span>
            <span className="scan-pulse" aria-hidden="true" />
          </div>
          <p>Only files with matching sizes are hashed. Contents are not uploaded.</p>
          <div className="line-progress" aria-hidden="true">
            <span />
          </div>
        </section>
      ) : null}

      {cleaned ? (
        <ToolNote tone={cleaned.failed > 0 ? "warning" : "success"} icon="check">
          Removed {formatCount(cleaned.deleted)} files ({formatBytes(cleaned.bytes)}).{" "}
          {cleaned.failed > 0
            ? `${cleaned.failed} files failed and were left in place.`
            : "Every delete reported a result."}
        </ToolNote>
      ) : null}

      {report ? (
        <>
          <SummaryStrip
            items={[
              { label: "Groups", value: formatCount(report.groups.length) },
              { label: "Wasted space", value: formatBytes(report.wasted_bytes) },
              { label: "Files scanned", value: formatCount(report.scanned) },
              { label: "Read errors", value: formatCount(report.errors.length) },
            ]}
          />

          {report.groups.length === 0 ? (
            <ToolNote tone="success" icon="check">
              No duplicate groups were found above {minMb} MB in the selected folders.
            </ToolNote>
          ) : null}

          <div className="duplicate-list">
            {report.groups.map((group) => {
              const choice = choices[group.id] ?? { keep: group.files[0]?.path ?? "", remove: new Set() };
              return (
                <section className="panel duplicate-group" key={group.id}>
                  <div className="duplicate-head">
                    <div>
                      <span className="kicker">Identical content</span>
                      <h2>{formatBytes(group.size)} × {group.files.length} copies</h2>
                      <p className="muted">Hash {group.hash.slice(0, 16)}… · {formatBytes(group.wasted_bytes)} recoverable</p>
                    </div>
                    <button className="text-button" onClick={() => selectExtras(group)}>
                      Check every extra
                    </button>
                  </div>
                  <div className="duplicate-files">
                    {group.files.map((file) => {
                      const kept = choice.keep === file.path;
                      const remove = choice.remove.has(file.path);
                      return (
                        <div className={`duplicate-file ${kept ? "is-keep" : ""}`} key={file.path}>
                          <label className="keep-radio">
                            <input
                              type="radio"
                              name={`keep-${group.id}`}
                              checked={kept}
                              onChange={() => setKeep(group, file.path)}
                            />
                            <span aria-hidden="true" />
                            <span className="sr-only">Keep {file.path}</span>
                          </label>
                          <div className="duplicate-copy">
                            <strong>{basename(file.path)}</strong>
                            <span>{file.path}</span>
                            <small>Modified {formatShortDate(file.modified)}</small>
                          </div>
                          <span className="duplicate-tag">{kept ? "Keep" : "Copy"}</span>
                          <label className="check-control">
                            <input
                              type="checkbox"
                              checked={remove}
                              disabled={kept}
                              onChange={() => toggleRemove(group, file.path)}
                              aria-label={`Remove ${file.path}`}
                            />
                            <span aria-hidden="true" />
                          </label>
                          <button className="text-button" onClick={() => api.revealPath(file.path)}>
                            Show
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </section>
              );
            })}
          </div>

          <div className="sticky-action">
            <div>
              <strong>{formatCount(selectedCount)} copies checked</strong>
              <span>{formatBytes(selectedBytes)} would be removed</span>
            </div>
            <button
              className="btn danger"
              onClick={requestClean}
              disabled={selectedCount === 0 || cleaning}
            >
              <Icon name="shield" />
              Remove checked copies
            </button>
          </div>

          {report.errors.length > 0 ? (
            <details className="panel registry-errors">
              <summary>{formatCount(report.errors.length)} paths could not be read</summary>
              <ul>
                {report.errors.slice(0, 60).map((error) => (
                  <li key={error}>{error}</li>
                ))}
              </ul>
            </details>
          ) : null}
        </>
      ) : null}

      <ToolNote>
        The search reads file data locally to compute hashes. It never uploads a file or its hash.
        Deleting duplicates is permanent; the kept copy is protected from the delete request.
      </ToolNote>
    </div>
  );
}

export function WipeTool() {
  const { bootstrap, notify, confirm, isAdmin, settings } = useApp();
  const drives = bootstrap.system?.drives ?? [];
  const [drive, setDrive] = useState(
    (drives.find((item) => item.is_system)?.mount ?? drives[0]?.mount ?? "C:").replace(
      /\\+$/,
      "",
    ),
  );
  const [passes, setPasses] = useState(1);
  const [capMb, setCapMb] = useState(1024);
  const [acknowledged, setAcknowledged] = useState(false);
  const [wiping, setWiping] = useState(false);
  const [result, setResult] = useState<WipeProgress | null>(null);
  const [live, setLive] = useState<WipeProgress | null>(null);

  useEffect(() => {
    if (!wiping) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void onWipeProgress((progress) => {
      if (!disposed) setLive(progress);
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [wiping]);

  function requestWipe() {
    confirm({
      title: "Wipe unused space on this drive?",
      consequence:
        "Clovaya writes a temporary file into free space to overwrite remnants. The free-space wipe cannot be undone. It does not remove files you can still see.",
      confirmLabel: `Wipe ${drive}`,
      destructive: true,
      details: (
        <div className="confirm-stack">
          <div className="confirm-grid">
            <span>Drive</span>
            <strong>{drive}</strong>
            <span>Passes</span>
            <strong>{passes}</strong>
            <span>Write cap</span>
            <strong>{formatBytes(capMb * 1024 * 1024)}</strong>
            <span>Secure delete</span>
            <strong>{settings.secure_delete === "simple" ? "Simple" : settings.secure_delete}</strong>
          </div>
          <p className="warning-copy">
            <Icon name="warning" />
            Stop other disk activity. On SSDs, wear-levelling and TRIM mean no tool can guarantee
            every former block is overwritten. Clovaya reports what it actually wrote.
          </p>
          <p className="muted">
            The write cap keeps this bounded. If you cancel, the completed bytes are still reported.
          </p>
        </div>
      ),
      onConfirm: async () => {
        setWiping(true);
        setResult(null);
        setLive(null);
        try {
          const outcome = await api.wipeFreeSpace(drive, passes, capMb, true);
          setResult(outcome);
          notify(
            outcome.cancelled
              ? "Free-space wipe cancelled. Completed bytes are reported."
              : "Free-space wipe finished. The temporary file was removed.",
            outcome.cancelled ? "info" : "success",
          );
        } finally {
          setWiping(false);
        }
      },
    });
  }

  async function cancel() {
    try {
      await api.cancelWipe();
      notify("Cancelling after the current block…", "info");
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  return (
    <div>
      <ToolHeader
        title="Overwrite the free space you cannot see."
        lede="A free-space wipe writes a temporary file into unused clusters. It does not delete visible files. This is a long, physically demanding operation."
        actions={
          wiping ? (
            <button className="btn ghost" onClick={cancel}>
              Cancel wipe
            </button>
          ) : (
            <button
              className="btn danger"
              onClick={requestWipe}
              disabled={!acknowledged || !isAdmin || !drive || wiping}
            >
              <Icon name="wipe" />
              Wipe free space
            </button>
          )
        }
      />

      {!isAdmin ? (
        <ToolNote tone="warning" icon="shield">
          Administrator rights are required to write at the drive root. Restart Clovaya elevated
          from the top bar or use the button on the Health check.
        </ToolNote>
      ) : null}

      <section className="panel wipe-form">
        <div className="wipe-fields">
          <label className="field">
            <span>Drive</span>
            <select value={drive} onChange={(event) => setDrive(event.target.value)}>
              {drives.map((item) => (
                <option key={item.mount} value={item.mount.replace(/\\+$/, "")}>
                  {item.name} · {formatBytes(item.free_bytes)} free
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>Passes</span>
            <select
              value={passes}
              onChange={(event) => setPasses(Number(event.target.value))}
            >
              <option value={1}>1 pass</option>
              <option value={3}>3 passes</option>
              <option value={7}>7 passes</option>
            </select>
          </label>
          <label className="field">
            <span>Write cap (MB)</span>
            <input
              type="number"
              min={16}
              max={32768}
              step={16}
              value={capMb}
              onChange={(event) => setCapMb(Number(event.target.value) || 16)}
            />
          </label>
        </div>
        <label className="acknowledge">
          <input
            type="checkbox"
            checked={acknowledged}
            onChange={(event) => setAcknowledged(event.target.checked)}
          />
          <span>
            I understand this writes over unused space and cannot be undone. It may take a long time
            and is not a guaranteed erasure on SSDs.
          </span>
        </label>
      </section>

      {wiping ? (
        <section className="scan-progress" aria-live="polite">
          <div className="scan-progress-head">
            <span className="kicker">Writing temporary blocks</span>
            <span className="scan-pulse" aria-hidden="true" />
          </div>
          {live && live.target_bytes > 0 ? (
            <>
              <p>
                Pass {live.pass} of {live.passes} · {formatBytes(live.bytes_written)} of{" "}
                {formatBytes(live.target_bytes)} written
              </p>
              <div
                className="progress-bar"
                role="progressbar"
                aria-label="Free-space wipe progress"
                aria-valuenow={Math.min(
                  100,
                  Math.round((live.bytes_written / live.target_bytes) * 100),
                )}
                aria-valuemin={0}
                aria-valuemax={100}
              >
                <div
                  style={{
                    width: `${Math.min(100, Math.round((live.bytes_written / live.target_bytes) * 100))}%`,
                  }}
                />
              </div>
            </>
          ) : (
            <>
              <p>Waiting for the first block to be written…</p>
              <div className="line-progress" aria-hidden="true">
                <span />
              </div>
            </>
          )}
          <p>Keep the app open. Cancel stops after the current block and reports completed bytes.</p>
        </section>
      ) : null}

      {result ? (
        <section className="panel wipe-result">
          <div className="panel-head compact">
            <span className="kicker">Reported result</span>
            <RiskBadge risk={result.cancelled ? "caution" : "safe"} />
          </div>
          <div className="result-grid">
            <div>
              <span className="kicker">Written</span>
              <strong>{formatBytes(result.bytes_written)}</strong>
            </div>
            <div>
              <span className="kicker">Target cap</span>
              <strong>{formatBytes(result.target_bytes)}</strong>
            </div>
            <div>
              <span className="kicker">Pass</span>
              <strong>
                {result.pass} / {result.passes}
              </strong>
            </div>
            <div>
              <span className="kicker">State</span>
              <strong>{result.cancelled ? "Cancelled" : result.done ? "Complete" : "Stopped"}</strong>
            </div>
          </div>
        </section>
      ) : null}

      <div className="warning-panel">
        <Icon name="warning" size={22} />
        <div>
          <h2>What a free-space wipe can and cannot do</h2>
          <ul>
            <li>It overwrites unused clusters. It does not wipe files you can still open.</li>
            <li>On SSDs, the controller may remap blocks; no software can promise every former block is erased.</li>
            <li>It creates disk wear and can take hours. The cap keeps it bounded.</li>
            <li>It is not a substitute for full-disk encryption or drive destruction.</li>
          </ul>
        </div>
      </div>
    </div>
  );
}
