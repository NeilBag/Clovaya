import { useMemo, useState } from "react";
import { api } from "../api";
import { useApp } from "../app-context";
import { Icon, RiskBadge } from "../components/ui";
import { formatCount, formatDuration, formatShortDate } from "../format";
import type { RegistryFixReport, RegistryIssue, RegistryReport } from "../types";

function errorText(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

export function RegistryView() {
  const { confirm, notify, isAdmin, busy, setBusy } = useApp();
  const [report, setReport] = useState<RegistryReport | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [filter, setFilter] = useState<"all" | "safe" | "review">("all");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(200);
  const [fixResult, setFixResult] = useState<RegistryFixReport | null>(null);
  const scanning = busy === "registry-scan";

  async function scan() {
    if (busy) return;
    setBusy("registry-scan");
    try {
      const result = await api.scanRegistry();
      setReport(result);
      setSelected(
        new Set(
          result.issues
            .filter((issue) => issue.fixable && issue.risk === "safe")
            .map((issue) => issue.id),
        ),
      );
      setFixResult(null);
      notify(
        result.issues.length > 0
          ? `Registry read complete: ${formatCount(result.issues.length)} issues. Nothing has been changed.`
          : "Registry read complete. No issues were found.",
        "success",
      );
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setBusy(null);
    }
  }

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return (report?.issues ?? []).filter((issue) => {
      if (filter === "safe" && issue.risk !== "safe") return false;
      if (filter === "review" && issue.risk === "safe") return false;
      if (!needle) return true;
      return `${issue.key} ${issue.value ?? ""} ${issue.problem} ${issue.scanner_name}`
        .toLowerCase()
        .includes(needle);
    });
  }, [filter, query, report?.issues]);

  const groups = useMemo(() => {
    const map = new Map<string, RegistryIssue[]>();
    for (const issue of filtered) {
      const list = map.get(issue.scanner_name) ?? [];
      list.push(issue);
      map.set(issue.scanner_name, list);
    }
    return Array.from(map.entries()).sort(([a], [b]) => a.localeCompare(b));
  }, [filtered]);

  const fixable = (report?.issues ?? []).filter((issue) => issue.fixable);
  const selectedFixable = fixable.filter((issue) => selected.has(issue.id));
  const safeShown = filtered.filter((issue) => issue.fixable && issue.risk === "safe");
  const allShownSafeSelected =
    safeShown.length > 0 && safeShown.every((issue) => selected.has(issue.id));

  function toggle(id: string) {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleSafeShown() {
    setSelected((current) => {
      const next = new Set(current);
      if (allShownSafeSelected) safeShown.forEach((issue) => next.delete(issue.id));
      else safeShown.forEach((issue) => next.add(issue.id));
      return next;
    });
  }

  function requestFix() {
    if (!report || selectedFixable.length === 0) return;
    confirm({
      title: `Fix ${formatCount(selectedFixable.length)} registry issues?`,
      consequence:
        "Clovaya writes a .reg backup first. If that backup cannot be written, nothing is deleted.",
      confirmLabel: "Write backup and fix",
      destructive: true,
      details: (
        <div className="confirm-stack">
          <div className="confirm-grid">
            <span>Selected</span>
            <strong>{formatCount(selectedFixable.length)}</strong>
            <span>Safe</span>
            <strong>{formatCount(selectedFixable.filter((issue) => issue.risk === "safe").length)}</strong>
            <span>Caution</span>
            <strong>{formatCount(selectedFixable.filter((issue) => issue.risk === "caution").length)}</strong>
            <span>Warning</span>
            <strong>{formatCount(selectedFixable.filter((issue) => issue.risk === "warning").length)}</strong>
          </div>
          {!isAdmin ? (
            <p className="warning-copy">
              <Icon name="shield" />
              Machine-wide keys may be skipped as a standard user. HKCU keys can still be fixed.
            </p>
          ) : null}
          <p className="muted">
            The backup is written under your local Clovaya backups folder. The result lists every
            failure and does not pretend a failed delete succeeded.
          </p>
        </div>
      ),
      onConfirm: async () => {
        const result = await api.fixRegistry(selectedFixable.map((issue) => issue.id));
        setFixResult(result.report);
        if (result.report.backup_path && result.report.fixed > 0) {
          const fixedIds = new Set(selectedFixable.map((issue) => issue.id));
          setReport((current) =>
            current
              ? {
                  ...current,
                  issues: current.issues.filter((issue) => !fixedIds.has(issue.id)),
                }
              : current,
          );
          setSelected(new Set());
        }
        notify(
          result.report.backup_path
            ? `Registry fix complete: ${formatCount(result.report.fixed)} fixed. Backup written.`
            : "The backup could not be written. Nothing was deleted.",
          result.report.backup_path ? "success" : "error",
        );
      },
    });
  }

  const issueCount = report?.issues.length ?? 0;
  const fixableCount = fixable.length;
  const warningCount = (report?.issues ?? []).filter(
    (issue) => issue.risk !== "safe",
  ).length;

  return (
    <div>
      <section className="page-head compact-head">
        <div className="page-head-copy">
          <h1>Read the registry. Back it up before any fix.</h1>
          <p className="lede">
            This is a separate review from Custom clean. Clovaya exports a <code>.reg</code> backup
            before it deletes a key or value. No backup, no deletion.
          </p>
        </div>
        <div className="head-actions">
          <button className="btn primary" onClick={scan} disabled={scanning || Boolean(busy)}>
            {scanning ? <span className="spinner" aria-hidden="true" /> : <Icon name="registry" />}
            {scanning ? "Reading registry…" : report ? "Scan again" : "Scan registry"}
          </button>
          {report ? (
            <button
              className="btn secondary"
              onClick={requestFix}
              disabled={selectedFixable.length === 0 || Boolean(busy)}
            >
              <Icon name="shield" />
              Fix {formatCount(selectedFixable.length)} selected
            </button>
          ) : null}
        </div>
      </section>

      <div className="registry-summary">
        <div>
          <span className="kicker">Keys read</span>
          <strong>{report ? formatCount(report.scanned_keys) : "—"}</strong>
          <span>{report ? `in ${formatDuration(report.duration_ms)}` : "not scanned yet"}</span>
        </div>
        <div>
          <span className="kicker">Issues</span>
          <strong>{report ? formatCount(issueCount) : "—"}</strong>
          <span>{report ? "read-only findings" : "no result"}</span>
        </div>
        <div>
          <span className="kicker">Fixable</span>
          <strong>{report ? formatCount(fixableCount) : "—"}</strong>
          <span>{report ? "with a .reg backup" : "no result"}</span>
        </div>
        <div>
          <span className="kicker">Needs review</span>
          <strong>{report ? formatCount(warningCount) : "—"}</strong>
          <span>caution or warning</span>
        </div>
      </div>

      {!report && !scanning ? (
        <section className="panel registry-intro">
          <div className="registry-intro-mark" aria-hidden="true">
            <Icon name="registry" size={42} />
          </div>
          <div>
            <span className="kicker">What this review does</span>
            <h2>A read-only survey with a written backup.</h2>
            <p>
              Clovaya checks common invalid paths, orphaned uninstall references and missing startup
              targets. The scan changes nothing. After you select issues, Clovaya writes a{" "}
              <code>.reg</code> export and then attempts only the reviewed fixes.
            </p>
            <ul className="bullets">
              <li>No deletion without a written backup path.</li>
              <li>Warning-level items are not selected by default.</li>
              <li>Every failure is listed with the key or value that was left alone.</li>
            </ul>
          </div>
        </section>
      ) : null}

      {report ? (
        <>
          <div className="registry-toolbar">
            <div className="segmented" role="group" aria-label="Filter registry issues">
              <button
                className={filter === "all" ? "active" : ""}
                onClick={() => setFilter("all")}
                aria-pressed={filter === "all"}
              >
                All {formatCount(issueCount)}
              </button>
              <button
                className={filter === "safe" ? "active" : ""}
                onClick={() => setFilter("safe")}
                aria-pressed={filter === "safe"}
              >
                Safe
              </button>
              <button
                className={filter === "review" ? "active" : ""}
                onClick={() => setFilter("review")}
                aria-pressed={filter === "review"}
              >
                Needs review
              </button>
            </div>
            <label className="search-box">
              <Icon name="search" />
              <span className="sr-only">Search registry issues</span>
              <input
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search keys or problems"
              />
            </label>
            <button className="text-button" onClick={toggleSafeShown}>
              {allShownSafeSelected ? "Unselect safe shown" : "Select safe shown"}
            </button>
          </div>

          {fixResult ? (
            <section className={`backup-result ${fixResult.backup_path ? "backup-ok" : "backup-fail"}`}>
              <Icon name={fixResult.backup_path ? "shield" : "warning"} />
              <div>
                <strong>
                  {fixResult.backup_path
                    ? `${formatCount(fixResult.fixed)} issues fixed. Backup written.`
                    : "Backup failed. Nothing was deleted."}
                </strong>
                {fixResult.backup_path ? (
                  <p>
                    <code>{fixResult.backup_path}</code>
                    <button className="text-button" onClick={() => api.openBackup()}>
                      Open backup folder
                    </button>
                  </p>
                ) : (
                  <p>A .reg backup is mandatory. Fixes were aborted.</p>
                )}
                {fixResult.failed.length > 0 ? (
                  <p className="muted">
                    {formatCount(fixResult.failed.length)} selected issues could not be fixed and
                    remain in the report.
                  </p>
                ) : null}
              </div>
            </section>
          ) : null}

          <div className="registry-groups">
            {groups.map(([scanner, issues]) => (
              <section className="panel registry-group" key={scanner}>
                <div className="registry-group-head">
                  <div>
                    <span className="kicker">Scanner</span>
                    <h2>{scanner}</h2>
                  </div>
                  <span className="panel-stamp">
                    {formatCount(issues.length)} findings ·{" "}
                    {formatCount(issues.filter((issue) => issue.fixable).length)} fixable
                  </span>
                </div>
                <div className="registry-list" role="list">
                  {issues.slice(0, limit).map((issue) => {
                    const checked = selected.has(issue.id);
                    return (
                      <div
                        className={`registry-row ${checked ? "is-checked" : ""}`}
                        key={issue.id}
                        role="listitem"
                      >
                        <label className="check-control">
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={!issue.fixable}
                            onChange={() => toggle(issue.id)}
                            aria-label={`Select registry issue in ${issue.key}`}
                          />
                          <span aria-hidden="true" />
                        </label>
                        <div className="registry-key">
                          <code>{issue.key}</code>
                          {issue.value ? <span>Value: {issue.value}</span> : null}
                          <span className="registry-problem">{issue.problem}</span>
                        </div>
                        <div className="registry-tags">
                          <RiskBadge risk={issue.risk} />
                          <span className={`tag ${issue.fixable ? "" : "tag-muted"}`}>
                            {issue.fixable ? "Fixable" : "Manual only"}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
                {issues.length > limit ? (
                  <button className="btn ghost load-more" onClick={() => setLimit((value) => value + 200)}>
                    Show 200 more findings
                  </button>
                ) : null}
              </section>
            ))}
            {groups.length === 0 ? (
              <section className="panel">
                <p className="muted">
                  {issueCount === 0
                    ? "No registry issues were found. Nothing to review."
                    : "No issues match this filter."}
                </p>
              </section>
            ) : null}
          </div>

          {report.errors.length > 0 ? (
            <details className="panel registry-errors">
              <summary>
                <Icon name="info" />
                {formatCount(report.errors.length)} registry areas could not be read
              </summary>
              <ul>
                {report.errors.slice(0, 50).map((error) => (
                  <li key={error}>{error}</li>
                ))}
              </ul>
            </details>
          ) : null}

          <div className="registry-foot">
            <p>
              Backup guarantee: a written <code>.reg</code> file is required before deletion. The
              report does not treat a failed backup as a fix.
            </p>
            <button className="text-button" onClick={() => api.openBackup()}>
              <Icon name="folder" />
              Open backup folder
            </button>
          </div>
        </>
      ) : null}
    </div>
  );
}
