import { useEffect, useMemo, useState } from "react";
import { api, onSecurityProgress } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { formatCount, formatDate, formatDuration } from "../../format";
import type {
  SecurityActionId,
  SecurityActionResult,
  SecurityFinding,
  SecurityReport,
  SecuritySeverity,
} from "../../types";
import { ToolHeader, ToolNote, SummaryStrip, errorText } from "./shared";

const CATEGORY_LABELS: Record<string, string> = {
  defender: "Microsoft Defender",
  persistence: "Startup and persistence",
  process: "Running processes",
  network: "Network activity",
  traffic: "Traffic redirection",
  file: "Dropped files",
};

const ACTION_LABELS: Record<SecurityActionId, string> = {
  quarantine_file: "Quarantine file",
  remove_autorun: "Remove startup entry",
  remove_scheduled_task: "Delete scheduled task",
  reset_proxy: "Reset proxy settings",
  reset_hosts: "Reset hosts file",
  stop_process: "End process",
  open_defender: "Open Windows Security",
  run_defender_scan: "Run a Defender quick scan",
  investigate: "Investigate manually",
};

const SEVERITY_LABEL: Record<SecuritySeverity, string> = {
  info: "Info",
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

function SeverityBadge({ severity }: { severity: SecuritySeverity }) {
  return (
    <span className={`sev-badge sev-${severity}`}>
      <span aria-hidden="true" />
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

/// Findings that have a real action Clovaya can perform. `Investigate` means
/// there is nothing safe to run automatically, so it stays read-only.
function isActionable(finding: SecurityFinding): boolean {
  return finding.action !== "investigate";
}

/// Groups findings that resolve through the same operation, so a bulk apply
/// opens Windows Security once, resets the proxy once, and ends a process
/// once even when several findings point at it.
function actionKey(finding: SecurityFinding): string {
  const target = finding.target;
  switch (finding.action) {
    case "open_defender":
    case "run_defender_scan":
    case "reset_proxy":
    case "reset_hosts":
      return finding.action;
    case "stop_process":
      return `stop_process:${target.pid ?? finding.pid ?? "unknown"}`;
    case "quarantine_file":
      return `quarantine_file:${(target.path ?? finding.path ?? "").toLowerCase()}`;
    case "remove_autorun":
      return `remove_autorun:${target.hive ?? ""}\\${target.key ?? ""}\\${target.value ?? ""}`.toLowerCase();
    case "remove_scheduled_task":
      return `remove_scheduled_task:${(target.name ?? "").toLowerCase()}`;
    default:
      return `action:${finding.action}:${finding.id}`;
  }
}

interface ActionGroup {
  key: string;
  finding: SecurityFinding;
  count: number;
}

function groupActions(findings: SecurityFinding[]): ActionGroup[] {
  const groups: ActionGroup[] = [];
  const index = new Map<string, number>();
  for (const finding of findings) {
    const key = actionKey(finding);
    const existing = index.get(key);
    if (existing !== undefined) {
      groups[existing].count += 1;
      continue;
    }
    index.set(key, groups.length);
    groups.push({ key, finding, count: 1 });
  }
  return groups;
}

export function SecurityTool() {
  const { notify, confirm, refreshSecurityAlert } = useApp();
  const [report, setReport] = useState<SecurityReport | null>(null);
  const [scanning, setScanning] = useState(false);
  const [phase, setPhase] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [results, setResults] = useState<SecurityActionResult[]>([]);
  const [applying, setApplying] = useState(false);

  useEffect(() => {
    void api
      .securityLast()
      .then((last) => {
        if (last) setReport(last);
      })
      .catch(() => {
        // A missing previous scan is not an error.
      });
  }, []);

  useEffect(() => {
    if (!scanning) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void onSecurityProgress((value) => {
      if (!disposed) setPhase(value);
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [scanning]);

  const grouped = useMemo(() => {
    const map = new Map<string, SecurityFinding[]>();
    for (const finding of report?.findings ?? []) {
      const list = map.get(finding.category) ?? [];
      list.push(finding);
      map.set(finding.category, list);
    }
    return [...map.entries()];
  }, [report]);

  const actionable = useMemo(
    () => (report?.findings ?? []).filter(isActionable),
    [report],
  );

  const selectedActionable = useMemo(
    () => actionable.filter((finding) => selected.has(finding.id)),
    [actionable, selected],
  );

  const allActionableSelected =
    actionable.length > 0 && selectedActionable.length === actionable.length;

  const nonActionableCount = (report?.findings.length ?? 0) - actionable.length;

  const alertCount = (report?.counts.critical ?? 0) + (report?.counts.high ?? 0);

  async function runScan() {
    setScanning(true);
    setPhase("Starting the review");
    setResults([]);
    try {
      const result = await api.securityScan();
      setReport(result);
      setSelected(new Set());
      void refreshSecurityAlert();
      const total = result.findings.length;
      const urgent = result.counts.critical + result.counts.high;
      if (total === 0) {
        notify(
          "The security review finished. No indicators were found in the checks Clovaya ran.",
          "success",
        );
      } else if (urgent > 0) {
        notify(
          `Security review finished: ${formatCount(total)} indicator(s), ${formatCount(urgent)} of them high or critical. Review them before acting.`,
          "error",
        );
      } else {
        notify(
          `Security review finished: ${formatCount(total)} indicator(s) to look at.`,
          "info",
        );
      }
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setScanning(false);
      setPhase("");
    }
  }

  async function performAction(finding: SecurityFinding): Promise<string> {
    const target = finding.target;
    switch (finding.action) {
      case "quarantine_file": {
        if (!target.path) throw new Error("No file path was recorded for this item.");
        const batch = await api.securityQuarantine([target.path]);
        return `Moved into quarantine batch ${batch}. It can be restored from the Quarantine tool.`;
      }
      case "remove_autorun": {
        if (!target.hive || !target.key || !target.value) {
          throw new Error("No registry location was recorded for this item.");
        }
        const backup = await api.securityRemoveAutorun(target.hive, target.key, target.value);
        return `Removed the startup entry. The previous value is saved at ${backup}.`;
      }
      case "remove_scheduled_task": {
        if (!target.name) throw new Error("No task name was recorded for this item.");
        return await api.securityRemoveTask(target.name);
      }
      case "reset_proxy":
        return await api.securityResetProxy();
      case "reset_hosts":
        return await api.securityResetHosts();
      case "stop_process": {
        if (!target.pid) throw new Error("No process id was recorded for this item.");
        return await api.securityStopProcess(target.pid);
      }
      case "open_defender":
        await api.securityOpenDefender();
        return "Windows Security was opened.";
      case "run_defender_scan":
        return await api.securityRunDefenderScan();
      default:
        throw new Error("Clovaya has no automatic action for this item.");
    }
  }

  function actionConfirmation(finding: SecurityFinding) {
    const consequences: Record<string, string> = {
      quarantine_file:
        "The file is moved into Clovaya's quarantine folder, not deleted. You can restore it from the Quarantine tool.",
      remove_autorun:
        "The startup entry is removed from the registry. Clovaya writes the current value to its backup folder first so it can be put back.",
      remove_scheduled_task:
        "The scheduled task is deleted from Windows Task Scheduler. Clovaya does not keep a copy of the task definition.",
      reset_proxy:
        "The proxy settings are turned off and the previous values are written to Clovaya's backup folder first.",
      reset_hosts:
        "The hosts file is replaced with a plain localhost-only file. The previous contents are copied to Clovaya's backup folder first.",
      stop_process:
        "The program is closed straight away. Unsaved work in that program is lost, and it may start again at the next sign-in.",
      open_defender: "Windows Security opens on this PC.",
      run_defender_scan:
        "Microsoft Defender starts its own quick scan. It runs in Windows Security and takes as long as it needs.",
    };
    return {
      title: `${ACTION_LABELS[finding.action]}: ${finding.title}?`,
      consequence:
        consequences[finding.action] ?? "Clovaya will apply the selected action to this item.",
      confirmLabel: ACTION_LABELS[finding.action],
      destructive: ["quarantine_file", "remove_autorun", "remove_scheduled_task", "reset_proxy", "reset_hosts", "stop_process"].includes(
        finding.action,
      ),
      details: (
        <div className="confirm-stack">
          <p>{finding.detail}</p>
          {finding.safety_note ? <p className="muted">{finding.safety_note}</p> : null}
          {finding.location ? (
            <p className="muted">
              Location: <code>{finding.location}</code>
            </p>
          ) : null}
        </div>
      ),
    };
  }

  async function applyOne(finding: SecurityFinding) {
    const spec = actionConfirmation(finding);
    confirm({
      ...spec,
      onConfirm: async () => {
        setApplying(true);
        try {
          const message = await performAction(finding);
          setResults((current) => [
            ...current,
            { finding_id: finding.id, title: finding.title, ok: true, message },
          ]);
          notify(message, "success");
        } catch (error) {
          const message = errorText(error);
          setResults((current) => [
            ...current,
            { finding_id: finding.id, title: finding.title, ok: false, message },
          ]);
          notify(message, "error");
          throw error;
        } finally {
          setApplying(false);
        }
      },
    });
  }

  function applySelected() {
    const chosen = actionable.filter((finding) => selected.has(finding.id));
    if (chosen.length === 0) return;
    const operations = groupActions(chosen);
    confirm({
      title: `Apply actions for ${formatCount(chosen.length)} selected ${
        chosen.length === 1 ? "finding" : "findings"
      }?`,
      consequence:
        "The actions below are applied one after another. Where several findings share one action (for example opening Windows Security), Clovaya performs that action once. Anything that fails is reported and left in place. Clovaya does not touch anything you did not tick.",
      confirmLabel: `Apply ${formatCount(operations.length)} action${
        operations.length === 1 ? "" : "s"
      }`,
      destructive: chosen.some(
        (finding) =>
          finding.action !== "open_defender" &&
          finding.action !== "run_defender_scan",
      ),
      details: (
        <div className="confirm-stack">
          <ul className="path-list">
            {operations.map(({ key, finding, count }) => (
              <li key={key} className="path-cell">
                <strong>{ACTION_LABELS[finding.action]}</strong> —{" "}
                {count > 1
                  ? `${formatCount(count)} selected findings share this action`
                  : finding.title}
                {count === 1 && finding.location ? (
                  <>
                    <br />
                    <code>{finding.location}</code>
                  </>
                ) : null}
              </li>
            ))}
          </ul>
          <p className="muted">
            Files go to quarantine, registry values and proxy settings are backed up first, and
            processes are closed. Defender findings open Windows Security for review; Clovaya does
            not remove threats itself. Run the scan again afterwards to see what is left.
          </p>
        </div>
      ),
      onConfirm: async () => {
        setApplying(true);
        const collected: SecurityActionResult[] = [];
        try {
          for (const { finding, count } of operations) {
            try {
              const message = await performAction(finding);
              collected.push({
                finding_id: finding.id,
                title:
                  count > 1
                    ? `${finding.title} (+${formatCount(count - 1)} related)`
                    : finding.title,
                ok: true,
                message,
              });
            } catch (error) {
              collected.push({
                finding_id: finding.id,
                title:
                  count > 1
                    ? `${finding.title} (+${formatCount(count - 1)} related)`
                    : finding.title,
                ok: false,
                message: errorText(error),
              });
            }
          }
          setResults((current) => [...current, ...collected]);
          setSelected(new Set());
          void refreshSecurityAlert();
          const failed = collected.filter((item) => !item.ok).length;
          notify(
            failed === 0
              ? `Applied ${formatCount(collected.length)} action(s) covering ${formatCount(chosen.length)} selected finding(s). Run the scan again to confirm the result.`
              : `Applied ${formatCount(collected.length - failed)} of ${formatCount(collected.length)} action(s) covering ${formatCount(chosen.length)} selected finding(s). ${formatCount(failed)} failed and are listed below.`,
            failed === 0 ? "success" : "info",
          );
        } finally {
          setApplying(false);
        }
      },
    });
  }

  function clearSavedReview() {
    confirm({
      title: "Clear the saved review?",
      consequence:
        "The saved review result is deleted from this PC and the sidebar alert goes away. Nothing on the machine itself is changed.",
      confirmLabel: "Clear the record",
      onConfirm: async () => {
        await api.securityClearLast();
        setReport(null);
        setSelected(new Set());
        setResults([]);
        await refreshSecurityAlert();
        notify("The saved review was cleared.", "success");
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="Security review."
        lede="Read-only checks for startup persistence, unusual running programs, network activity and traffic redirection. Clovaya reports what it can see and lets you act on the items it can undo safely."
        actions={
          <>
            <button className="btn primary" onClick={runScan} disabled={scanning || applying}>
              {scanning ? <span className="spinner" aria-hidden="true" /> : <Icon name="shield" />}
              {scanning ? "Reviewing…" : "Run security review"}
            </button>
            <button
              className="btn ghost"
              onClick={() => {
                void api.securityOpenDefender().catch((error) => notify(errorText(error), "error"));
              }}
            >
              <Icon name="external" /> Open Windows Security
            </button>
          </>
        }
      />

      {scanning ? (
        <section className="scan-progress" aria-live="polite">
          <div className="scan-progress-head">
            <span className="kicker">{phase || "Reading this PC"}</span>
            <span className="scan-pulse" aria-hidden="true" />
          </div>
          <p>
            Clovaya reads registry keys, running programs, open connections and system settings.
            Nothing is changed by the review.
          </p>
        </section>
      ) : null}

      {report && alertCount > 0 ? (
        <div className="warning-panel" role="alert">
          <Icon name="warning" size={22} />
          <div>
            <h2>
              {report.counts.critical > 0
                ? `${formatCount(report.counts.critical)} critical indicator(s) need attention`
                : `${formatCount(report.counts.high)} high-severity indicator(s) need attention`}
            </h2>
            <p>
              Read each one before you act. An indicator is a sign worth checking, not proof of
              malware, and some of them are ordinary software behaving unusually. Nothing has been
              changed.
            </p>
          </div>
        </div>
      ) : null}

      {report ? (
        <>
          <SummaryStrip
            items={[
              { label: "Critical", value: formatCount(report.counts.critical) },
              { label: "High", value: formatCount(report.counts.high) },
              { label: "Medium", value: formatCount(report.counts.medium) },
              {
                label: "Defender real-time",
                value: report.defender.available
                  ? report.defender.realtime_enabled
                    ? "On"
                    : "Off"
                  : "Not reported",
                detail: report.defender.available ? report.defender.note : "Status not reported",
              },
            ]}
          />

          <section className="panel">
            <div className="panel-head">
              <div>
                <span className="kicker">Findings</span>
                <h2>
                  {formatCount(report.findings.length)} indicator
                  {report.findings.length === 1 ? "" : "s"}
                </h2>
              </div>
              <div className="row-actions">
                {actionable.length > 0 ? (
                  <>
                    <button
                      className="text-button"
                      onClick={() =>
                        setSelected(
                          allActionableSelected
                            ? new Set()
                            : new Set(actionable.map((finding) => finding.id)),
                        )
                      }
                      disabled={scanning || applying}
                      title="Selects every finding that has an action Clovaya can apply"
                    >
                      {allActionableSelected
                        ? "Select none"
                        : `Select all actionable (${formatCount(actionable.length)})`}
                    </button>
                    <button
                      className="btn danger"
                      onClick={applySelected}
                      disabled={selectedActionable.length === 0 || applying || scanning}
                    >
                      {applying ? (
                        <span className="spinner" aria-hidden="true" />
                      ) : (
                        <Icon name="warning" />
                      )}
                      Apply {formatCount(selectedActionable.length)} selected
                    </button>
                  </>
                ) : null}
                <button
                  className="text-button"
                  onClick={clearSavedReview}
                  disabled={scanning || applying}
                >
                  Clear saved review
                </button>
              </div>
            </div>

            {nonActionableCount > 0 && report.findings.length > 0 ? (
              <p className="muted">
                {formatCount(nonActionableCount)} finding
                {nonActionableCount === 1 ? " has" : "s have"} no automatic action and cannot be
                selected. Every other finding can be selected and applied together.
              </p>
            ) : null}

            {report.findings.length === 0 ? (
              <p className="tool-note">
                The checks Clovaya ran did not find anything unusual. This is not a clean bill of
                health: read the list of checks below to see what was and was not looked at.
              </p>
            ) : (
              <div className="security-list">
                {grouped.map(([category, findings]) => (
                  <section key={category} className="security-group">
                    <h3 className="title">
                      {CATEGORY_LABELS[category] ?? category}
                      <span className="tag" style={{ marginLeft: 8 }}>
                        {formatCount(findings.length)}
                      </span>
                    </h3>
                    {findings.map((finding) => (
                      <article
                        className={`security-item ${finding.severity === "critical" ? "is-critical" : ""} ${
                          finding.severity === "high" ? "is-high" : ""
                        }`}
                        key={finding.id}
                      >
                        <div className="security-item-head">
                          <div>
                            <span className="security-item-title">{finding.title}</span>
                          </div>
                          <SeverityBadge severity={finding.severity} />
                        </div>
                        <p className="security-item-detail">{finding.detail}</p>
                        <div className="security-meta">
                          <span>Confidence: {finding.confidence}</span>
                          {finding.location ? <span>Where: {finding.location}</span> : null}
                          {finding.remote ? <span>Remote: {finding.remote}</span> : null}
                          {finding.pid ? <span>PID {finding.pid}</span> : null}
                          {finding.path ? (
                            <span>
                              Path: <code>{finding.path}</code>
                            </span>
                          ) : null}
                        </div>
                        {finding.command ? (
                          <div className="security-meta">
                            <span>
                              Command: <code>{finding.command}</code>
                            </span>
                          </div>
                        ) : null}
                        <div className="security-item-foot">
                          <label className="inline-check">
                            <input
                              type="checkbox"
                              checked={selected.has(finding.id)}
                              disabled={!isActionable(finding) || applying || scanning}
                              onChange={() =>
                                setSelected((current) => {
                                  const next = new Set(current);
                                  if (next.has(finding.id)) next.delete(finding.id);
                                  else next.add(finding.id);
                                  return next;
                                })
                              }
                              aria-label={`Select ${finding.title} for the selected actions`}
                            />
                            <span>
                              {finding.action === "investigate"
                                ? "No automatic action — review this yourself"
                                : "Include in the selected actions"}
                            </span>
                          </label>
                          <div className="row-actions">
                            {finding.path ? (
                              <button
                                className="text-button"
                                onClick={() => {
                                  void api.revealPath(finding.path as string).catch((error) =>
                                    notify(errorText(error), "error"),
                                  );
                                }}
                              >
                                Show location
                              </button>
                            ) : null}
                            {finding.action !== "investigate" ? (
                              <button
                                className="btn small"
                                onClick={() => applyOne(finding)}
                                disabled={applying}
                              >
                                {ACTION_LABELS[finding.action]}
                              </button>
                            ) : null}
                          </div>
                        </div>
                        {finding.safety_note ? (
                          <p className="muted">{finding.safety_note}</p>
                        ) : null}
                      </article>
                    ))}
                  </section>
                ))}
              </div>
            )}
          </section>

          {results.length > 0 ? (
            <section className="panel">
              <h3 className="title">What Clovaya just did</h3>
              <ul className="security-results">
                {results.map((result) => (
                  <li key={`${result.finding_id}-${result.message}`} className={result.ok ? "is-ok" : "is-failed"}>
                    <Icon name={result.ok ? "check" : "warning"} size={14} />
                    <span>
                      <strong>{result.title}</strong> — {result.message}
                    </span>
                  </li>
                ))}
              </ul>
              <button className="btn ghost" onClick={runScan} disabled={scanning}>
                Run the review again to confirm
              </button>
            </section>
          ) : null}

          <section className="panel">
            <div className="panel-head compact">
              <span className="kicker">Microsoft Defender</span>
              <span className="panel-stamp">Windows’ own antivirus</span>
            </div>
            {report.defender.available ? (
              <>
                <div className="security-meta">
                  <span>Antivirus: {report.defender.antivirus_enabled ? "on" : "off"}</span>
                  <span>
                    Real-time protection: {report.defender.realtime_enabled ? "on" : "off"}
                  </span>
                  <span>Tamper protection: {report.defender.tamper_protected ? "on" : "off"}</span>
                  {report.defender.quick_scan_age_days !== null ? (
                    <span>Quick scan age: {formatCount(report.defender.quick_scan_age_days)} day(s)</span>
                  ) : null}
                  {report.defender.full_scan_age_days !== null ? (
                    <span>Full scan age: {formatCount(report.defender.full_scan_age_days)} day(s)</span>
                  ) : null}
                </div>
                {report.defender.detections.length > 0 ? (
                  <ul className="path-list">
                    {report.defender.detections.map((detection) => (
                      <li key={`${detection.threat}-${detection.detected}`} className="path-cell">
                        <strong>{detection.threat}</strong> · {detection.detected || "date not reported"}
                        {detection.resources ? ` · ${detection.resources}` : ""}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </>
            ) : (
              <p className="tool-note">{report.defender.note}</p>
            )}
            <div className="tool-actions">
              <button
                className="btn ghost"
                onClick={() => {
                  void api.securityOpenDefender().catch((error) => notify(errorText(error), "error"));
                }}
              >
                <Icon name="external" /> Open Windows Security
              </button>
              <button
                className="btn secondary"
                onClick={() =>
                  confirm({
                    title: "Run a Microsoft Defender quick scan?",
                    consequence:
                      "Microsoft's own antivirus scans this PC. It runs in Windows Security, not inside Clovaya, and it takes as long as it needs.",
                    confirmLabel: "Start the scan",
                    onConfirm: async () => {
                      try {
                        const message = await api.securityRunDefenderScan();
                        notify(message, "success");
                      } catch (error) {
                        notify(errorText(error), "error");
                        throw error;
                      }
                    },
                  })
                }
              >
                <Icon name="shield" /> Run a Defender quick scan
              </button>
            </div>
          </section>

          <section className="panel">
            <div className="panel-head compact">
              <span className="kicker">Scope of this review</span>
              <span className="panel-stamp">
                Finished {formatDate(report.finished)} · {formatDuration(report.duration_ms)}
              </span>
            </div>
            <ul className="security-checks">
              {report.checks.map((check) => (
                <li key={check.name}>
                  <strong>{check.name}</strong>
                  <span>
                    {check.status} — {check.detail}
                  </span>
                </li>
              ))}
            </ul>
            {report.errors.length > 0 ? (
              <div className="tool-note danger">{report.errors.join(" ")}</div>
            ) : null}
            <ToolNote tone="warning" icon="warning">
              <strong>What this review does not do.</strong>
              <ul>
                {report.not_checked.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </ToolNote>
          </section>
        </>
      ) : (
        <section className="panel">
          <p className="tool-note">
            No review has been run yet. The review only reads this PC: registry startup entries,
            running programs, open network connections, proxy and hosts settings, and Microsoft
            Defender’s own status. Nothing is changed until you confirm an action.
          </p>
        </section>
      )}
    </div>
  );
}
