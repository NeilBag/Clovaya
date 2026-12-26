import { useState } from "react";
import { api } from "../api";
import { useApp } from "../app-context";
import { Cutaway } from "../components/Cutaway";
import { Dot, EmptyState, Icon } from "../components/ui";
import {
  formatBytes,
  formatCount,
  formatDate,
  formatDuration,
  formatShortDate,
} from "../format";

function errorText(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

export function HealthView() {
  const {
    bootstrap,
    health,
    lastClean,
    settings,
    busy,
    setBusy,
    setHealth,
    setLastClean,
    notify,
    openReview,
    isAdmin,
    navigate,
  } = useApp();
  const [startingAdmin, setStartingAdmin] = useState(false);
  const scanning = busy === "health-scan";
  const current = health?.summary.report ?? bootstrap.last_scan;
  const selectedBytes = health?.summary.selected_bytes ?? 0;
  const selectedItems = health?.summary.selected_items ?? 0;
  const isClear = Boolean(health && selectedItems === 0);
  const showLastClean = Boolean(lastClean) && !health && !scanning;

  async function runCheck() {
    if (busy) return;
    setBusy("health-scan");
    try {
      const payload = await api.scanHealth();
      setHealth(payload);
      setLastClean(null);
      notify(
        payload.summary.report.cancelled
          ? "The check was stopped. Partial evidence is available."
          : "Read-only check complete. Review the evidence before cleaning.",
        payload.summary.report.cancelled ? "info" : "success",
      );
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setBusy(null);
    }
  }

  async function cancel() {
    try {
      await api.cancelScan();
      notify("Stopping the check after the current rule.", "info");
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  async function restartAsAdmin() {
    setStartingAdmin(true);
    try {
      await api.restartAsAdmin();
    } catch (error) {
      notify(errorText(error), "error");
      setStartingAdmin(false);
    }
  }

  const headline = "System check";

  const lede = showLastClean
    ? "Clovaya has a per-item result for the clean you just confirmed. Anything locked or skipped stays listed."
    : health
      ? isClear
        ? "The last check found no selected items in the categories Clovaya can read. Nothing was removed."
        : `${formatCount(selectedItems)} ${selectedItems === 1 ? "item" : "items"} across ${formatCount(health.summary.report.sections.length)} ${health.summary.report.sections.length === 1 ? "area" : "areas"} ${selectedItems === 1 ? "is" : "are"} ready for review; ${selectedItems === 1 ? "it totals" : "they total"} ${formatBytes(selectedBytes)}. Nothing has been removed from your PC.`
      : "Clovaya reads known Windows, browser and application locations. It removes nothing until you review and confirm.";

  const scanLabel = health
    ? isClear
      ? "Check again"
      : `Review ${formatCount(selectedItems)} ${selectedItems === 1 ? "item" : "items"}`
    : "Run system check";

  function primaryAction() {
    if (scanning) {
      return (
        <button className="btn primary" disabled>
          <span className="spinner" aria-hidden="true" />
          Reading locations…
        </button>
      );
    }
    if (health && !isClear) {
      return (
        <button className="btn primary" onClick={() => openReview(health.summary.report)}>
          <Icon name="eye" />
          {scanLabel}
        </button>
      );
    }
    if (health && isClear && bootstrap.last_scan) {
      return (
        <button className="btn primary" onClick={() => openReview(health.summary.report)}>
          <Icon name="eye" />
          Review evidence
        </button>
      );
    }
    return (
      <button className="btn primary" onClick={runCheck} disabled={Boolean(busy)}>
        <Icon name="health" />
        {scanLabel}
      </button>
    );
  }

  return (
    <div className="health-view">
      <section className="page-head">
        <div className="page-head-copy">
          <h1>{headline}</h1>
          <p className="lede">{lede}</p>
          <div className="condition-row">
            {health ? (
              <span className={`condition ${isClear ? "condition-clear" : "condition-review"}`}>
                <span aria-hidden="true" />
                {isClear ? "Clear" : "Needs review"}
              </span>
            ) : showLastClean ? (
              <span className="condition condition-clear">
                <span aria-hidden="true" />
                Clean complete
              </span>
            ) : (
              <span className="condition condition-idle">
                <span aria-hidden="true" />
                Not measured
              </span>
            )}
            <span className="meta-line">
              Engine {bootstrap.system?.app_version ?? "1.0.0"} · Rule revision{" "}
              {bootstrap.rules.revision}
            </span>
          </div>
        </div>
        <div className="head-actions">
          {primaryAction()}
          {health && !isClear ? (
            <button className="btn secondary" onClick={runCheck} disabled={Boolean(busy)}>
              <Icon name="refresh" />
              Check again
            </button>
          ) : null}
          {health && isClear ? (
            <button className="btn secondary" onClick={runCheck} disabled={Boolean(busy)}>
              <Icon name="refresh" />
              Check again
            </button>
          ) : null}
          {scanning ? (
            <button className="btn ghost" onClick={cancel}>
              Cancel
            </button>
          ) : null}
          {!isAdmin ? (
            <button
              className="text-button admin-link"
              onClick={restartAsAdmin}
              disabled={startingAdmin}
            >
              <Icon name="shield" />
              {startingAdmin ? "Restarting…" : "Review as administrator"}
            </button>
          ) : null}
        </div>
      </section>

      {scanning ? (
        <section className="scan-progress" aria-live="polite">
          <div className="scan-progress-head">
            <span className="kicker">Read-only check in progress</span>
            <span className="scan-pulse" aria-hidden="true" />
          </div>
          <p>
            Clovaya is reading rule by rule. No file is changed. You can cancel at any time and
            review the partial evidence.
          </p>
          <div className="line-progress" aria-hidden="true">
            <span />
          </div>
          <div className="scan-facts">
            <span>{bootstrap.rules.section_count} rule sections</span>
            <span>Local only</span>
            <span>Cancel-safe</span>
          </div>
        </section>
      ) : null}

      {showLastClean && lastClean ? (
        <CleanResultPanel
          result={lastClean}
          onScan={runCheck}
          onLog={() => navigate("log")}
        />
      ) : null}

      {!showLastClean ? (
        <div className="health-grid">
          <div className="instrument-column">
          <section className="panel cutaway-panel">
            <div className="panel-head">
              <div>
                <h2>The service instrument</h2>
              </div>
              <span className="panel-stamp">Read-only cutaway · not to scale</span>
            </div>
            <Cutaway
              health={health}
              system={bootstrap.system}
              onSelect={(group) => {
                if (!health) {
                  notify("Run a read-only check first, then the cutaway ports open evidence.", "info");
                  return;
                }
                openReview(health.summary.report, { group });
              }}
            />
            {!health && bootstrap.last_scan ? (
              <div className="previous-scan">
                <div>
                  <span className="kicker">Loaded from the last session</span>
                  <p>
                    {formatBytes(bootstrap.last_scan.selected_bytes)} across{" "}
                    {formatCount(bootstrap.last_scan.selected_items)}{" "}
                    {bootstrap.last_scan.selected_items === 1 ? "item" : "items"}, scanned{" "}
                    {formatDate(bootstrap.last_scan.started)}.
                  </p>
                </div>
                <button
                  className="btn ghost"
                  onClick={() => openReview(bootstrap.last_scan!)}
                >
                  Review previous evidence
                </button>
              </div>
            ) : null}
          </section>

            <section className="service-note">
              <span className="kicker">Service note</span>
              <p>
                This is an analysis. Nothing has been removed. Review opens the evidence before any
                delete control becomes available.
              </p>
              <span className="service-note-stamp">
                Rule revision {bootstrap.rules.revision} · {bootstrap.rules.section_count} sections
              </span>
            </section>
          </div>

          <aside className="provenance-column">
            <section className="panel provenance">
              <div className="panel-head compact">
                <span className="kicker">Provenance</span>
                <span className="panel-stamp">Every figure has a source</span>
              </div>
              {health && current ? (
                <dl className="provenance-list">
                  <div>
                    <dt>Items found</dt>
                    <dd>{formatCount(current.total_items)}</dd>
                  </div>
                  <div>
                    <dt>Findings</dt>
                    <dd>{formatCount(current.findings.length)}</dd>
                  </div>
                  <div>
                    <dt>Rules evaluated</dt>
                    <dd>
                      {formatCount(current.sections.length)} /{" "}
                      {formatCount(bootstrap.rules.section_count)}
                    </dd>
                  </div>
                  <div>
                    <dt>Read time</dt>
                    <dd>{formatDuration(current.duration_ms)}</dd>
                  </div>
                  <div>
                    <dt>Started</dt>
                    <dd>{formatDate(current.started)}</dd>
                  </div>
                  <div>
                    <dt>Excluded paths</dt>
                    <dd>{formatCount(settings.excludes.filter((rule) => rule.enabled).length)}</dd>
                  </div>
                </dl>
              ) : (
                <p className="muted provenance-empty">
                  The instrument has no reading yet. A read-only check fills this column with scan
                  duration, rule coverage, exclusions and evidence counts.
                </p>
              )}
            </section>

            <section className="panel safety-panel">
              <div className="panel-head compact">
                <span className="kicker">Safety interlock</span>
                <Dot tone={isAdmin ? "green" : "orange"} label={isAdmin ? "Administrator" : "Standard user"} />
              </div>
              <ul className="safety-list">
                <li>
                  <Icon name="shield" />
                  <div>
                    <strong>Restore point</strong>
                    <span>
                      {settings.create_restore_point
                        ? "On before advanced cleaning. Needs administrator rights."
                        : "Off. No restore point is created."}
                    </span>
                  </div>
                </li>
                <li>
                  <Icon name="registry" />
                  <div>
                    <strong>Registry backup</strong>
                    <span>A .reg file is written before any registry fix. No backup, no deletion.</span>
                  </div>
                </li>
                <li>
                  <Icon name="pause" />
                  <div>
                    <strong>Locked files</strong>
                    <span>Left in place and listed in the result. Clovaya never forces a handle.</span>
                  </div>
                </li>
              </ul>
              {health?.running_apps.length ? (
                <div className="running-warning">
                  <Icon name="warning" />
                  <p>
                    <strong>Running now: {health.running_apps.join(", ")}.</strong> Open browser
                    caches may be skipped. Clovaya will not close them for you.
                  </p>
                </div>
              ) : null}
              {!isAdmin ? (
                <div className="elevate-note">
                  <Icon name="shield" />
                  <p>
                    Standard user. Some machine-wide locations and restores need an administrator.
                    <button className="text-button" onClick={restartAsAdmin} disabled={startingAdmin}>
                      Restart elevated
                    </button>
                  </p>
                </div>
              ) : null}
            </section>

            {health?.notices.length ? (
              <section className="panel notices">
                <span className="kicker">Notes from this read</span>
                <ul>
                  {health.notices.map((notice) => (
                    <li key={notice}>{notice}</li>
                  ))}
                </ul>
              </section>
            ) : null}
          </aside>
        </div>
      ) : null}

      {!health && !showLastClean && !scanning ? (
        <section className="first-run-details">
          <div>
            <span className="kicker">What the check reads</span>
            <p>
              Windows temporary files, browser caches, application leftovers and a read-only
              registry survey. It does not upload file names, paths or contents.
            </p>
          </div>
          <div>
            <span className="kicker">What happens next</span>
            <p>
              You receive a review with paths, byte counts, risk labels and locked-item state. You
              choose what is removed.
            </p>
          </div>
          <div>
            <span className="kicker">What is never automatic</span>
            <p>
              No background deletion, no browser shutdown, no registry fix without a .reg backup, no
              silent scheduled clean.
            </p>
          </div>
        </section>
      ) : null}
    </div>
  );
}

function CleanResultPanel({
  result,
  onScan,
  onLog,
}: {
  result: NonNullable<ReturnType<typeof useApp>["lastClean"]>;
  onScan: () => void;
  onLog: () => void;
}) {
  const report = result.report;
  return (
    <section className="panel clean-result">
      <div className="clean-result-head">
        <div className="result-mark" aria-hidden="true">
          <Icon name="check" size={28} />
        </div>
        <div>
          <h2>
            {formatBytes(report.removed_bytes)} removed across{" "}
            {formatCount(report.removed_items)} {report.removed_items === 1 ? "item" : "items"}.
          </h2>
          <p className="result-meta">Service complete · {formatDate(report.finished)}</p>
          <p className="lede">
            {report.failed.length > 0
              ? `${formatCount(report.failed.length)} ${report.failed.length === 1 ? "item could not be removed and was" : "items could not be removed and were"} left in place.`
              : "Every selected item reported a result. No locked file was forced."}
          </p>
        </div>
      </div>

      {result.notices.length > 0 ? (
        <div className="result-notices">
          {result.notices.map((notice) => (
            <p key={notice}>
              <Icon name="info" />
              {notice}
            </p>
          ))}
        </div>
      ) : null}

      <div className="result-grid">
        <div>
          <span className="kicker">Reported size</span>
          <strong>{formatBytes(report.removed_bytes, true)}</strong>
        </div>
        <div>
          <span className="kicker">Items</span>
          <strong>{formatCount(report.removed_items)}</strong>
        </div>
        <div>
          <span className="kicker">Skipped or failed</span>
          <strong>{formatCount(report.failed.length)}</strong>
        </div>
        <div>
          <span className="kicker">Read time</span>
          <strong>{formatDuration(report.duration_ms)}</strong>
        </div>
      </div>

      {report.results.length > 0 ? (
        <div className="result-table" role="table" aria-label="Per-item clean result">
          <div className="result-row result-head" role="row">
            <span>Area</span>
            <span>Status</span>
            <span>Size</span>
          </div>
          {report.results.slice(0, 10).map((item) => (
            <div className="result-row" role="row" key={item.finding_id}>
              <span>{item.display}</span>
              <span>{item.status}</span>
              <span>{item.bytes > 0 ? formatBytes(item.bytes) : "—"}</span>
            </div>
          ))}
        </div>
      ) : null}

      {report.failed.length > 0 ? (
        <div className="failed-list">
          <span className="kicker">Left in place</span>
          <ul>
            {report.failed.slice(0, 12).map((failure) => (
              <li key={`${failure.finding_id}-${failure.message}`}>
                <strong>{failure.display}</strong>
                <span>{failure.message}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <div className="result-actions">
        <button className="btn primary" onClick={onScan}>
          <Icon name="refresh" />
          Run another check
        </button>
        <button className="btn ghost" onClick={onLog}>
          Read the service log
        </button>
      </div>
    </section>
  );
}
