import { useEffect, useMemo, useState } from "react";
import type { CleanProgress, Finding, ScanReport } from "../types";
import { formatBytes, formatCount, riskLabel } from "../format";
import { api, onCleanProgress } from "../api";
import { ConfirmDialog, Modal, RiskBadge, Icon } from "./ui";
import { useApp } from "../app-context";

const GROUP_ORDER = ["privacy", "space", "advanced"];

function groupName(group: string) {
  if (group === "privacy") return "Privacy";
  if (group === "space") return "Space";
  if (group === "advanced") return "Advanced";
  return "Other";
}

function findingPath(finding: Finding) {
  if (finding.path) return finding.path;
  if (finding.registry) {
    const value = finding.registry.value ? ` › ${finding.registry.value}` : "";
    return `${finding.registry.hive}\\${finding.registry.path}${value}`;
  }
  return finding.detail ?? finding.section_name;
}

export function ReviewDrawer({
  scan,
  initialGroup,
  onClose,
  onClean,
}: {
  scan: ScanReport;
  initialGroup?: string;
  onClose: () => void;
  onClean: (scan: ScanReport, ids: string[]) => Promise<void>;
}) {
  const { settings, saveSettings, notify } = useApp();
  const [activeGroup, setActiveGroup] = useState(initialGroup ?? "all");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(160);
  const [confirming, setConfirming] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [progress, setProgress] = useState<CleanProgress | null>(null);
  const [excluded, setExcluded] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<Set<string>>(() => {
    const initial = scan.findings.filter(
      (finding) =>
        finding.selected &&
        (!initialGroup || finding.health_group === initialGroup),
    );
    return new Set(initial.map((finding) => finding.id));
  });

  useEffect(() => {
    if (!cleaning) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void onCleanProgress((next) => {
      if (!disposed) setProgress(next);
    }).then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [cleaning]);

  const groups = useMemo(() => {
    const present = new Set(scan.findings.map((finding) => finding.health_group));
    return ["all", ...GROUP_ORDER.filter((group) => present.has(group))];
  }, [scan.findings]);

  // Lower-cased search text is built once per scan, not once per keystroke
  // per finding (the filter below runs on every query change).
  const searchIndex = useMemo(
    () =>
      scan.findings.map((finding) => ({
        finding,
        haystack: `${finding.display} ${finding.section_name} ${finding.path ?? ""} ${finding.detail ?? ""}`.toLowerCase(),
      })),
    [scan.findings],
  );

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return searchIndex
      .filter(({ finding, haystack }) => {
        if (activeGroup !== "all" && finding.health_group !== activeGroup) return false;
        if (!needle) return true;
        return haystack.includes(needle);
      })
      .map((entry) => entry.finding)
      .sort((a, b) => b.bytes - a.bytes || b.items - a.items);
  }, [activeGroup, query, searchIndex]);

  const allVisibleSelected = useMemo(
    () => filtered.length > 0 && filtered.every((finding) => selected.has(finding.id)),
    [filtered, selected],
  );

  const selectedStats = useMemo(() => {
    let bytes = 0;
    let items = 0;
    let warning = 0;
    let caution = 0;
    let locked = 0;
    for (const finding of scan.findings) {
      if (!selected.has(finding.id)) continue;
      bytes += finding.bytes;
      items += finding.items;
      if (finding.risk === "warning") warning += 1;
      else if (finding.risk === "caution") caution += 1;
      if (finding.locked) locked += 1;
    }
    return { bytes, items, warning, caution, locked };
  }, [scan.findings, selected]);
  const selectedBytes = selectedStats.bytes;
  const selectedItems = selectedStats.items;
  const warningCount = selectedStats.warning;
  const cautionCount = selectedStats.caution;
  const lockedCount = selectedStats.locked;
  const hasInvalid = selectedStats.warning > 0;

  function toggle(id: string) {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function toggleVisible() {
    setSelected((current) => {
      const relevant = filtered.map((finding) => finding.id);
      const next = new Set(current);
      if (allVisibleSelected) relevant.forEach((id) => next.delete(id));
      else relevant.forEach((id) => next.add(id));
      return next;
    });
  }

  async function exclude(finding: Finding) {
    if (!finding.path) return;
    const next = {
      ...settings,
      excludes: [
        ...settings.excludes,
        {
          kind: finding.kind === "directory" ? "folder" : "file",
          path: finding.path,
          pattern: null,
          recurse: finding.kind === "directory",
          enabled: true,
        },
      ],
    };
    setSelected((current) => {
      const copy = new Set(current);
      copy.delete(finding.id);
      return copy;
    });
    setExcluded((current) => new Set(current).add(finding.id));
    try {
      await saveSettings(next);
      notify("Excluded for future checks. This report no longer selects it.", "success");
    } catch {
      // saveSettings has already reported the error.
    }
  }

  async function confirmClean() {
    setCleaning(true);
    setProgress({
      phase: "restore",
      done: 0,
      total: selected.size,
      bytes: 0,
      current: "Preparing the clean…",
    });
    try {
      await onClean(scan, Array.from(selected));
    } finally {
      setCleaning(false);
      setProgress(null);
      setConfirming(false);
    }
  }

  return (
    <>
      <Modal
        drawer
        wide
        eyebrow={`Reviewed scan · ${formatCount(scan.findings.length)} findings`}
        title={initialGroup && initialGroup !== "all" ? `${groupName(initialGroup)} evidence` : "Review before cleaning"}
        onClose={onClose}
        footer={
          <>
            <div className="review-foot-total">
              <strong>{formatCount(selected.size)} selected</strong>
              <span>
                {selectedBytes > 0 ? formatBytes(selectedBytes) : `${formatCount(selectedItems)} items`}
                {selectedItems > selected.size ? ` · ${formatCount(selectedItems)} items` : ""}
              </span>
            </div>
            <button className="btn ghost" onClick={onClose} disabled={cleaning}>
              Cancel
            </button>
            <button
              className="btn primary"
              onClick={() => setConfirming(true)}
              disabled={selected.size === 0 || cleaning}
            >
              <Icon name="shield" />
              Clean selected
            </button>
          </>
        }
      >
        <div className="review-toolbar">
          <div className="review-filters" role="group" aria-label="Filter evidence by group">
            {groups.map((group) => (
              <button
                key={group}
                className={`filter-chip ${activeGroup === group ? "active" : ""}`}
                onClick={() => setActiveGroup(group)}
                aria-pressed={activeGroup === group}
              >
                {group === "all" ? "All evidence" : groupName(group)}
              </button>
            ))}
          </div>
          <label className="search-box">
            <Icon name="search" />
            <span className="sr-only">Search evidence</span>
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search names or paths"
            />
          </label>
        </div>

        {initialGroup === "advanced" ? (
          <div className="inline-note">
            <Icon name="info" />
            <p>
              Registry issues are not deleted from this review. Fix them in Registry review so
              Clovaya writes a <code>.reg</code> backup first.
            </p>
          </div>
        ) : null}

        <div className="review-subbar">
          <span>
            {formatCount(filtered.length)} {filtered.length === 1 ? "finding" : "findings"} shown
            {activeGroup !== "all" ? ` in ${groupName(activeGroup)}` : ""}
          </span>
          <button className="text-button" onClick={toggleVisible}>
            {allVisibleSelected ? "Select none shown" : "Select all shown"}
          </button>
        </div>

        <div className="review-list">
          {filtered.slice(0, limit).map((finding) => {
            const isSelected = selected.has(finding.id);
            const isExcluded = excluded.has(finding.id);
            const path = findingPath(finding).trim();
            const display = finding.display.trim();
            const showPath =
              path.length > 0 && !path.startsWith(display) && !display.startsWith(path);
            return (
              <div
                key={finding.id}
                className={`review-row ${isSelected ? "is-selected" : ""} ${isExcluded ? "is-excluded" : ""}`}
              >
                <label className="check-control">
                  <input
                    type="checkbox"
                    checked={isSelected}
                    onChange={() => toggle(finding.id)}
                    aria-label={`Select ${finding.display}`}
                  />
                  <span aria-hidden="true" />
                </label>
                <div className="review-copy">
                  <div className="review-title-row">
                    <strong>{finding.display}</strong>
                    <RiskBadge risk={finding.risk} />
                    {finding.locked ? <span className="tag">In use</span> : null}
                    {finding.requires_reboot ? <span className="tag">Restart</span> : null}
                    {isExcluded ? <span className="tag tag-green">Excluded</span> : null}
                  </div>
                  {showPath ? <p className="review-path">{path}</p> : null}
                  <p className="review-meta">
                    {finding.section_name}
                    {finding.detail ? ` · ${finding.detail}` : ""}
                    {finding.safety_note ? ` · Why safe: ${finding.safety_note}` : ""}
                  </p>
                </div>
                <div className="review-amount">
                  {finding.bytes > 0 ? <strong>{formatBytes(finding.bytes)}</strong> : null}
                  <span>
                    {formatCount(finding.items)} {finding.items === 1 ? "item" : "items"}
                  </span>
                </div>
                {finding.path && !isExcluded ? (
                  <button
                    className="text-button review-exclude"
                    onClick={() => exclude(finding)}
                    title="Leave this path alone on future checks"
                  >
                    Exclude
                  </button>
                ) : null}
              </div>
            );
          })}
          {filtered.length === 0 ? (
            <p className="muted review-empty">No evidence matches this filter.</p>
          ) : null}
          {filtered.length > limit ? (
            <button className="btn ghost load-more" onClick={() => setLimit((value) => value + 160)}>
              Show 160 more findings
            </button>
          ) : null}
        </div>

        <div className="review-notes">
          <div>
            <span className="kicker">Consequence</span>
            <p>
              Cleaning removes the selected files and foldered leftovers. It cannot be undone.
              {settings.secure_delete_files
                ? ` File deletes use ${settings.secure_delete === "simple" ? "a simple overwrite" : "a multi-pass overwrite"}.`
                : " Files are deleted without an overwrite pass."}
            </p>
          </div>
          <div>
            <span className="kicker">Scope</span>
            <p>
              {lockedCount > 0
                ? `${formatCount(lockedCount)} selected ${lockedCount === 1 ? "finding has items in use" : "findings have items in use"}. Clovaya will leave locked files in place and list them in the result.`
                : "Nothing is removed until you confirm. Locked files are left in place."}
            </p>
          </div>
        </div>
      </Modal>

      {confirming ? (
        <ConfirmDialog
          title={`Remove ${formatCount(selected.size)} reviewed ${selected.size === 1 ? "finding" : "findings"}?`}
          consequence={`Clovaya will delete ${formatBytes(selectedBytes)} across ${formatCount(selectedItems)} ${selectedItems === 1 ? "item" : "items"}. This cannot be undone.`}
          confirmLabel="Remove reviewed items"
          destructive
          busy={cleaning}
          onCancel={cleaning ? () => { void api.cancelClean(); } : undefined}
          onClose={() => {
            if (cleaning) {
              // Dismissing a busy dialog stops the clean; drop the local busy
              // state so the drawer never stays pinned. The backend rejects a
              // premature re-run with "A clean is already running."
              setCleaning(false);
              setProgress(null);
            }
            setConfirming(false);
          }}
          onConfirm={confirmClean}
          details={
            <div className="confirm-stack">
              {cleaning && progress ? (
                <div className="clean-progress">
                  <div className="clean-progress-head">
                    <span className="kicker">
                      {progress.phase === "restore"
                        ? "Restore point"
                        : "Removing items"}
                    </span>
                    <strong className="clean-progress-count">
                      {progress.phase === "restore"
                        ? "Working…"
                        : `${formatCount(progress.done)} / ${formatCount(progress.total)}`}
                    </strong>
                  </div>
                  {progress.phase === "restore" ? (
                    <div className="line-progress" aria-hidden="true">
                      <span />
                    </div>
                  ) : (
                    <div
                      className="clean-progress-track"
                      role="progressbar"
                      aria-valuemin={0}
                      aria-valuemax={progress.total}
                      aria-valuenow={progress.done}
                      aria-label="Items processed"
                    >
                      <span
                        style={{
                          width: `${
                            progress.total > 0
                              ? Math.min(
                                  100,
                                  Math.round((progress.done / progress.total) * 100),
                                )
                              : 0
                          }%`,
                        }}
                      />
                    </div>
                  )}
                  <p className="clean-progress-label">
                    {progress.current}
                    {progress.bytes > 0
                      ? ` · ${formatBytes(progress.bytes)} removed so far`
                      : ""}
                  </p>
                </div>
              ) : null}
              <div className="confirm-grid">
                <span>Selected findings</span>
                <strong>{formatCount(selected.size)}</strong>
                <span>Reported size</span>
                <strong>{formatBytes(selectedBytes)}</strong>
                <span>Items</span>
                <strong>{formatCount(selectedItems)}</strong>
                <span>Risk</span>
                <strong>
                  {warningCount} warning · {cautionCount} caution
                </strong>
              </div>
              {hasInvalid ? (
                <p className="warning-copy">
                  <Icon name="warning" />
                  This selection includes warning-level findings. Read the review descriptions before
                  confirming.
                </p>
              ) : null}
              <p className="muted">
                {settings.create_restore_point
                  ? "Clovaya will try to create a System Restore point first when any non-safe area is selected. That attempt needs administrator rights."
                  : "The restore-point setting is off, so no restore point will be created."}
              </p>
              <p className="muted">
                A per-item result is written to the Service log. Locked files are skipped and shown
                in the result.
              </p>
            </div>
          }
        />
      ) : null}
    </>
  );
}

export { groupName, riskLabel };
