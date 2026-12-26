import { useMemo, useState } from "react";
import { api } from "../api";
import { useApp } from "../app-context";
import { Icon, RiskBadge } from "../components/ui";
import {
  formatBytes,
  formatCount,
  formatDuration,
  formatShortDate,
  riskLabel,
} from "../format";

const CATEGORY_ORDER = [
  "Windows",
  "Applications",
  "Browsers",
  "Internet",
  "Multimedia",
  "Utilities",
  "Security",
  "Other",
];

function categoryRank(category: string) {
  const index = CATEGORY_ORDER.findIndex(
    (item) => item.toLowerCase() === category.toLowerCase(),
  );
  return index === -1 ? CATEGORY_ORDER.length : index;
}

function errorText(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

export function CustomCleanView() {
  const {
    bootstrap,
    settings,
    customScan,
    setCustomScan,
    setHealth,
    busy,
    setBusy,
    saveSettings,
    notify,
    openReview,
  } = useApp();
  const defaults = useMemo(
    () =>
      bootstrap.rules.sections
        .filter((section) => section.default_selected)
        .map((section) => section.key),
    [bootstrap.rules.sections],
  );
  const [selected, setSelected] = useState<Set<string>>(
    () =>
      new Set(
        settings.selected_sections.length > 0
          ? settings.selected_sections
          : defaults,
      ),
  );
  const [activeCategory, setActiveCategory] = useState("all");
  const [query, setQuery] = useState("");
  const [editing, setEditing] = useState(!customScan);
  const scanning = busy === "custom-scan";
  const report = customScan;

  const categories = useMemo(() => {
    const map = new Map<string, { total: number; selected: number; risk: string }>();
    for (const section of bootstrap.rules.sections) {
      const current = map.get(section.category) ?? {
        total: 0,
        selected: 0,
        risk: "safe",
      };
      current.total += 1;
      if (selected.has(section.key)) current.selected += 1;
      if (section.risk === "warning") current.risk = "warning";
      else if (section.risk === "caution" && current.risk !== "warning") {
        current.risk = "caution";
      }
      map.set(section.category, current);
    }
    return Array.from(map.entries()).sort(([a], [b]) => {
      const rank = categoryRank(a) - categoryRank(b);
      return rank !== 0 ? rank : a.localeCompare(b);
    });
  }, [bootstrap.rules.sections, selected]);

  const visibleSections = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return bootstrap.rules.sections
      .filter(
        (section) =>
          activeCategory === "all" || section.category === activeCategory,
      )
      .filter(
        (section) =>
          !needle ||
          `${section.name} ${section.category} ${section.description ?? ""}`
            .toLowerCase()
            .includes(needle),
      )
      .sort((a, b) => {
        const rank = categoryRank(a.category) - categoryRank(b.category);
        return rank !== 0 ? rank : a.name.localeCompare(b.name);
      });
  }, [activeCategory, bootstrap.rules.sections, query]);

  const selectedSections = bootstrap.rules.sections.filter((section) =>
    selected.has(section.key),
  );
  const selectedRisk = selectedSections.some((section) => section.risk === "warning")
    ? "warning"
    : selectedSections.some((section) => section.risk === "caution")
      ? "caution"
      : "safe";

  function toggle(key: string) {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  function selectRecommended() {
    setSelected(new Set(defaults));
  }

  function selectAll() {
    setSelected(new Set(bootstrap.rules.sections.map((section) => section.key)));
  }

  function selectSafe() {
    setSelected(
      new Set(
        bootstrap.rules.sections
          .filter((section) => section.risk === "safe")
          .map((section) => section.key),
      ),
    );
  }

  async function analyze() {
    if (selected.size === 0) {
      notify("Select at least one category to analyze.", "error");
      return;
    }
    setBusy("custom-scan");
    try {
      try {
        await saveSettings({
          ...settings,
          selected_sections: Array.from(selected),
        });
      } catch {
        // The analysis can still run; saving the chosen sections is best-effort here.
      }
      const result = await api.scanCustom(Array.from(selected));
      setCustomScan(result);
      setHealth(null);
      setEditing(false);
      notify(
        result.cancelled
          ? "The custom analysis was stopped. Partial evidence is available."
          : "Custom analysis complete. Review the evidence before cleaning.",
        result.cancelled ? "info" : "success",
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
      notify("Stopping the custom analysis after the current rule.", "info");
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  return (
    <div>
      <section className="page-head compact-head">
        <div className="page-head-copy">
          <h1>Choose exactly what Clovaya reads.</h1>
          <p className="lede">
            Built-in sections follow safe defaults. Add caution or warning sections only when you
            have read what they touch. Nothing is removed during analysis.
          </p>
        </div>
        <div className="head-actions">
          {editing ? (
            <button className="btn primary" onClick={analyze} disabled={scanning || Boolean(busy)}>
              {scanning ? <span className="spinner" aria-hidden="true" /> : <Icon name="search" />}
              {scanning ? "Analyzing…" : `Analyze ${formatCount(selected.size)} categories`}
            </button>
          ) : (
            <button
              className="btn primary"
              onClick={() => report && openReview(report)}
              disabled={!report || report.selected_items === 0}
            >
              <Icon name="eye" />
              Review {report ? formatCount(report.selected_items) : 0}{" "}
              {report?.selected_items === 1 ? "item" : "items"}
            </button>
          )}
          {scanning ? (
            <button className="btn ghost" onClick={cancel}>
              Cancel
            </button>
          ) : (
            <button className="btn secondary" onClick={() => setEditing((value) => !value)}>
              {editing ? "Read the last result" : "Adjust categories"}
            </button>
          )}
        </div>
      </section>

      {scanning ? (
        <section className="scan-progress" aria-live="polite">
          <div className="scan-progress-head">
            <span className="kicker">Custom analysis in progress</span>
            <span className="scan-pulse" aria-hidden="true" />
          </div>
          <p>
            Reading {formatCount(selected.size)} selected sections. No file is changed. Cancel keeps
            the partial evidence.
          </p>
          <div className="line-progress" aria-hidden="true">
            <span />
          </div>
        </section>
      ) : null}

      {!editing && report ? (
        <ScanResult
          report={report}
          onReview={() => openReview(report)}
          onEdit={() => setEditing(true)}
          onAnalyze={analyze}
          busy={Boolean(busy)}
        />
      ) : (
        <>
          <div className="custom-toolbar">
            <div className="custom-summary">
              <span className="kicker">Selection</span>
              <strong>
                {formatCount(selected.size)} of {formatCount(bootstrap.rules.section_count)}{" "}
                categories
              </strong>
              <RiskBadge risk={selectedRisk} />
            </div>
            <div className="custom-actions">
              <button className="text-button" onClick={selectRecommended}>
                Recommended
              </button>
              <button className="text-button" onClick={selectSafe}>
                All safe
              </button>
              <button className="text-button" onClick={selectAll}>
                All
              </button>
              <button className="text-button" onClick={() => setSelected(new Set())}>
                None
              </button>
            </div>
          </div>

          <div className="custom-layout">
            <aside className="category-rail" aria-label="Clean categories">
              <button
                className={`category-button ${activeCategory === "all" ? "active" : ""}`}
                onClick={() => setActiveCategory("all")}
                aria-pressed={activeCategory === "all"}
              >
                <span>
                  <strong>All categories</strong>
                  <small>{formatCount(bootstrap.rules.section_count)} sections</small>
                </span>
                <span className="category-count">
                  {formatCount(selected.size)}
                </span>
              </button>
              {categories.map(([category, data]) => (
                <button
                  key={category}
                  className={`category-button ${activeCategory === category ? "active" : ""}`}
                  onClick={() => setActiveCategory(category)}
                  aria-pressed={activeCategory === category}
                >
                  <span>
                    <strong>{category}</strong>
                    <small>{formatCount(data.total)} sections</small>
                  </span>
                  <span className={`category-count risk-${data.risk}`}>
                    {formatCount(data.selected)}
                  </span>
                </button>
              ))}
            </aside>

            <section className="panel section-picker">
              <div className="section-picker-head">
                <div>
                  <span className="kicker">
                    {activeCategory === "all" ? "Every section" : activeCategory}
                  </span>
                  <h2>{activeCategory === "all" ? "Cleanable locations" : activeCategory}</h2>
                </div>
                <label className="search-box">
                  <Icon name="search" />
                  <span className="sr-only">Search clean categories</span>
                  <input
                    value={query}
                    onChange={(event) => {
                      setQuery(event.target.value);
                      if (event.target.value) setActiveCategory("all");
                    }}
                    placeholder="Find a category"
                  />
                </label>
              </div>

              <div className="section-grid">
                {visibleSections.map((section) => {
                  const checked = selected.has(section.key);
                  return (
                    <label key={section.key} className={`section-row ${checked ? "is-checked" : ""}`}>
                      <span className="check-control">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggle(section.key)}
                          aria-label={`Select ${section.name}`}
                        />
                        <span aria-hidden="true" />
                      </span>
                      <span className="section-copy">
                        <span className="section-title-line">
                          <strong>{section.name}</strong>
                          <RiskBadge risk={section.risk} />
                          {section.custom ? <span className="tag">Custom rule</span> : null}
                        </span>
                        {section.description ? (
                          <span className="section-description">{section.description}</span>
                        ) : null}
                        <span className="section-meta">
                          {section.file_keys > 0 ? `${section.file_keys} file keys` : null}
                          {section.file_keys > 0 && section.reg_keys > 0 ? " · " : null}
                          {section.reg_keys > 0 ? `${section.reg_keys} registry keys` : null}
                          {section.file_keys === 0 && section.reg_keys === 0
                            ? `${section.special_keys} special handlers`
                            : null}
                          {section.health_group ? ` · ${section.health_group}` : ""}
                        </span>
                        {section.warning ? (
                          <span className="section-warning">
                            <Icon name="warning" />
                            {section.warning}
                          </span>
                        ) : null}
                      </span>
                    </label>
                  );
                })}
              </div>
              {visibleSections.length === 0 ? (
                <p className="muted section-empty">No categories match “{query}”.</p>
              ) : null}
              <div className="section-picker-foot">
                <p>
                  Registry findings from custom rules are report-only. Use Registry review so a{" "}
                  <code>.reg</code> backup is written before deletion.
                </p>
                <button className="btn ghost" onClick={() => setSelected(new Set(defaults))}>
                  Reset to recommended
                </button>
              </div>
            </section>
          </div>
        </>
      )}
    </div>
  );
}

function ScanResult({
  report,
  onReview,
  onEdit,
  onAnalyze,
  busy,
}: {
  report: import("../types").ScanReport;
  onReview: () => void;
  onEdit: () => void;
  onAnalyze: () => void;
  busy: boolean;
}) {
  const sections = [...report.sections].sort((a, b) => b.bytes - a.bytes);
  const [showSkipped, setShowSkipped] = useState(false);
  const top = sections.filter((section) => section.bytes > 0 || section.items > 0);

  return (
    <div className="scan-result">
      <section className="panel scan-result-head">
        <div>
          <span className="kicker">
            Last custom read / {formatShortDate(report.started)}
          </span>
          <h2>
            {formatBytes(report.total_bytes)} across {formatCount(report.total_items)}{" "}
            {report.total_items === 1 ? "item" : "items"}.
          </h2>
          <p className="lede">
            {formatCount(report.findings.length)} findings reported evidence in{" "}
            {formatDuration(report.duration_ms)}.{" "}
            {report.selected_items > 0
              ? `${formatCount(report.selected_items)} ${report.selected_items === 1 ? "item is" : "items are"} selected by the rules.`
              : "No items are selected."}
          </p>
        </div>
        <div className="scan-result-actions">
          <button className="btn primary" onClick={onReview} disabled={busy}>
            <Icon name="eye" />
            Review evidence
          </button>
          <button className="btn secondary" onClick={onEdit} disabled={busy}>
            Adjust categories
          </button>
          <button className="btn ghost" onClick={onAnalyze} disabled={busy}>
            <Icon name="refresh" />
            Analyze again
          </button>
        </div>
      </section>

      <div className="analysis-meta-row">
        <div>
          <span className="kicker">Sections with evidence</span>
          <strong>{formatCount(top.length)}</strong>
        </div>
        <div>
          <span className="kicker">Sections skipped</span>
          <strong>{formatCount(report.skipped.length)}</strong>
        </div>
        <div>
          <span className="kicker">Read errors</span>
          <strong>{formatCount(report.errors.length)}</strong>
        </div>
        <div>
          <span className="kicker">Selection</span>
          <strong>
            {report.selected_bytes > 0 ? formatBytes(report.selected_bytes) : "0 B"}
          </strong>
        </div>
      </div>

      <section className="panel result-sections">
        <div className="panel-head">
          <div>
            <span className="kicker">Evidence by section</span>
            <h2>Where the bytes are</h2>
          </div>
          <span className="panel-stamp">Read-only</span>
        </div>
        <div className="result-section-list">
          {top.map((section) => {
            const max = top[0]?.bytes || 1;
            return (
              <div className="result-section-row" key={section.section_key}>
                <div className="result-section-copy">
                  <strong>{section.section_name}</strong>
                  <span>
                    {section.category}
                    {section.finding_count > 1 ? ` · ${section.finding_count} findings` : ""}
                  </span>
                </div>
                <div className="result-bar" aria-hidden="true">
                  <span style={{ width: `${Math.max(2, (section.bytes / max) * 100)}%` }} />
                </div>
                <div className="result-section-value">
                  <strong>{formatBytes(section.bytes)}</strong>
                  <span>
                    {formatCount(section.items)} {section.items === 1 ? "item" : "items"}
                  </span>
                </div>
                <RiskBadge risk={section.risk} />
              </div>
            );
          })}
          {top.length === 0 ? (
            <p className="muted">No evidence in the selected categories.</p>
          ) : null}
        </div>
      </section>

      {report.skipped.length > 0 || report.errors.length > 0 ? (
        <section className="panel skipped-panel">
          <button className="disclosure" onClick={() => setShowSkipped((value) => !value)}>
            <span>
              <Icon name="info" />
              {formatCount(report.skipped.length)} sections skipped ·{" "}
              {formatCount(report.errors.length)} read errors
            </span>
            <Icon name={showSkipped ? "chevron" : "chevron"} />
          </button>
          {showSkipped ? (
            <div className="skipped-body">
              {report.skipped.map((item) => (
                <p key={item.section_key}>
                  <strong>{item.section_name}</strong> {item.reason}
                </p>
              ))}
              {report.errors.map((item) => (
                <p key={`${item.section_key}-${item.item}`}>
                  <strong>{item.section_key}</strong> {item.item}: {item.message}
                </p>
              ))}
            </div>
          ) : null}
        </section>
      ) : null}

      <p className="report-provenance">
        Scan {report.id.slice(0, 8)} · started {formatShortDate(report.started)} · risk labels are{" "}
        {riskLabel("safe")}, {riskLabel("caution")} and {riskLabel("warning")}. No result is a fake
        “cleaned” figure.
      </p>
    </div>
  );
}
