import { useEffect, useState } from "react";
import { api, onDriverCatalogueProgress } from "../../api";
import { useApp } from "../../app-context";
import { Icon, RiskBadge } from "../../components/ui";
import { formatBytes, formatCount, formatShortDate } from "../../format";
import { UpdateProgressPanel, useUpdateProgress } from "../../update-progress";
import type {
  CloudReport,
  DriverCatalogueReport,
  DriverCatalogueStatus,
  DriverInventory,
  DriverUpdateReport,
  InstallReport,
  SoftwareUpdateReport,
} from "../../types";
import { ToolHeader, ToolNote, SummaryStrip, errorText } from "./shared";

export function SoftwareTool() {
  const { notify, confirm, isAdmin, settings } = useApp();
  const [report, setReport] = useState<SoftwareUpdateReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [selectedPackages, setSelectedPackages] = useState<Set<string>>(new Set());
  const [selectedWindows, setSelectedWindows] = useState<Set<string>>(new Set());
  const [installResult, setInstallResult] = useState<InstallReport | null>(null);
  const progressNames = new Map<string, string>([
    ...(report?.packages.map((item) => [item.id, item.name] as const) ?? []),
    ...(report?.windows_updates.map((item) => [item.id, item.title] as const) ?? []),
  ]);
  const progress = useUpdateProgress(installing, progressNames);

  async function scan() {
    setLoading(true);
    setInstallResult(null);
    try {
      const result = await api.softwareScan();
      setReport(result);
      setSelectedPackages(new Set(result.packages.map((item) => item.id)));
      setSelectedWindows(new Set(result.windows_updates.map((item) => item.id)));
      const count = result.packages.length + result.windows_updates.length;
      if (count > 0) {
        notify(`Update check complete: ${formatCount(count)} available.`, "success");
      } else if (result.error) {
        notify(result.error, "error");
      } else {
        notify("No updates were offered by winget or Windows Update.", "info");
      }
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  function install() {
    if (selectedPackages.size === 0 && selectedWindows.size === 0) return;
    confirm({
      title: `Install ${formatCount(selectedPackages.size + selectedWindows.size)} updates?`,
      consequence:
        "Clovaya runs winget for selected packages and the Windows Update Agent for selected Windows updates. Some updates may restart the PC.",
      confirmLabel: "Install selected updates",
      details: (
        <div className="confirm-stack">
          <div className="confirm-grid">
            <span>Winget packages</span>
            <strong>{formatCount(selectedPackages.size)}</strong>
            <span>Windows updates</span>
            <strong>{formatCount(selectedWindows.size)}</strong>
            <span>Restore point</span>
            <strong>{settings.create_restore_point ? "Configured" : "Off"}</strong>
            <span>Authority</span>
            <strong>{isAdmin ? "Administrator" : "Standard user"}</strong>
          </div>
          <p className="muted">
            Save open work first. Installers are vendor software and may ask their own questions.
            Clovaya reports the exit result and never hides a failure.
          </p>
        </div>
      ),
      onConfirm: async () => {
        setInstalling(true);
        try {
          const result = await api.softwareInstall(
            Array.from(selectedPackages),
            Array.from(selectedWindows),
          );
          setInstallResult(result);
          notify(
            `${formatCount(result.ok)} updates reported success. ${result.failed.length > 0 ? `${result.failed.length} failed.` : ""}`,
            result.failed.length > 0 ? "info" : "success",
          );
        } finally {
          setInstalling(false);
        }
      },
    });
  }

  const total = (report?.packages.length ?? 0) + (report?.windows_updates.length ?? 0);
  const wingetMissing =
    report?.error?.toLowerCase().includes("winget") ||
    report?.error?.toLowerCase().includes("app installer");

  return (
    <div>
      <ToolHeader
        title="Update installed software without a storefront."
        lede="Local software updates run through winget. Windows updates run through the Windows Update Agent. Clovaya does not bundle installers."
        actions={
          <>
            <button className="btn primary" onClick={scan} disabled={loading || installing}>
              {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="software" />}
              {loading ? "Checking…" : "Check for updates"}
            </button>
            {report && total > 0 ? (
              <button
                className="btn secondary"
                onClick={install}
                disabled={installing || (selectedPackages.size === 0 && selectedWindows.size === 0)}
              >
                <Icon name="download" />
                Install selected
              </button>
            ) : null}
          </>
        }
      />

      {!report ? (
        <ToolNote icon="software">
          The software updater needs <code>winget</code> (App Installer). Windows updates need the
          Windows Update service. If either dependency is unavailable, Clovaya names it and does not
          invent a result.
        </ToolNote>
      ) : null}

      {report && !report.available && (report.error || report.output) ? (
        <ToolNote tone="warning" icon="warning">
          <strong>The update source is incomplete.</strong> {report.error ?? report.output}
          {wingetMissing ? (
            <button
              className="text-button"
              onClick={() =>
                api.openUrl(
                  "https://apps.microsoft.com/detail/9nblggh4nns1",
                )
              }
            >
              Get App Installer from Microsoft Store
            </button>
          ) : null}
        </ToolNote>
      ) : null}

      {report ? (
        <>
          <SummaryStrip
            items={[
              { label: "Winget packages", value: formatCount(report.packages.length) },
              { label: "Windows updates", value: formatCount(report.windows_updates.length) },
              { label: "Source", value: report.source },
              { label: "Selected", value: formatCount(selectedPackages.size + selectedWindows.size) },
            ]}
          />

          {installing && progress.total > 0 ? (
            <UpdateProgressPanel
              items={progress.items}
              total={progress.total}
              done={progress.done}
              percent={progress.percent}
              title="Installing updates"
            />
          ) : null}

          {installResult ? (
            <section className="panel install-result">
              <div className="panel-head compact">
                <span className="kicker">Installer result</span>
                {installResult.requires_reboot ? (
                  <RiskBadge risk="caution" />
                ) : (
                  <RiskBadge risk="safe" />
                )}
              </div>
              <div className="result-grid">
                <div>
                  <span className="kicker">Reported success</span>
                  <strong>{formatCount(installResult.ok)}</strong>
                </div>
                <div>
                  <span className="kicker">Failed</span>
                  <strong>{formatCount(installResult.failed.length)}</strong>
                </div>
                <div>
                  <span className="kicker">Restart</span>
                  <strong>{installResult.requires_reboot ? "Required" : "Not reported"}</strong>
                </div>
              </div>
              {installResult.failed.length > 0 ? (
                <ul className="failed-inline">
                  {installResult.failed.map((failure) => (
                    <li key={failure}>{failure}</li>
                  ))}
                </ul>
              ) : null}
              {installResult.output ? (
                <details className="output-details">
                  <summary>Installer output</summary>
                  <pre>{installResult.output}</pre>
                </details>
              ) : null}
            </section>
          ) : null}

          <section className="panel updater-section">
            <div className="panel-head">
              <div>
                <span className="kicker">winget</span>
                <h2>Application packages</h2>
              </div>
              <button
                className="text-button"
                onClick={() =>
                  setSelectedPackages((current) =>
                    current.size === report.packages.length
                      ? new Set()
                      : new Set(report.packages.map((item) => item.id)),
                  )
                }
              >
                {selectedPackages.size === report.packages.length ? "Select none" : "Select all"}
              </button>
            </div>
            {report.packages.length === 0 ? (
              <p className="muted">
                {report.error
                  ? `winget could not be read. ${report.error}`
                  : "No winget upgrades were reported."}
              </p>
            ) : (
              <div className="update-list">
                {report.packages.map((item) => (
                  <label className="update-row" key={item.id}>
                    <span className="check-control">
                      <input
                        type="checkbox"
                        checked={selectedPackages.has(item.id)}
                        onChange={() =>
                          setSelectedPackages((current) => {
                            const next = new Set(current);
                            if (next.has(item.id)) next.delete(item.id);
                            else next.add(item.id);
                            return next;
                          })
                        }
                        aria-label={`Select ${item.name}`}
                      />
                      <span aria-hidden="true" />
                    </span>
                    <span className="update-copy">
                      <strong>{item.name}</strong>
                      <span>{item.id}</span>
                    </span>
                    <span className="version-change">
                      {item.current_version || "—"} <Icon name="arrow" size={14} />{" "}
                      <strong>{item.available_version || "—"}</strong>
                    </span>
                    <span className="tag">{item.source}</span>
                  </label>
                ))}
              </div>
            )}
            <p className="source-note">
              Package metadata comes from winget. Clovaya does not verify vendor binaries beyond the
              source's own signature checks.
            </p>
          </section>

          <section className="panel updater-section">
            <div className="panel-head">
              <div>
                <span className="kicker">Windows Update Agent</span>
                <h2>Windows updates</h2>
              </div>
              <button
                className="text-button"
                onClick={() =>
                  setSelectedWindows((current) =>
                    current.size === report.windows_updates.length
                      ? new Set()
                      : new Set(report.windows_updates.map((item) => item.id)),
                  )
                }
              >
                {selectedWindows.size === report.windows_updates.length
                  ? "Select none"
                  : "Select all"}
              </button>
            </div>
            {report.windows_updates.length === 0 ? (
              <p className="muted">
                No Windows updates were reported. Some updates require a Windows Update service that
                is available and not paused by policy.
              </p>
            ) : (
              <div className="update-list">
                {report.windows_updates.map((item) => (
                  <label className="update-row" key={item.id}>
                    <span className="check-control">
                      <input
                        type="checkbox"
                        checked={selectedWindows.has(item.id)}
                        onChange={() =>
                          setSelectedWindows((current) => {
                            const next = new Set(current);
                            if (next.has(item.id)) next.delete(item.id);
                            else next.add(item.id);
                            return next;
                          })
                        }
                        aria-label={`Select ${item.title}`}
                      />
                      <span aria-hidden="true" />
                    </span>
                    <span className="update-copy">
                      <strong>{item.title}</strong>
                      <span>{item.kind} · {item.severity}</span>
                    </span>
                    <span className="version-change">{formatBytes(item.size)}</span>
                  </label>
                ))}
              </div>
            )}
            {!isAdmin ? (
              <ToolNote tone="warning" icon="shield">
                Installing Windows updates usually needs administrator rights. Clovaya will report
                an elevation or agent error instead of claiming success.
              </ToolNote>
            ) : null}
          </section>

          {report.output ? (
            <details className="panel output-details">
              <summary>Source output</summary>
              <pre>{report.output}</pre>
            </details>
          ) : null}
        </>
      ) : null}
    </div>
  );
}

/** Roughly the size of the published feed, stated so the download is never a surprise. */
const CATALOGUE_SIZE_HINT = "few-megabyte file";

export function DriversTool() {
  const { notify, confirm, isAdmin } = useApp();
  const [report, setReport] = useState<DriverUpdateReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [installResult, setInstallResult] = useState<InstallReport | null>(null);
  const [catalogue, setCatalogue] = useState<DriverCatalogueStatus | null>(null);
  const [catalogueReport, setCatalogueReport] =
    useState<DriverCatalogueReport | null>(null);
  const [catalogueBusy, setCatalogueBusy] = useState(false);
  const [cataloguePhase, setCataloguePhase] = useState("");
  const [inventory, setInventory] = useState<DriverInventory | null>(null);
  const progressNames = new Map<string, string>(
    report?.drivers.map((driver) => [driver.id, driver.title] as const) ?? [],
  );
  const progress = useUpdateProgress(installing, progressNames);
  // Offers the user has hidden are deliberately excluded from "Select all".
  const selectableDrivers = report?.drivers.filter((driver) => !driver.hidden) ?? [];

  useEffect(() => {
    void api
      .driverCatalogueStatus()
      .then(setCatalogue)
      .catch(() => {
        // A missing cache is the normal first-run state, not an error.
      });
    void api
      .driverInventory()
      .then(setInventory)
      .catch((error) => setInventory({ drivers: [], error: errorText(error) }));
  }, []);

  useEffect(() => {
    if (!catalogueBusy) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void onDriverCatalogueProgress((value) => {
      if (!disposed) setCataloguePhase(value);
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [catalogueBusy]);

  async function checkCatalogue(refresh: boolean) {
    setCatalogueBusy(true);
    setCataloguePhase("");
    try {
      const result = await api.driverVulnerableScan(refresh);
      setCatalogueReport(result);
      setCatalogue(result.status);
      const found = result.matches.length;
      notify(
        found === 0
          ? `No known-vulnerable drivers found. ${formatCount(result.checked)} driver file(s) were hashed and compared.`
          : `${formatCount(found)} driver file(s) match a published vulnerable or malicious driver record. Read each one before acting.`,
        found === 0 ? "success" : "error",
      );
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setCatalogueBusy(false);
      setCataloguePhase("");
    }
  }

  async function refreshCatalogue() {
    setCatalogueBusy(true);
    try {
      const status = await api.driverCatalogueRefresh();
      setCatalogue(status);
      notify(
        `Driver catalogue updated: ${formatCount(status.entries)} records, ${formatCount(status.samples)} sample hashes.`,
        "success",
      );
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setCatalogueBusy(false);
    }
  }

  async function scan() {
    setLoading(true);
    setInstallResult(null);
    try {
      const result = await api.driverScan();
      setReport(result);
      setSelected(new Set(result.drivers.map((driver) => driver.id)));
      if (result.error) {
        notify(result.error, "error");
      } else if (result.drivers.length > 0) {
        notify(`Driver check complete: ${formatCount(result.drivers.length)} updates reported.`, "success");
      } else {
        notify("Windows Update offered no driver updates for this PC.", "info");
      }
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  function install() {
    if (selected.size === 0) return;
    confirm({
      title: `Install ${formatCount(selected.size)} driver updates?`,
      consequence:
        "Drivers are installed through the Windows Update Agent. A restart may be required. Save open work first.",
      confirmLabel: "Install selected drivers",
      details: (
        <div className="confirm-stack">
          <div className="confirm-grid">
            <span>Selected</span>
            <strong>{formatCount(selected.size)}</strong>
            <span>Source</span>
            <strong>Windows Update Agent</strong>
            <span>Authority</span>
            <strong>{isAdmin ? "Administrator" : "Standard user"}</strong>
          </div>
          <p className="muted">
            Clovaya reports the agent result and does not substitute or download an unverified
            driver.
          </p>
        </div>
      ),
      onConfirm: async () => {
        setInstalling(true);
        try {
          const result = await api.driverInstall(Array.from(selected));
          setInstallResult(result);
          notify(
            `${formatCount(result.ok)} driver updates reported success.`,
            result.failed.length > 0 ? "info" : "success",
          );
        } finally {
          setInstalling(false);
        }
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="Ask Windows Update for signed drivers."
        lede="Clovaya uses the Windows Update Agent and reports only what it offers, including the optional and previously hidden driver packages Windows leaves for you to find. Drivers are not downloaded from a third-party catalogue."
        actions={
          <>
            <button className="btn primary" onClick={scan} disabled={loading || installing}>
              {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="driver" />}
              {loading ? "Checking…" : "Check for drivers"}
            </button>
            <button
              className="btn ghost"
              onClick={() => api.openUrl("ms-settings:windowsupdate")}
            >
              <Icon name="external" />
              Windows Update
            </button>
          </>
        }
      />

      {!isAdmin ? (
        <ToolNote tone="warning" icon="shield">
          Driver installation normally needs administrator rights. Scanning can still report what
          Windows Update offers.
        </ToolNote>
      ) : null}

      {report && report.error ? (
        <ToolNote tone="warning">
          <strong>The Windows Update driver source is unavailable.</strong> {report.error}
        </ToolNote>
      ) : null}

      {report ? (
        <>
          <SummaryStrip
            items={[
              { label: "Drivers offered", value: formatCount(report.drivers.length) },
              { label: "Source", value: "Windows Update Agent" },
              { label: "Selected", value: formatCount(selected.size) },
              { label: "Authority", value: isAdmin ? "Administrator" : "Standard" },
            ]}
          />

          {installing && progress.total > 0 ? (
            <UpdateProgressPanel
              items={progress.items}
              total={progress.total}
              done={progress.done}
              percent={progress.percent}
              title="Installing drivers"
            />
          ) : null}

          {installResult ? (
            <section className="panel install-result">
              <div className="panel-head compact">
                <span className="kicker">Driver result</span>
                <RiskBadge risk={installResult.failed.length > 0 ? "caution" : "safe"} />
              </div>
              <div className="result-grid">
                <div>
                  <span className="kicker">Reported success</span>
                  <strong>{formatCount(installResult.ok)}</strong>
                </div>
                <div>
                  <span className="kicker">Failed</span>
                  <strong>{formatCount(installResult.failed.length)}</strong>
                </div>
                <div>
                  <span className="kicker">Restart</span>
                  <strong>{installResult.requires_reboot ? "Required" : "Not reported"}</strong>
                </div>
              </div>
              {installResult.failed.length > 0 ? (
                <ul className="failed-inline">
                  {installResult.failed.map((failure) => (
                    <li key={failure}>{failure}</li>
                  ))}
                </ul>
              ) : null}
            </section>
          ) : null}

          <section className="panel updater-section">
            <div className="panel-head">
              <div>
                <span className="kicker">Signed driver offers</span>
                <h2>Available driver updates</h2>
              </div>
              {selectableDrivers.length > 0 ? (
                <button
                  className="text-button"
                  onClick={() => {
                    // Previously hidden offers are never swept up here; a user
                    // who hid an update should have to tick it again.
                    setSelected((current) =>
                      current.size >= selectableDrivers.length
                        ? new Set()
                        : new Set(selectableDrivers.map((driver) => driver.id)),
                    );
                  }}
                >
                  {selected.size >= selectableDrivers.length ? "Select none" : "Select all"}
                </button>
              ) : null}
            </div>
            {report.drivers.length === 0 ? (
              <p className="muted">
                {report.error
                  ? "No driver list was returned by the Windows Update Agent."
                  : "Windows Update offered no driver packages for this PC, including the optional and previously hidden ones it does not install by itself."}
              </p>
            ) : (
              <div className="update-list">
                {report.drivers.map((driver) => (
                  <label className="update-row driver-row" key={driver.id}>
                    <span className="check-control">
                      <input
                        type="checkbox"
                        checked={selected.has(driver.id)}
                        onChange={() =>
                          setSelected((current) => {
                            const next = new Set(current);
                            if (next.has(driver.id)) next.delete(driver.id);
                            else next.add(driver.id);
                            return next;
                          })
                        }
                        aria-label={`Select ${driver.title}`}
                      />
                      <span aria-hidden="true" />
                    </span>
                    <span className="update-copy">
                      <strong>{driver.title}</strong>
                      <span>
                        {driver.device} · {driver.class}
                      </span>
                    </span>
                    <span className="version-change">
                      <strong>{driver.version || "—"}</strong>
                      <span>{formatShortDate(driver.date)}</span>
                    </span>
                    <span className="row-tags">
                      {driver.hidden ? <span className="tag">Hidden</span> : null}
                      {driver.optional ? (
                        <span className="tag tag-amber">Optional</span>
                      ) : null}
                      <span className="tag">
                        {driver.manufacturer || "Publisher not reported"}
                      </span>
                    </span>
                  </label>
                ))}
              </div>
            )}
            <div className="update-actions">
              <button
                className="btn secondary"
                onClick={install}
                disabled={selected.size === 0 || installing}
              >
                <Icon name="download" />
                {installing ? "Installing…" : "Install selected drivers"}
              </button>
            </div>
          </section>

          {report.output ? (
            <details className="panel output-details">
              <summary>Windows Update output</summary>
              <pre>{report.output}</pre>
            </details>
          ) : null}
        </>
      ) : (
        <ToolNote icon="driver">
          The driver updater asks Windows Update for signed driver packages, including the optional
          ones Windows does not install by itself. It does not query a third-party update catalogue
          or install a generic driver.
        </ToolNote>
      )}

      {inventory ? (
        <details className="panel output-details">
          <summary>
            Installed driver inventory (pnputil)
            {inventory.drivers.length > 0
              ? ` — ${formatCount(inventory.drivers.length)} driver package(s)`
              : ""}
          </summary>
          {inventory.error ? (
            <div className="tool-note">{inventory.error}</div>
          ) : inventory.drivers.length === 0 ? (
            <p className="muted">The Windows PnP Utility returned no installed driver packages.</p>
          ) : (
            <div className="catalogue-list">
              {inventory.drivers.map((driver) => (
                <article className="catalogue-row" key={driver.published_name + driver.original_name}>
                  <div className="catalogue-row-head">
                    <strong>{driver.published_name || driver.original_name}</strong>
                    <span className="muted">
                      {driver.provider || "Provider not reported"}
                      {driver.class_name ? ` · ${driver.class_name}` : ""}
                    </span>
                  </div>
                  <div className="security-meta">
                    <span>Original: <code>{driver.original_name || "—"}</code></span>
                    <span>Version: {driver.version || "—"}</span>
                    <span>Signer: {driver.signer || "—"}</span>
                  </div>
                </article>
              ))}
            </div>
          )}
          <p className="muted">
            Read-only listing from <code>pnputil /enum-drivers</code>. Clovaya does not add or remove
            driver packages with pnputil; driver updates are installed through Windows Update.
          </p>
        </details>
      ) : null}

      <section className="panel">
        <div className="panel-head compact">
          <span className="kicker">Third-party catalogue</span>
          <span className="panel-stamp">LOLDrivers · Apache-2.0</span>
        </div>
        <h2 className="title">Known-vulnerable drivers</h2>
        <p className="muted">
          Windows Update only offers <em>newer</em> drivers. It never says that the driver you
          already have is one security researchers published as vulnerable or malicious. This
          check hashes the driver files Windows loads and compares them with the LOLDrivers
          catalogue. A match is an exact SHA-256 match, not a guess from a file name.
        </p>

        <div className="catalogue-status">
          {catalogue?.cached ? (
            <span>
              Catalogue: <strong>{formatCount(catalogue.entries)}</strong> records,{" "}
              <strong>{formatCount(catalogue.samples)}</strong> sample hashes · fetched{" "}
              {formatShortDate(catalogue.fetched)}
              {catalogue.stale ? " · older than a week" : ""}
            </span>
          ) : (
            <span>
              The catalogue has not been downloaded yet. It is a {CATALOGUE_SIZE_HINT}
              published by <code>loldrivers.io</code>.
            </span>
          )}
        </div>

        {catalogueBusy && cataloguePhase ? (
          <div className="scan-progress" aria-live="polite">
            <div className="scan-progress-head">
              <span className="kicker">{cataloguePhase}</span>
              <span className="scan-pulse" aria-hidden="true" />
            </div>
            <p>
              Drivers are read and hashed on this PC. Nothing is uploaded and nothing is removed.
            </p>
          </div>
        ) : null}

        <div className="tool-actions catalogue-actions">
          <button
            className="btn primary"
            onClick={() => checkCatalogue(false)}
            disabled={catalogueBusy}
          >
            {catalogueBusy ? (
              <span className="spinner" aria-hidden="true" />
            ) : (
              <Icon name="shield" />
            )}
            {catalogue?.cached ? "Check installed drivers" : "Download and check"}
          </button>
          <button
            className="btn ghost"
            onClick={refreshCatalogue}
            disabled={catalogueBusy}
          >
            <Icon name="download" /> Refresh catalogue
          </button>
          <button
            className="btn ghost"
            onClick={() => void api.openUrl(catalogue?.source ?? "https://www.loldrivers.io/")}
          >
            <Icon name="external" /> About LOLDrivers
          </button>
        </div>

        {catalogueReport ? (
          <>
            <SummaryStrip
              items={[
                {
                  label: "Driver files hashed",
                  value: formatCount(catalogueReport.checked),
                },
                {
                  label: "Matches",
                  value: formatCount(catalogueReport.matches.length),
                },
                {
                  label: "Catalogue age",
                  value:
                    catalogueReport.status.age_hours < 1
                      ? "Under an hour"
                      : `${formatCount(catalogueReport.status.age_hours)} h`,
                },
                {
                  label: "Read errors",
                  value: formatCount(catalogueReport.errors.length),
                },
              ]}
            />

            {catalogueReport.matches.length === 0 ? (
              <ToolNote tone="success" icon="check">
                None of the {formatCount(catalogueReport.checked)} driver files searched match a
                published vulnerable or malicious record. That means these files are not known
                bad; it does not mean every driver on this PC is up to date.
              </ToolNote>
            ) : (
              <>
                <div className="catalogue-list">
                  {catalogueReport.matches.map((match) => (
                    <article className="catalogue-row" key={`${match.entry_id}-${match.path}`}>
                      <div className="catalogue-row-head">
                        <span
                          className={`sev-badge ${
                            match.category === "malicious" ? "sev-critical" : "sev-high"
                          }`}
                        >
                          <span aria-hidden="true" />
                          {match.category === "malicious" ? "Malicious" : "Vulnerable"}
                        </span>
                        <strong>{match.file_name}</strong>
                        <span className="muted">
                          {match.product || match.original_filename || "Driver"}{" "}
                          {match.company ? `· ${match.company}` : ""}
                        </span>
                      </div>
                      <p className="security-item-detail">{match.summary}</p>
                      <div className="security-meta">
                        <span>
                          Path: <code>{match.path}</code>
                        </span>
                        <span>
                          SHA-256: <code>{match.sha256.slice(0, 32)}…</code>
                        </span>
                        <span>Size: {formatBytes(match.bytes)}</span>
                        {match.tags.length > 0 ? (
                          <span>Tags: {match.tags.join(", ")}</span>
                        ) : null}
                      </div>
                      <div className="row-actions">
                        <button
                          className="text-button"
                          onClick={() => {
                            void api
                              .revealPath(match.path)
                              .catch((error) => notify(errorText(error), "error"));
                          }}
                        >
                          Show file
                        </button>
                        <button
                          className="text-button"
                          onClick={() => void api.openUrl(match.reference)}
                        >
                          Catalogue entry
                        </button>
                      </div>
                    </article>
                  ))}
                </div>
                <ToolNote tone="warning" icon="warning">
                  These are files, not verdicts. A catalogue match means the file is byte-for-byte
                  one that has been published as vulnerable or malicious; it does not prove the
                  file was ever used against you. Clovaya does not delete drivers, because removing
                  the wrong one can leave Windows unable to start. Use Device Manager or Windows
                  Update to replace it, and read the catalogue entry first.
                </ToolNote>
              </>
            )}

            {catalogueReport.errors.length > 0 ? (
              <div className="tool-note">
                {formatCount(catalogueReport.errors.length)} file(s) could not be read and were not
                checked: {catalogueReport.errors.slice(0, 5).join("; ")}
                {catalogueReport.errors.length > 5 ? " …" : ""}
              </div>
            ) : null}

            <p className="muted">
              Searched: {catalogueReport.folders.join(", ") || "the Windows drivers folder"}. Only
              files in that folder are hashed.
            </p>
          </>
        ) : null}
      </section>
    </div>
  );
}

export function CloudTool() {
  const { notify, confirm } = useApp();
  const [report, setReport] = useState<CloudReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [selected, setSelected] = useState<Set<string>>(new Set());

  async function scan() {
    setLoading(true);
    try {
      const result = await api.cloudScan();
      setReport(result);
      setSelected(
        new Set(
          result.findings
            .filter((finding) => finding.selected && finding.risk === "safe")
            .map((finding) => finding.id),
        ),
      );
      notify(
        result.providers.some((provider) => provider.detected)
          ? `Cloud cache read complete: ${formatCount(result.total_items)} local items.`
          : "No supported cloud cache was detected.",
        "info",
      );
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  function clean() {
    if (!report || selected.size === 0) return;
    const findings = report.findings.filter((finding) => selected.has(finding.id));
    confirm({
      title: `Remove ${formatCount(findings.length)} cloud cache areas?`,
      consequence:
        "Clovaya deletes local cache files only. It does not delete cloud-stored files or sign you out.",
      confirmLabel: "Remove local caches",
      destructive: true,
      details: (
        <div className="confirm-stack">
          <div className="confirm-grid">
            <span>Areas</span>
            <strong>{formatCount(findings.length)}</strong>
            <span>Reported size</span>
            <strong>{formatBytes(report.total_bytes)}</strong>
            <span>Scope</span>
            <strong>Local cache only</strong>
          </div>
          <p className="muted">
            The cloud client may rebuild these caches. Clovaya reports the cleaned local bytes and
            leaves your cloud account untouched.
          </p>
        </div>
      ),
      onConfirm: async () => {
        setCleaning(true);
        try {
          let bytes = 0;
          let items = 0;
          let done = 0;
          const failures: string[] = [];
          for (const finding of findings) {
            try {
              const result = await api.cloudClean(finding);
              bytes += result.bytes;
              items += result.items;
              done += 1;
            } catch (error) {
              failures.push(`${finding.display}: ${errorText(error)}`);
            }
          }
          if (failures.length === 0) {
            notify(
              `Removed ${formatCount(items)} local cache items (${formatBytes(bytes)}).`,
              "success",
            );
          } else {
            notify(
              `Cleared ${formatCount(done)} of ${formatCount(findings.length)} cache areas (${formatBytes(bytes)}). ${formatCount(failures.length)} could not be cleared: ${failures.join(" ")}`,
              "info",
            );
          }
          setReport(null);
          setSelected(new Set());
        } finally {
          setCleaning(false);
        }
      },
    });
  }

  const detected = report?.providers.filter((provider) => provider.detected) ?? [];

  return (
    <div>
      <ToolHeader
        title="Clear local caches without touching the cloud."
        lede="Supported desktop clients keep local caches. Clovaya reads those cache folders and removes only local copies when you confirm."
        actions={
          <>
            <button className="btn primary" onClick={scan} disabled={loading || cleaning}>
              {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="cloud" />}
              {loading ? "Reading caches…" : "Scan cloud caches"}
            </button>
            {report && selected.size > 0 ? (
              <button className="btn secondary" onClick={clean} disabled={cleaning}>
                <Icon name="shield" />
                Remove selected
              </button>
            ) : null}
          </>
        }
      />

      {report ? (
        <>
          <SummaryStrip
            items={[
              { label: "Providers detected", value: formatCount(detected.length) },
              { label: "Local cache", value: formatBytes(report.total_bytes) },
              { label: "Items", value: formatCount(report.total_items) },
              { label: "Selected", value: formatCount(selected.size) },
            ]}
          />

          <section className="panel provider-panel">
            <div className="panel-head compact">
              <span className="kicker">Provider inventory</span>
              <span className="panel-stamp">Local paths only</span>
            </div>
            <div className="provider-grid">
              {report.providers.map((provider) => (
                <div className={`provider ${provider.detected ? "" : "is-absent"}`} key={provider.id}>
                  <div>
                    <span className="tag">{provider.detected ? "Detected" : "Not found"}</span>
                    <strong>{provider.name}</strong>
                  </div>
                  <p>{provider.path || provider.note}</p>
                  <span>{formatBytes(provider.bytes)} · {formatCount(provider.items)} items</span>
                </div>
              ))}
            </div>
          </section>

          <section className="panel tool-panel">
            <div className="panel-head">
              <div>
                <span className="kicker">Review</span>
                <h2>Local cache areas</h2>
              </div>
              {report.findings.length > 0 ? (
                <button
                  className="text-button"
                  onClick={() =>
                    setSelected((current) =>
                      current.size === report.findings.length
                        ? new Set()
                        : new Set(report.findings.map((finding) => finding.id)),
                    )
                  }
                >
                  {selected.size === report.findings.length ? "Select none" : "Select all"}
                </button>
              ) : null}
            </div>
            {report.findings.length === 0 ? (
              <p className="muted">No reviewable local cloud cache was found.</p>
            ) : (
              <div className="cloud-list">
                {report.findings.map((finding) => (
                  <label className="cloud-row" key={finding.id}>
                    <span className="check-control">
                      <input
                        type="checkbox"
                        checked={selected.has(finding.id)}
                        onChange={() =>
                          setSelected((current) => {
                            const next = new Set(current);
                            if (next.has(finding.id)) next.delete(finding.id);
                            else next.add(finding.id);
                            return next;
                          })
                        }
                        aria-label={`Select ${finding.display}`}
                      />
                      <span aria-hidden="true" />
                    </span>
                    <span className="cloud-copy">
                      <strong>{finding.display}</strong>
                      <span>{finding.path ?? finding.detail}</span>
                    </span>
                    <span className="cloud-amount">
                      <strong>{formatBytes(finding.bytes)}</strong>
                      <span>{formatCount(finding.items)} items</span>
                    </span>
                    <RiskBadge risk={finding.risk} />
                  </label>
                ))}
              </div>
            )}
          </section>
        </>
      ) : (
        <ToolNote icon="cloud">
          Clovaya looks for local cache directories from supported cloud clients. It does not sign
          in, read cloud file contents, or delete anything stored in your account.
        </ToolNote>
      )}
    </div>
  );
}
