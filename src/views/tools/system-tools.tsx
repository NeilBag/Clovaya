import { useEffect, useMemo, useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Icon, EmptyState, RiskBadge } from "../../components/ui";
import { formatBytes, formatCount, formatDate, formatShortDate } from "../../format";
import type { PluginEntry, RestorePoint, StartupEntry, UninstallEntry } from "../../types";
import { ToolHeader, ToolNote, SummaryStrip, errorText } from "./shared";

function hasUsableInstallDate(value: string) {
  return /^\d{4}-\d{2}-\d{2}$/.test(value.trim());
}

export function UninstallerTool() {
  const { notify, confirm } = useApp();
  const [entries, setEntries] = useState<UninstallEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<"name" | "size" | "date" | "rarely">("name");
  const [filter, setFilter] = useState<"all" | "rarely" | "orphan">("all");
  const [quiet, setQuiet] = useState(false);
  const [leftovers, setLeftovers] = useState<string[]>([]);
  const [scanningLeftovers, setScanningLeftovers] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  async function load() {
    setLoading(true);
    try {
      setEntries(await api.uninstallers());
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const oneYearAgo = new Date();
    oneYearAgo.setFullYear(oneYearAgo.getFullYear() - 1);
    const oneYearAgoStr = oneYearAgo.toISOString().split("T")[0];

    return entries
      .filter((entry) => {
        if (filter === "rarely") {
          // Older installs: a valid install date more than a year ago and size > 10MB.
          // Entries without a usable date are never treated as old.
          return (
            hasUsableInstallDate(entry.install_date) &&
            entry.install_date < oneYearAgoStr &&
            entry.size_bytes > 10 * 1024 * 1024
          );
        }
        if (filter === "orphan") {
          return !entry.uninstall_string.trim();
        }
        return true;
      })
      .filter(
        (entry) =>
          !needle ||
          `${entry.name} ${entry.publisher} ${entry.version} ${entry.install_location}`
            .toLowerCase()
            .includes(needle),
      )
      .sort((a, b) => {
        if (sort === "size") return b.size_bytes - a.size_bytes;
        if (sort === "date") return b.install_date.localeCompare(a.install_date);
        if (sort === "rarely") {
          // Sort by install date ascending (oldest first) for rarely used
          return a.install_date.localeCompare(b.install_date);
        }
        return a.name.localeCompare(b.name);
      });
  }, [entries, query, sort, filter]);

  const totalSize = entries.reduce((sum, entry) => sum + entry.size_bytes, 0);

  // Helper to check whether a program has an old, usable install date.
  const isOlderInstall = (entry: UninstallEntry) => {
    const oneYearAgo = new Date();
    oneYearAgo.setFullYear(oneYearAgo.getFullYear() - 1);
    const oneYearAgoStr = oneYearAgo.toISOString().split("T")[0];
    return (
      hasUsableInstallDate(entry.install_date) &&
      entry.install_date < oneYearAgoStr &&
      entry.size_bytes > 10 * 1024 * 1024
    );
  };

  function launch(entry: UninstallEntry) {
    confirm({
      title: `Uninstall ${entry.name}?`,
      consequence:
        "Clovaya launches the vendor uninstaller. The program is not removed until you finish that uninstaller.",
      confirmLabel: "Launch uninstaller",
      details: (
        <div className="confirm-stack">
          <div className="confirm-grid">
            <span>Publisher</span>
            <strong>{entry.publisher || "Not reported"}</strong>
            <span>Version</span>
            <strong>{entry.version || "Not reported"}</strong>
            <span>Installed</span>
            <strong>{entry.install_date || "Not reported"}</strong>
            <span>Listing</span>
            <strong>
              {entry.hive}\\{entry.key}
            </strong>
          </div>
          {entry.quiet_uninstall_string ? (
            <p className="muted">
              A quiet uninstall command is available.{" "}
              {quiet
                ? "Clovaya will use it."
                : "Clovaya will use the normal vendor uninstaller."}
            </p>
          ) : (
            <p className="muted">This program does not publish a quiet uninstall command.</p>
          )}
          <p className="muted">
            Close the program first. Clovaya will not force it closed or delete its files.
          </p>
          <p className="muted">
            Some uninstallers (including CCleaner 7) ask for administrator rights and will show a
            Windows prompt on a separate screen. Approve it to continue; if the prompt never appears,
            use “Restart as administrator” in Clovaya and retry.
          </p>
        </div>
      ),
      onConfirm: async () => {
        const message = await api.uninstall(entry.id, quiet);
        notify(message, "success");
        void load();
      },
    });
  }

  function removeListing(entry: UninstallEntry) {
    confirm({
      title: "Remove this orphaned listing?",
      consequence:
        "This deletes only the uninstall registry entry. The program files are left on disk.",
      confirmLabel: "Remove listing",
      destructive: true,
      details: (
        <div className="confirm-stack">
          <p>
            <strong>{entry.name}</strong> has no usable uninstall command. Removing the listing can
            make the program harder to remove later.
          </p>
          <code>
            {entry.hive}\\{entry.key}
          </code>
        </div>
      ),
      onConfirm: async () => {
        await api.deleteUninstallEntry(entry.id);
        notify("The orphaned uninstall listing was removed.", "success");
        void load();
      },
    });
  }

  async function scanLeftovers(entry: UninstallEntry) {
    if (scanningLeftovers) return;
    setScanningLeftovers(entry.id);
    try {
      const result = await api.uninstallLeftovers(entry.name, entry.install_location);
      setLeftovers(result);
      if (result.length === 0) {
        notify("No leftovers found for " + entry.name, "success");
      } else {
        notify(`Found ${result.length} potential leftover(s) for ${entry.name}`, "info");
      }
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setScanningLeftovers(null);
    }
  }

  function forceUninstall(entry: UninstallEntry) {
    confirm({
      title: `Force uninstall ${entry.name}?`,
      consequence:
        "This will delete the uninstall registry entry AND attempt to remove the installation folder. This action cannot be undone.",
      confirmLabel: "Force uninstall",
      destructive: true,
      details: (
        <div className="confirm-stack">
          <p>
            <strong>{entry.name}</strong> will be removed from the uninstall registry and its install
            location (<code>{entry.install_location || "Not reported"}</code>) will be deleted.
          </p>
          <p className="muted">
            Use this only if the vendor uninstaller is broken or missing. This bypasses the normal
            uninstall process.
          </p>
        </div>
      ),
      onConfirm: async () => {
        try {
          const message = await api.forceUninstall(entry.id);
          notify(message, "success");
          void load();
        } catch (error) {
          notify(errorText(error), "error");
        }
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="Remove programs through their own uninstaller."
        lede="Clovaya reads the Windows uninstall registry. It launches the vendor's uninstaller and never deletes program files itself."
        actions={
          <>
            <button className="btn secondary" onClick={load} disabled={loading}>
              <Icon name="refresh" />
              Refresh list
            </button>
            <button
              className="btn ghost"
              onClick={() => api.openUrl("ms-settings:appsfeatures")}
            >
              <Icon name="external" />
              Windows Apps
            </button>
          </>
        }
      />

      <SummaryStrip
        items={[
          { label: "Programs listed", value: loading ? "…" : formatCount(entries.length) },
          { label: "Reported size", value: loading ? "…" : formatBytes(totalSize) },
          { label: "Source", value: "HKCU + HKLM" },
          {
            label: "Orphan candidates",
            value: loading
              ? "…"
              : formatCount(entries.filter((entry) => !entry.uninstall_string.trim()).length),
            detail: "no uninstall command",
          },
        ]}
      />

      {!loading && entries.length === 0 ? (
        <EmptyState title="No uninstall listings were found.">
          <p>The Windows uninstall registry returned no programs. Refresh the list to read it again.</p>
        </EmptyState>
      ) : null}

      <section className="panel tool-panel">
        <div className="tool-toolbar">
          <label className="search-box">
            <Icon name="search" />
            <span className="sr-only">Search programs</span>
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search program, publisher or path"
            />
          </label>
          <label className="select-inline">
            <span>Sort</span>
            <select value={sort} onChange={(event) => setSort(event.target.value as typeof sort)}>
              <option value="name">Name</option>
              <option value="size">Size</option>
              <option value="date">Install date</option>
              <option value="rarely">Older installs (oldest first)</option>
            </select>
          </label>
          <label className="select-inline">
            <span>Filter</span>
            <select value={filter} onChange={(event) => setFilter(event.target.value as typeof filter)}>
              <option value="all">All programs</option>
              <option value="rarely">Older installs (1yr+, &gt;10MB)</option>
              <option value="orphan">Orphans (no uninstall)</option>
            </select>
          </label>
          <label className="inline-check">
            <input
              type="checkbox"
              checked={quiet}
              onChange={(event) => setQuiet(event.target.checked)}
            />
            <span>Use quiet command when available</span>
          </label>
          {selectedIds.size > 0 && (
            <button
              className="btn primary"
              onClick={() => {
                const ids = [...selectedIds];
                const names = entries
                  .filter((e) => selectedIds.has(e.id))
                  .map((e) => e.name)
                  .join(", ");
                confirm({
                  title: `Uninstall ${ids.length} selected programs?`,
                  consequence:
                    "Each vendor uninstaller is launched in turn. Finish one before the next window appears.",
                  confirmLabel: "Launch uninstallers",
                  details: (
                    <p className="muted">{names}</p>
                  ),
                  onConfirm: async () => {
                    const results = await api.uninstallBatch(ids, quiet);
                    const failed = results.filter(([, message]) => message.includes("could not") || message.includes("no longer"));
                    notify(
                      failed.length > 0
                        ? `Launched ${results.length - failed.length}; ${failed.length} failed. ${failed.map(([n, m]) => `${n}: ${m}`).join(" ")}`
                        : `Launched ${results.length} uninstaller${results.length === 1 ? "" : "s"}.`,
                      failed.length > 0 ? "info" : "success",
                    );
                    setSelectedIds(new Set());
                    void load();
                  },
                });
              }}
            >
              Uninstall {selectedIds.size} selected
            </button>
          )}
        </div>

        <div className="data-table" role="table" aria-label="Installed programs">
          <div className="data-row data-head" role="row">
            <span role="columnheader"></span>
            <span role="columnheader">Program</span>
            <span role="columnheader">Publisher</span>
            <span role="columnheader">Installed</span>
            <span role="columnheader">Size</span>
            <span role="columnheader">Action</span>
          </div>
          {shown.map((entry) => (
            <div className="data-row" role="row" key={entry.id}>
              <span role="cell">
                <input
                  type="checkbox"
                  checked={selectedIds.has(entry.id)}
                  onChange={() =>
                    setSelectedIds((current) => {
                      const next = new Set(current);
                      if (next.has(entry.id)) next.delete(entry.id);
                      else next.add(entry.id);
                      return next;
                    })
                  }
                  aria-label={`Select ${entry.name} for batch uninstall`}
                />
              </span>
              <span role="cell" className="data-primary">
                <strong>{entry.name}</strong>
                {isOlderInstall(entry) && <span className="tag tag-amber" style={{marginLeft: 8}}>Older install</span>}
                <small>{entry.version ? `Version ${entry.version}` : entry.install_location || "No location reported"}</small>
              </span>
              <span role="cell">{entry.publisher || "Not reported"}</span>
              <span role="cell">{entry.install_date || "Not reported"}</span>
              <span role="cell" className="num">
                {entry.size_bytes > 0 ? formatBytes(entry.size_bytes) : "—"}
              </span>
              <span role="cell" className="row-actions">
                <button className="btn small" onClick={() => launch(entry)}>
                  Uninstall
                </button>
                {!entry.uninstall_string.trim() ? (
                  <>
                    <button className="text-button" onClick={() => removeListing(entry)}>
                      Remove listing
                    </button>
                    <button className="btn small danger" onClick={() => forceUninstall(entry)}>
                      Force uninstall
                    </button>
                  </>
                ) : (
                  <>
                    <button
                      className="btn small"
                      onClick={() => scanLeftovers(entry)}
                      disabled={scanningLeftovers === entry.id}
                    >
                      {scanningLeftovers === entry.id ? <span className="spinner" aria-hidden="true" /> : "Find leftovers"}
                    </button>
                    <button className="btn small danger" onClick={() => forceUninstall(entry)}>
                      Force uninstall
                    </button>
                  </>
                )}
              </span>
            </div>
          ))}
        </div>
        {loading ? <p className="loading-line">Reading the uninstall registry…</p> : null}
        {!loading && shown.length === 0 && entries.length > 0 ? (
          <p className="muted">No programs match “{query}”.</p>
        ) : null}
      </section>

      {leftovers.length > 0 && (
        <section className="panel">
          <h3 className="title">Potential leftovers</h3>
          <p className="tool-note">These are folders and shortcuts that may be leftover from the selected program. Review carefully before deleting.</p>
          <ul className="path-list">
            {leftovers.map((path, i) => (
              <li key={i} className="path-cell">
                {path}
              </li>
            ))}
          </ul>
          <p className="muted">Use Windows Explorer to review and remove these items manually.</p>
        </section>
      )}

      <ToolNote>
        The quiet option is vendor-provided. If it is unavailable, Clovaya runs the normal
        uninstaller. Removing an orphaned listing is a registry-only action and leaves files behind.
      </ToolNote>
    </div>
  );
}

export function StartupTool() {
  const { notify, confirm } = useApp();
  const [entries, setEntries] = useState<StartupEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");

  async function load() {
    setLoading(true);
    try {
      setEntries(await api.startup());
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const shown = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return entries
      .filter(
        (entry) =>
          !needle ||
          `${entry.name} ${entry.command} ${entry.publisher} ${entry.location}`
            .toLowerCase()
            .includes(needle),
      )
      .sort((a, b) => Number(b.enabled) - Number(a.enabled) || a.name.localeCompare(b.name));
  }, [entries, query]);

  async function toggle(entry: StartupEntry) {
    try {
      await api.setStartup(entry.id, !entry.enabled);
      setEntries((current) =>
        current.map((item) =>
          item.id === entry.id ? { ...item, enabled: !item.enabled } : item,
        ),
      );
      notify(
        `${entry.name} ${entry.enabled ? "disabled" : "enabled"} for the next sign-in.`,
        "success",
      );
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  function remove(entry: StartupEntry) {
    confirm({
      title: `Remove ${entry.name} from startup?`,
      consequence:
        "The startup entry is deleted. The program and its files stay on disk. You can re-enable it only by reinstalling or recreating the entry.",
      confirmLabel: "Remove startup entry",
      destructive: true,
      details: (
        <div className="confirm-stack">
          <code>{entry.command}</code>
          <p className="muted">Source: {entry.source} · {entry.location}</p>
        </div>
      ),
      onConfirm: async () => {
        await api.deleteStartup(entry.id);
        setEntries((current) => current.filter((item) => item.id !== entry.id));
        notify("Startup entry removed.", "success");
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="Know what starts with Windows."
        lede="Review startup entries and disable the ones you recognise. The program remains installed; only its automatic start is changed."
        actions={
          <button className="btn secondary" onClick={load} disabled={loading}>
            <Icon name="refresh" />
            Refresh
          </button>
        }
      />

      <SummaryStrip
        items={[
          { label: "Entries", value: loading ? "…" : formatCount(entries.length) },
          {
            label: "Enabled",
            value: loading ? "…" : formatCount(entries.filter((entry) => entry.enabled).length),
          },
          {
            label: "Run keys + folders",
            value: loading
              ? "…"
              : formatCount(new Set(entries.map((entry) => entry.source)).size),
          },
        ]}
      />

      <section className="panel tool-panel">
        <div className="tool-toolbar">
          <label className="search-box">
            <Icon name="search" />
            <span className="sr-only">Search startup entries</span>
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search startup item or command"
            />
          </label>
          <button className="text-button" onClick={load}>
            Re-read startup
          </button>
        </div>

        <div className="data-table" role="table" aria-label="Startup entries">
          <div className="data-row data-head startup-grid" role="row">
            <span role="columnheader">Startup item</span>
            <span role="columnheader">Publisher</span>
            <span role="columnheader">Impact</span>
            <span role="columnheader">Enabled</span>
            <span role="columnheader">Action</span>
          </div>
          {shown.map((entry) => (
            <div className="data-row startup-grid" role="row" key={entry.id}>
              <span role="cell" className="data-primary">
                <strong>{entry.name}</strong>
                <small>{entry.command}</small>
                <small>{entry.source} · {entry.location}</small>
              </span>
              <span role="cell">{entry.publisher || "Not reported"}</span>
              <span role="cell">
                <span className={`impact impact-${entry.impact}`}>{entry.impact || "Unknown"}</span>
              </span>
              <span role="cell">
                <label className="switch">
                  <input
                    type="checkbox"
                    checked={entry.enabled}
                    disabled={entry.impact === "Protected"}
                    title={entry.impact === "Protected" ? "Clovaya protects Windows and security startup entries." : undefined}
                    onChange={() => toggle(entry)}
                    aria-label={`${entry.enabled ? "Disable" : "Enable"} ${entry.name}`}
                  />
                  <span aria-hidden="true" />
                  <em>{entry.enabled ? "On" : "Off"}</em>
                </label>
              </span>
              <span role="cell" className="row-actions">
                <button
                  className="text-button"
                  onClick={() => remove(entry)}
                  disabled={entry.impact === "Protected"}
                  title={entry.impact === "Protected" ? "Clovaya protects Windows and security startup entries." : undefined}
                >
                  Remove
                </button>
              </span>
            </div>
          ))}
        </div>
        {loading ? <p className="loading-line">Reading startup locations…</p> : null}
        {!loading && shown.length === 0 ? (
          <p className="muted">No startup entries match this view.</p>
        ) : null}
      </section>

      <ToolNote>
        Disabling an entry is reversible. Removing it is not. No startup change is made by the
        Health check or Custom clean.
      </ToolNote>
    </div>
  );
}

export function PluginsTool() {
  const { notify } = useApp();
  const [entries, setEntries] = useState<PluginEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");

  useEffect(() => {
    let cancelled = false;
    api
      .plugins()
      .then((result) => {
        if (!cancelled) setEntries(result);
      })
      .catch((error) => notify(errorText(error), "error"))
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const shown = entries
    .filter((entry) => {
      const needle = query.trim().toLowerCase();
      return (
        !needle ||
        `${entry.name} ${entry.browser} ${entry.profile} ${entry.publisher} ${entry.path}`
          .toLowerCase()
          .includes(needle)
      );
    })
    .sort((a, b) => a.browser.localeCompare(b.browser) || a.name.localeCompare(b.name));

  return (
    <div>
      <ToolHeader
        title="See what is installed in your browsers."
        lede="Clovaya reads extension folders and manifests. It does not disable or delete an extension; manage those in the browser."
        actions={
          <button className="btn ghost" onClick={() => api.openPath(entries[0]?.path ?? "")} disabled={!entries[0]}>
            <Icon name="folder" />
            Open first location
          </button>
        }
      />

      <SummaryStrip
        items={[
          { label: "Extensions listed", value: loading ? "…" : formatCount(entries.length) },
          {
            label: "Browsers represented",
            value: loading ? "…" : formatCount(new Set(entries.map((entry) => entry.browser)).size),
          },
          {
            label: "Disabled",
            value: loading ? "…" : formatCount(entries.filter((entry) => !entry.enabled).length),
          },
        ]}
      />

      <section className="panel tool-panel">
        <div className="tool-toolbar">
          <label className="search-box">
            <Icon name="search" />
            <span className="sr-only">Search extensions</span>
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search extension, browser or publisher"
            />
          </label>
        </div>
        <div className="data-table" role="table" aria-label="Browser extensions">
          <div className="data-row data-head plugin-grid" role="row">
            <span role="columnheader">Extension</span>
            <span role="columnheader">Browser</span>
            <span role="columnheader">Version</span>
            <span role="columnheader">Status</span>
            <span role="columnheader">Location</span>
          </div>
          {shown.map((entry) => (
            <div className="data-row plugin-grid" role="row" key={entry.id}>
              <span role="cell" className="data-primary">
                <strong>{entry.name}</strong>
                <small>{entry.publisher || entry.kind}</small>
              </span>
              <span role="cell">
                {entry.browser}
                <small className="cell-sub">{entry.profile}</small>
              </span>
              <span role="cell">{entry.version || "—"}</span>
              <span role="cell">
                <span className={`tag ${entry.enabled ? "tag-green" : "tag-muted"}`}>
                  {entry.enabled ? "Enabled" : "Disabled"}
                </span>
              </span>
              <span role="cell" className="row-actions">
                <button className="text-button" onClick={() => api.revealPath(entry.path)}>
                  Show
                </button>
              </span>
            </div>
          ))}
        </div>
        {loading ? <p className="loading-line">Reading browser extension folders…</p> : null}
        {!loading && shown.length === 0 ? (
          <p className="muted">No browser extensions were found for this filter.</p>
        ) : null}
      </section>

      <ToolNote>
        Extensions can change after the browser updates. Manage removal in the browser's extensions
        page. Clovaya does not edit browser extension state.
      </ToolNote>
    </div>
  );
}

export function RestoreTool() {
  const { notify, confirm, isAdmin } = useApp();
  const [entries, setEntries] = useState<RestorePoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [description, setDescription] = useState("");
  const [creating, setCreating] = useState(false);

  async function load() {
    setLoading(true);
    try {
      setEntries(await api.restorePoints());
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function create() {
    if (!description.trim()) {
      notify("Give the restore point a short description.", "error");
      return;
    }
    setCreating(true);
    try {
      await api.createRestorePoint(description.trim());
      notify("System Restore point created.", "success");
      setDescription("");
      void load();
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setCreating(false);
    }
  }

  function remove(point: RestorePoint) {
    confirm({
      title: "Delete this restore point?",
      consequence:
        "The restore point is removed from System Protection. This cannot be undone through Clovaya.",
      confirmLabel: "Delete restore point",
      destructive: true,
      details: (
        <div className="confirm-stack">
          <div className="confirm-grid">
            <span>Sequence</span>
            <strong>{point.sequence}</strong>
            <span>Description</span>
            <strong>{point.description}</strong>
            <span>Created</span>
            <strong>{formatDate(point.created)}</strong>
          </div>
        </div>
      ),
      onConfirm: async () => {
        await api.deleteRestorePoint(point.sequence);
        setEntries((current) => current.filter((item) => item.sequence !== point.sequence));
        notify("Restore point deleted.", "success");
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="Keep a way back before a deep clean."
        lede="Create or remove Windows System Restore points. Creating one needs administrator rights and System Protection enabled for the system drive."
        actions={
          <>
            <button className="btn secondary" onClick={load} disabled={loading}>
              <Icon name="refresh" />
              Refresh
            </button>
            <button
              className="btn ghost"
              onClick={() => api.openPath("SystemPropertiesProtection.exe")}
            >
              <Icon name="external" />
              System Protection
            </button>
          </>
        }
      />

      {!isAdmin ? (
        <ToolNote tone="warning" icon="shield">
          Standard user. Creating or deleting a restore point needs administrator rights. Clovaya
          will report the Windows error instead of pretending the change succeeded.
        </ToolNote>
      ) : null}

      <section className="panel create-restore">
        <div>
          <span className="kicker">New service point</span>
          <h2>Create a restore point</h2>
          <p className="muted">
            Use a specific description so the point is easy to identify in Windows.
          </p>
        </div>
        <div className="inline-form">
          <label className="field grow">
            <span>Description</span>
            <input
              value={description}
              onChange={(event) => setDescription(event.target.value)}
              maxLength={120}
              placeholder="Before a deep Clovaya clean"
            />
          </label>
          <button
            className="btn primary"
            onClick={create}
            disabled={creating || !isAdmin || !description.trim()}
          >
            <Icon name="restore" />
            {creating ? "Creating…" : "Create point"}
          </button>
        </div>
      </section>

      <section className="panel tool-panel">
        <div className="panel-head">
          <div>
            <span className="kicker">Reported by Windows</span>
            <h2>Existing restore points</h2>
          </div>
          <span className="panel-stamp">{formatCount(entries.length)} points</span>
        </div>
        <div className="data-table" role="table" aria-label="Restore points">
          <div className="data-row data-head restore-grid" role="row">
            <span role="columnheader">Sequence</span>
            <span role="columnheader">Description</span>
            <span role="columnheader">Created</span>
            <span role="columnheader">Type</span>
            <span role="columnheader">Action</span>
          </div>
          {entries.map((point) => (
            <div className="data-row restore-grid" role="row" key={point.sequence}>
              <span role="cell" className="num">{point.sequence}</span>
              <span role="cell" className="data-primary">
                <strong>{point.description || "No description"}</strong>
              </span>
              <span role="cell">{formatShortDate(point.created)}</span>
              <span role="cell">{point.kind || "—"}</span>
              <span role="cell" className="row-actions">
                <button className="text-button" onClick={() => remove(point)} disabled={!isAdmin}>
                  Delete
                </button>
              </span>
            </div>
          ))}
        </div>
        {loading ? <p className="loading-line">Reading System Restore points…</p> : null}
        {!loading && entries.length === 0 ? (
          <p className="muted">No restore points were reported. System Protection may be off.</p>
        ) : null}
      </section>

      <ToolNote>
        A restore point is not a file backup. It can restore system files and some settings, but not
        personal documents. Clovaya still asks you to review file evidence before removal.
      </ToolNote>
    </div>
  );
}
