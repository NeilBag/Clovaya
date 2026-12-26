import { useEffect, useState } from "react";
import { api, onWinsxsProgress } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { formatBytes, formatCount } from "../../format";
import { ToolHeader, ToolNote, errorText } from "./shared";

export function MaintenanceTool() {
  const { notify, confirm } = useApp();
  const [winsxsOutput, setWinsxsOutput] = useState("");
  const [winsxsLoading, setWinsxsLoading] = useState(false);
  const [winsxsPercent, setWinsxsPercent] = useState(0);
  const [resetBase, setResetBase] = useState(false);
  const [indexSize, setIndexSize] = useState<number | null>(null);
  const [indexLoading, setIndexLoading] = useState(false);
  const [wuLoading, setWuLoading] = useState(false);
  const [shortcuts, setShortcuts] = useState<string[]>([]);
  const [scLoading, setScLoading] = useState(false);

  useEffect(() => {
    if (!winsxsLoading) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void onWinsxsProgress((percent) => {
      if (!disposed) setWinsxsPercent((current) => Math.max(current, percent));
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [winsxsLoading]);

  function cleanWuCache() {
    confirm({
      title: "Clean the Windows Update download cache?",
      consequence:
        "Downloaded update packages in SoftwareDistribution\\Download are deleted. Updates already installed are not removed, but a pending download may need to be fetched again.",
      confirmLabel: "Clean update cache",
      destructive: true,
      onConfirm: async () => {
        setWuLoading(true);
        try {
          const removed = await api.cleanWindowsUpdateCache();
          notify(`Removed ${formatBytes(removed)} of Windows Update download cache.`, "success");
        } finally {
          setWuLoading(false);
        }
      },
    });
  }

  async function runWinsxs() {
    if (resetBase) {
      confirm({
        title: "Reset the component store base?",
        consequence: "Reset Base permanently removes all superseded components. This cannot be undone.",
        confirmLabel: "Reset base",
        destructive: true,
        onConfirm: async () => {
          setWinsxsPercent(0);
          setWinsxsLoading(true);
          try {
            const out = await api.cleanupWinsxs(true);
            setWinsxsOutput(out);
            notify("Component store cleanup finished.", "success");
          } catch (error) {
            notify(errorText(error), "error");
          } finally {
            setWinsxsLoading(false);
          }
        },
      });
      return;
    }
    setWinsxsPercent(0);
    setWinsxsLoading(true);
    try {
      const out = await api.cleanupWinsxs(resetBase);
      setWinsxsOutput(out);
      notify("Component store cleanup finished.", "success");
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setWinsxsLoading(false);
    }
  }

  async function loadIndexSize() {
    try {
      setIndexSize(await api.searchIndexSize());
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  function rebuildIndex() {
    confirm({
      title: "Rebuild the Windows Search index?",
      consequence: "The index is deleted and rebuilt. Search may be slower for a while.",
      confirmLabel: "Rebuild index",
      onConfirm: async () => {
        setIndexLoading(true);
        try {
          const msg = await api.rebuildSearchIndex();
          notify(msg, "success");
          await loadIndexSize();
        } catch (error) {
          notify(errorText(error), "error");
        } finally {
          setIndexLoading(false);
        }
      },
    });
  }

  async function scanShortcuts() {
    setScLoading(true);
    try {
      const roots = ["C:\\Users", "C:\\ProgramData\\Microsoft\\Windows\\Start Menu"];
      const res = await api.findBrokenShortcuts(roots);
      setShortcuts(res);
      notify(`Found ${formatCount(res.length)} broken shortcuts.`, "success");
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setScLoading(false);
    }
  }

  function deleteShortcuts() {
    if (shortcuts.length === 0) return;
    confirm({
      title: `Delete ${shortcuts.length} broken shortcuts?`,
      consequence: "Only shortcuts whose targets are missing are deleted.",
      confirmLabel: "Delete shortcuts",
      destructive: true,
      onConfirm: async () => {
        const removed = await api.deleteBrokenShortcuts(shortcuts);
        if (removed === shortcuts.length) {
          notify(`Removed ${formatCount(removed)} broken shortcuts.`, "success");
          setShortcuts([]);
          return;
        }
        notify(
          `Removed ${formatCount(removed)} of ${formatCount(shortcuts.length)} broken shortcuts. The rest could not be deleted, so the list is being reread.`,
          "info",
        );
        await scanShortcuts();
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="Windows maintenance."
        lede="Clean component stores, rebuild search indexes, and repair broken shortcuts. Elevated operations request permission when run."
      />

      <section className="panel">
        <h3 className="title">Windows Update download cache</h3>
        <p className="tool-note">Removes downloaded update packages in SoftwareDistribution\\Download.</p>
        <button className="btn" onClick={cleanWuCache} disabled={wuLoading}>
          {wuLoading ? <span className="spinner" aria-hidden="true" /> : <Icon name="download" />}
          {wuLoading ? "Cleaning…" : "Clean update cache"}
        </button>
      </section>

      <section className="panel">
        <h3 className="title">Component store (WinSxS)</h3>
        <label className="field">
          <input
            type="checkbox"
            checked={resetBase}
            onChange={(e) => setResetBase(e.target.checked)}
          />{" "}
          <span>Reset base (removes all superseded components; irreversible)</span>
        </label>
        <button className="btn" onClick={runWinsxs} disabled={winsxsLoading}>
          {winsxsLoading ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
          {winsxsLoading ? "Running DISM…" : "Run component cleanup"}
        </button>
        {winsxsLoading && (
          <button
            className="btn ghost"
            onClick={async () => {
              try {
                await api.cancelWinsxs();
                notify("Cancelling DISM cleanup…", "info");
              } catch (error) {
                notify(errorText(error), "error");
              }
            }}
          >
            Cancel
          </button>
        )}
        {winsxsLoading && (
          <div className="winsxs-progress">
            <div
              className="progress-bar"
              role="progressbar"
              aria-label="DISM component cleanup"
              aria-valuenow={winsxsPercent}
              aria-valuemin={0}
              aria-valuemax={100}
            >
              <div style={{ width: `${winsxsPercent}%` }} />
            </div>
            <p className="muted">
              {winsxsPercent > 0 ? `${winsxsPercent}% reported` : "Waiting for DISM to report a percentage"} — DISM writes progress to its own log, so the bar can pause
              while it inspects the component store.
            </p>
          </div>
        )}
        {winsxsOutput && <pre className="code-block">{winsxsOutput}</pre>}
      </section>

      <section className="panel">
        <h3 className="title">Windows Search index</h3>
        <p className="tool-note">
          Index size: {indexSize === null ? "—" : formatBytes(indexSize)}.
        </p>
        <button className="btn ghost" onClick={loadIndexSize}>Check size</button>
        <button className="btn" onClick={rebuildIndex} disabled={indexLoading}>
          {indexLoading ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
          {indexLoading ? "Rebuilding…" : "Rebuild search index"}
        </button>
      </section>

      <section className="panel">
        <h3 className="title">Broken shortcuts</h3>
        <button className="btn" onClick={scanShortcuts} disabled={scLoading}>
          {scLoading ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
          {scLoading ? "Scanning…" : "Find broken shortcuts"}
        </button>
        {shortcuts.length > 0 && (
          <>
            <p className="tool-note">{formatCount(shortcuts.length)} broken shortcuts found.</p>
            <button className="btn danger" onClick={deleteShortcuts}>
              Remove all broken shortcuts
            </button>
            <ul className="path-list">
              {shortcuts.map((p) => (
                <li key={p} className="path-cell">
                  {p}
                </li>
              ))}
            </ul>
          </>
        )}
      </section>
      <ToolNote>DISM and search-index operations may require administrator rights.</ToolNote>
    </div>
  );
}