import { useEffect, useState } from "react";
import { api } from "../../api";
import { useApp } from "../../app-context";
import { Icon } from "../../components/ui";
import { formatBytes, formatCount, formatDate } from "../../format";
import type { QuarantineBatch } from "../../types";
import { ToolHeader, ToolNote, errorText } from "./shared";

export function QuarantineTool() {
  const { notify, confirm } = useApp();
  const [batches, setBatches] = useState<QuarantineBatch[]>([]);
  const [loading, setLoading] = useState(false);

  async function load() {
    setLoading(true);
    try {
      setBatches(await api.quarantineList());
    } catch (error) {
      notify(errorText(error), "error");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function restore(id: string) {
    try {
      const n = await api.quarantineRestore(id);
      notify(`Restored ${formatCount(n)} files.`, "success");
      await load();
    } catch (error) {
      notify(errorText(error), "error");
    }
  }

  async function purge(id: string) {
    confirm({
      title: "Permanently delete this quarantine batch?",
      consequence: "The quarantined files are deleted permanently and cannot be restored.",
      confirmLabel: "Purge permanently",
      destructive: true,
      onConfirm: async () => {
        await api.quarantinePurge(id);
        notify("Quarantine batch purged.", "success");
        await load();
      },
    });
  }

  async function purgeExpired() {
    confirm({
      title: "Purge expired quarantine batches?",
      consequence: "Batches older than 7 days are deleted permanently. This also runs automatically on launch.",
      confirmLabel: "Purge expired",
      destructive: true,
      onConfirm: async () => {
        await api.quarantineAutoPurge(7);
        notify("Expired quarantine batches purged.", "success");
        await load();
      },
    });
  }

  return (
    <div>
      <ToolHeader
        title="Quarantine and undo."
        lede="Files removed during cleaning are moved here instead of deleted. Restore them within 7 days, or purge to free the space."
      />
      <div className="tool-actions">
        <button className="btn ghost" onClick={load} disabled={loading}>
          {loading ? <span className="spinner" aria-hidden="true" /> : <Icon name="disk" />}
          {loading ? "Loading…" : "Refresh"}
        </button>
        <button className="btn secondary" onClick={purgeExpired}>
          <Icon name="delete" />
          Purge expired (7 days+)
        </button>
      </div>
      {batches.length === 0 ? (
        <p className="tool-note">No quarantined batches.</p>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Batch</th>
                <th>Created</th>
                <th>Files</th>
                <th>Bytes</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {batches.map((b) => {
                const bytes = b.entries.reduce((a, e) => a + e.bytes, 0);
                return (
                  <tr key={b.id}>
                    <td className="path-cell">{b.id}</td>
                    <td>{formatDate(b.created)}</td>
                    <td>{formatCount(b.entries.length)}</td>
                    <td>{formatBytes(bytes)}</td>
                    <td>
                      <button className="btn ghost" onClick={() => restore(b.id)}>
                        Restore
                      </button>
                      <button className="btn danger" onClick={() => purge(b.id)}>
                        Purge
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <ToolNote>Quarantine is on by default (Options). Securely wiped files are not quarantined.</ToolNote>
    </div>
  );
}