import { useEffect, useState } from "react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { isTauri } from "./api";
import { Icon } from "./components/ui";
import type { UpdateProgress as ProgressPayload } from "./types";

export function onUpdateProgress(
  handler: (progress: ProgressPayload) => void,
): Promise<UnlistenFn> {
  if (!isTauri()) return Promise.resolve(() => {});
  return listen<ProgressPayload>("update-progress", (event) =>
    handler(event.payload),
  );
}

export interface TrackedItem extends ProgressPayload {
  /** Human-readable name resolved against the scan report. */
  label: string;
}

/**
 * Subscribes to `update-progress` events while an install run is active.
 * Returns the per-item states keyed by id plus an overall summary.
 */
export function useUpdateProgress(active: boolean, names: Map<string, string>) {
  const [items, setItems] = useState<Map<string, TrackedItem>>(new Map());
  const [total, setTotal] = useState(0);

  useEffect(() => {
    if (!active) return;
    let unlisten: UnlistenFn | undefined;
    let disposed = false;
    void onUpdateProgress((progress) => {
      if (disposed) return;
      setTotal(progress.total);
      setItems((current) => {
        const next = new Map(current);
        next.set(progress.id, {
          ...progress,
          label: names.get(progress.id) ?? progress.name,
        });
        return next;
      });
    }).then((fn) => {
      unlisten = fn;
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [active, names]);

  const done = [...items.values()].filter(
    (item) => item.status === "ok" || item.status === "failed",
  ).length;
  const percent = total > 0 ? Math.round((done / total) * 100) : 0;

  return { items, total, done, percent };
}

export function UpdateProgressPanel({
  items,
  total,
  done,
  percent,
  title,
}: {
  items: Map<string, TrackedItem>;
  total: number;
  done: number;
  percent: number;
  title: string;
}) {
  const list = [...items.values()].sort((a, b) => a.index - b.index);
  return (
    <section className="panel install-progress" aria-live="polite">
      <div className="panel-head compact">
        <span className="kicker">{title}</span>
        <span>
          {done} of {total} done · {percent}%
        </span>
      </div>
      <div
        className="progress-bar"
        role="progressbar"
        aria-valuenow={percent}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <div style={{ width: `${percent}%` }} />
      </div>
      <ul className="progress-list">
        {list.map((item) => (
          <li key={item.id} className={`progress-item is-${item.status}`}>
            <span className="progress-status">
              {item.status === "running" && <span className="spinner" aria-hidden="true" />}
              {item.status === "ok" && <Icon name="check" size={14} />}
              {item.status === "failed" && <Icon name="warning" size={14} />}
              {item.status === "queued" && <Icon name="clock" size={14} />}
            </span>
            <span className="progress-copy">
              <strong>{item.label || item.name}</strong>
              <span>{item.message}</span>
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}
