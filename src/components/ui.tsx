import {
  useEffect,
  useId,
  useRef,
  type ReactNode,
} from "react";
import { riskLabel } from "../format";

const paths: Record<string, ReactNode> = {
  health: (
    <>
      <path d="M3 12h4l2.2-5 3.6 10 2.2-5H21" />
    </>
  ),
  clean: (
    <>
      <path d="M5 4h9l2 4H7L5 4Z" />
      <path d="M9 8v5M9 13l-2 7M9 13l3 7M4 20h11" />
    </>
  ),
  registry: (
    <>
      <path d="M4 5h16v4H4zM4 13h16v6H4z" />
      <path d="M8 7h.01M8 16h.01M12 16h5" />
    </>
  ),
  tools: (
    <>
      <path d="M14.5 5.5a4 4 0 0 0-5.2 5.2L4 16v4h4l5.3-5.3a4 4 0 0 0 5.2-5.2l-2.6 2.6-2.4-2.4 2.6-2.6h.4Z" />
    </>
  ),
  settings: (
    <>
      <circle cx="12" cy="12" r="3" />
      <path d="M12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M19.1 4.9l-1.4 1.4M6.3 17.7l-1.4 1.4" />
    </>
  ),
  log: (
    <>
      <path d="M5 3h11l3 3v15H5z" />
      <path d="M16 3v4h4M8 11h8M8 15h8M8 7h3" />
    </>
  ),
  search: (
    <>
      <circle cx="10.5" cy="10.5" r="6.5" />
      <path d="m15.5 15.5 5 5" />
    </>
  ),
  chevron: <path d="m8 10 4 4 4-4" />,
  arrow: <path d="M4 12h15M14 7l5 5-5 5" />,
  check: <path d="m4 12 5 5L20 6" />,
  close: <path d="M5 5l14 14M19 5 5 19" />,
  warning: (
    <>
      <path d="M12 3 2 20h20L12 3Z" />
      <path d="M12 9v5M12 17h.01" />
    </>
  ),
  info: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v6M12 7h.01" />
    </>
  ),
  shield: (
    <>
      <path d="M12 3 4 6v6c0 4.5 3.4 7.5 8 9 4.6-1.5 8-4.5 8-9V6l-8-3Z" />
      <path d="m8.5 12 2.2 2.2 4.8-5" />
    </>
  ),
  folder: (
    <>
      <path d="M3 6h7l2 2h9v11H3z" />
    </>
  ),
  play: <path d="M8 5v14l11-7L8 5Z" />,
  stop: <rect x="6" y="6" width="12" height="12" />,
  refresh: (
    <>
      <path d="M20 7v5h-5M4 17v-5h5" />
      <path d="M6.1 8a7 7 0 0 1 11.7-1L20 12M4 12l2.2 5a7 7 0 0 0 11.7-1" />
    </>
  ),
  external: (
    <>
      <path d="M14 4h6v6M20 4l-9 9" />
      <path d="M19 14v6H4V5h6" />
    </>
  ),
  download: (
    <>
      <path d="M12 3v12M7 10l5 5 5-5" />
      <path d="M4 20h16" />
    </>
  ),
  monitor: (
    <>
      <rect x="3" y="4" width="18" height="12" />
      <path d="M9 20h6M12 16v4M6 12l3-3 2 2 3-4 2 5" />
    </>
  ),
  cpu: (
    <>
      <rect x="6" y="6" width="12" height="12" />
      <path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4" />
      <rect x="9" y="9" width="6" height="6" />
    </>
  ),
  disk: (
    <>
      <circle cx="12" cy="12" r="9" />
      <circle cx="12" cy="12" r="2" />
      <path d="M12 3v7M18 18l-5-5" />
    </>
  ),
  duplicate: (
    <>
      <rect x="3" y="3" width="12" height="12" />
      <rect x="9" y="9" width="12" height="12" />
    </>
  ),
  startup: (
    <>
      <path d="M12 3v9" />
      <path d="M6.5 6.5a8 8 0 1 0 11 0" />
    </>
  ),
  plugin: (
    <>
      <path d="M9 3v5H5v4H2v5h7v-5h6v5h7v-5h-3V8h-4V3H9Z" />
    </>
  ),
  restore: (
    <>
      <path d="M4 5v5h5" />
      <path d="M5.5 12a7 7 0 1 0 2-5L4 10" />
      <path d="M12 8v5l3 2" />
    </>
  ),
  wipe: (
    <>
      <path d="M4 4h16v16H4z" />
      <path d="m4 4 16 16M20 4 4 20" />
    </>
  ),
  software: (
    <>
      <path d="M4 5h16v14H4z" />
      <path d="M8 9l3 3-3 3M13 15h4" />
    </>
  ),
  driver: (
    <>
      <rect x="3" y="7" width="18" height="10" />
      <path d="M7 17v3M17 17v3M7 4v3M17 4v3M8 11h8" />
    </>
  ),
  cloud: (
    <>
      <path d="M7 18h10a4 4 0 0 0 .6-7.9A6 6 0 0 0 6.2 9.2 4.5 4.5 0 0 0 7 18Z" />
    </>
  ),
  plus: <path d="M12 5v14M5 12h14" />,
  minus: <path d="M5 12h14" />,
  eye: (
    <>
      <path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12Z" />
      <circle cx="12" cy="12" r="2.5" />
    </>
  ),
  pause: (
    <>
      <path d="M8 5v14M16 5v14" />
    </>
  ),
};

export type IconName = keyof typeof paths;

export function Icon({
  name,
  size = 16,
  className,
}: {
  name: IconName;
  size?: number;
  className?: string;
}) {
  return (
    <svg
      aria-hidden="true"
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="square"
      strokeLinejoin="miter"
    >
      {paths[name]}
    </svg>
  );
}

export function RiskBadge({ risk }: { risk: string }) {
  return (
    <span className={`risk risk-${risk}`}>
      <span className="risk-square" aria-hidden="true" />
      {riskLabel(risk)}
    </span>
  );
}

export function Dot({
  tone = "green",
  label,
}: {
  tone?: "green" | "orange" | "blue" | "muted";
  label: string;
}) {
  return (
    <span className={`status-dot status-${tone}`}>
      <i aria-hidden="true" />
      {label}
    </span>
  );
}

export function EmptyState({
  title,
  children,
  action,
}: {
  title: string;
  children: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="empty-state">
      <div className="empty-rule" aria-hidden="true" />
      <h3>{title}</h3>
      <div className="empty-copy">{children}</div>
      {action ? <div className="empty-action">{action}</div> : null}
    </div>
  );
}

export function Modal({
  eyebrow,
  title,
  children,
  footer,
  onClose,
  wide = false,
  drawer = false,
}: {
  eyebrow?: string;
  title: string;
  children: ReactNode;
  footer?: ReactNode;
  onClose: () => void;
  wide?: boolean;
  drawer?: boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();

  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const node = ref.current;
    node?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
      if (event.key !== "Tab" || !node) return;
      const focusable = Array.from(
        node.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ).filter((element) => element.offsetParent !== null);
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      previous?.focus();
    };
  }, [onClose]);

  return (
    <div
      className={`modal-scrim ${drawer ? "drawer-scrim" : ""}`}
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className={`modal ${wide ? "modal-wide" : ""} ${drawer ? "drawer" : ""}`}
      >
        <header className="modal-head">
          <div>
            <h2 id={titleId}>{title}</h2>
            {eyebrow ? <p className="modal-meta">{eyebrow}</p> : null}
          </div>
          <button className="icon-button" onClick={onClose} aria-label="Close">
            <Icon name="close" />
          </button>
        </header>
        <div className="modal-body">{children}</div>
        {footer ? <footer className="modal-foot">{footer}</footer> : null}
      </div>
    </div>
  );
}

export function Toast({
  message,
  tone,
  onClose,
}: {
  message: string;
  tone: "info" | "success" | "error";
  onClose: () => void;
}) {
  return (
    <div className={`toast toast-${tone}`} role={tone === "error" ? "alert" : "status"}>
      <span className="toast-mark" aria-hidden="true">
        <Icon name={tone === "error" ? "warning" : tone === "success" ? "check" : "info"} />
      </span>
      <p>{message}</p>
      <button className="icon-button" onClick={onClose} aria-label="Dismiss message">
        <Icon name="close" />
      </button>
    </div>
  );
}

export function ConfirmDialog({
  title,
  consequence,
  details,
  confirmLabel,
  destructive = false,
  busy = false,
  onCancel,
  onConfirm,
  onClose,
}: {
  title: string;
  consequence: string;
  details?: ReactNode;
  confirmLabel: string;
  destructive?: boolean;
  busy?: boolean;
  onCancel?: () => void;
  onConfirm: () => void;
  onClose: () => void;
}) {
  // While a busy dialog offers Stop, closing it (X / Escape) must also stop the
  // work: dismissing mid-run otherwise leaves the operation running invisibly.
  const handleClose = () => {
    if (busy && onCancel) {
      onCancel();
    }
    onClose();
  };
  return (
    <Modal
      title={title}
      onClose={handleClose}
      footer={
        <>
          <button
            className="btn ghost"
            onClick={busy && onCancel ? onCancel : onClose}
            disabled={busy && !onCancel}
          >
            {busy && onCancel ? "Stop" : "Cancel"}
          </button>
          <button
            className={`btn ${destructive ? "danger" : "primary"}`}
            onClick={onConfirm}
            disabled={busy}
          >
            {busy ? "Working…" : confirmLabel}
          </button>
        </>
      }
    >
      <p className="confirm-lead">{consequence}</p>
      {details ? <div className="confirm-details">{details}</div> : null}
    </Modal>
  );
}
