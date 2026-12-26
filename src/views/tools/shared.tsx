import type { ReactNode } from "react";
import { Icon, type IconName } from "../../components/ui";

export function ToolHeader({
  title,
  lede,
  actions,
}: {
  title: string;
  lede: string;
  actions?: ReactNode;
}) {
  return (
    <section className="page-head compact-head">
      <div className="page-head-copy">
        <h1>{title}</h1>
        <p className="lede">{lede}</p>
      </div>
      {actions ? <div className="head-actions">{actions}</div> : null}
    </section>
  );
}

export function ToolNote({
  tone = "info",
  icon = "info",
  children,
}: {
  tone?: "info" | "warning" | "success";
  icon?: IconName;
  children: ReactNode;
}) {
  return (
    <div className={`tool-note tool-note-${tone}`}>
      <Icon name={icon} />
      <div>{children}</div>
    </div>
  );
}

export function SummaryStrip({
  items,
}: {
  items: { label: string; value: string; detail?: string }[];
}) {
  return (
    <div className="summary-strip">
      {items.map((item) => (
        <div key={item.label}>
          <span className="kicker">{item.label}</span>
          <strong>{item.value}</strong>
          {item.detail ? <span>{item.detail}</span> : null}
        </div>
      ))}
    </div>
  );
}

export function errorText(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}
