import { useId } from "react";
import type { HealthPayload, SystemInfo } from "../types";
import { formatBytes, formatCount, formatPercent, healthGroupLabel } from "../format";
import { Icon } from "./ui";

export function Cutaway({
  health,
  system,
  onSelect,
}: {
  health: HealthPayload | null;
  system: SystemInfo | null;
  onSelect: (group: "privacy" | "space" | "advanced") => void;
}) {
  const baseId = useId().replace(/:/g, "");
  const gridId = `grid-${baseId}`;
  const hatchId = `hatch-${baseId}`;
  const privacy = health?.summary.privacy_bytes ?? 0;
  const space = health?.summary.space_bytes ?? 0;
  const registry = health?.registry_issues ?? 0;
  const startup = health?.startup_items ?? 0;

  const drive = system?.drives.find((item) => item.is_system) ?? system?.drives[0];
  const total = drive?.total_bytes ?? 0;
  const free = drive?.free_bytes ?? 0;
  const identified = health?.summary.report.total_bytes ?? 0;
  const other = Math.max(0, total - free - identified);
  const identifiedClamped = Math.min(identified, Math.max(0, total - free));
  const freeClamped = total > 0 ? free : 0;
  const otherClamped = Math.max(0, total - free - identifiedClamped);

  return (
    <div className="cutaway-block">
      <svg
        className="cutaway"
        viewBox="0 0 760 350"
        role="img"
        aria-label={
          health
            ? `Service cutaway. Privacy traces: ${formatBytes(privacy)} across ${formatCount(health.summary.privacy_items)} items. File space: ${formatBytes(space)} across ${formatCount(health.summary.space_items)} items. Registry: ${formatCount(registry)} issues.`
            : "Service cutaway. No measurements yet. Run a system check to fill the instrument."
        }
      >
        <defs>
          <pattern id={gridId} width="16" height="16" patternUnits="userSpaceOnUse">
            <path d="M.5 0v16M0 .5h16" fill="none" stroke="#D9DDD6" strokeWidth="0.6" />
          </pattern>
          <pattern
            id={hatchId}
            width="6"
            height="6"
            patternUnits="userSpaceOnUse"
            patternTransform="rotate(45)"
          >
            <line x1="0" y1="0" x2="0" y2="6" stroke="#B8BFB6" strokeWidth="1" />
          </pattern>
        </defs>

        <rect x="0" y="0" width="760" height="350" fill={`url(#${gridId})`} opacity="0.42" />
        <text x="36" y="28" className="svg-kicker">
          SECTION A–A / CHASSIS OPEN
        </text>
        <text x="746" y="28" textAnchor="end" className="svg-kicker">
          LIVE READ / NOT TO SCALE
        </text>

        <rect x="18" y="42" width="12" height="284" fill="#E2E5DF" stroke="#161A1D" strokeWidth="1.1" />
        <circle cx="24" cy="64" r="2.5" fill="none" stroke="#161A1D" />
        <path d="M21 286h6M21 294h6M21 302h6" stroke="#7A827A" />

        <rect
          x="30"
          y="42"
          width="404"
          height="284"
          fill={`url(#${hatchId})`}
          stroke="#161A1D"
          strokeWidth="1.4"
        />
        <rect x="42" y="54" width="380" height="260" fill="#F7F8F5" stroke="#B8BFB6" strokeWidth="1" strokeDasharray="5 4" />

        <rect x="42" y="54" width="380" height="78" fill="#F7F8F5" stroke="#1F4FA8" strokeWidth="1.2" />
        <text x="56" y="74" className="svg-label">01 / PRIVACY TRACES</text>
        <text x="56" y="102" className="svg-value">{health ? formatBytes(privacy) : "—"}</text>
        <text x="190" y="102" className="svg-meta">
          {health ? `${formatCount(health.summary.privacy_items)} items` : "not measured"}
        </text>
        <text x="318" y="70" className="svg-meta">CACHE BAY</text>
        <g stroke="#1F4FA8" strokeWidth="1" fill="#F3F4F1">
          <rect x="318" y="77" width="86" height="12" />
          <rect x="318" y="94" width="86" height="12" />
          <rect x="318" y="111" width="86" height="12" />
        </g>
        <g stroke="#7A827A" strokeWidth="1">
          <path d="M328 83h22M328 100h22M328 117h22" />
          <path d="M386 80v6M386 97v6M386 114v6" />
        </g>

        <rect x="42" y="132" width="380" height="96" fill="#F7F8F5" stroke="#1F4FA8" strokeWidth="1.2" />
        <text x="56" y="152" className="svg-label">02 / FILE SPACE</text>
        <text x="56" y="180" className="svg-value">{health ? formatBytes(space) : "—"}</text>
        <text x="56" y="198" className="svg-meta">
          {health ? `${formatCount(health.summary.space_items)} temporary and leftover items` : "not measured"}
        </text>
        <text x="304" y="145" className="svg-meta">DRIVE BAY</text>
        <g fill="#F3F4F1" stroke="#1F4FA8" strokeWidth="1">
          <rect x="304" y="151" width="96" height="63" />
          <circle cx="331" cy="182" r="17" />
          <circle cx="331" cy="182" r="4" />
          <path d="M331 165v13l12 8" fill="none" />
          <path d="M374 160v45M382 160v45" />
        </g>
        <g fill="#7A827A">
          <circle cx="312" cy="159" r="1.4" />
          <circle cx="392" cy="159" r="1.4" />
          <circle cx="312" cy="206" r="1.4" />
          <circle cx="392" cy="206" r="1.4" />
        </g>

        <rect x="42" y="228" width="380" height="86" fill="#F7F8F5" stroke="#1F4FA8" strokeWidth="1.2" />
        <text x="56" y="248" className="svg-label">03 / REGISTRY</text>
        <text x="56" y="276" className="svg-value">{health ? formatCount(registry) : "—"}</text>
        <text x="56" y="294" className="svg-meta">{health ? "issues to review" : "not measured"}</text>
        <text x="304" y="241" className="svg-meta">LOGIC BOARD</text>
        <g fill="#F3F4F1" stroke="#1F4FA8" strokeWidth="1">
          <rect x="304" y="247" width="96" height="59" />
          <rect x="318" y="261" width="22" height="22" />
          <rect x="350" y="255" width="8" height="34" />
          <rect x="362" y="255" width="8" height="34" />
          <path d="M340 272h10M340 266h10M340 278h10" fill="none" />
          <path d="M318 283h44M318 291h30" fill="none" />
        </g>
        <g fill="#7A827A">
          <circle cx="312" cy="255" r="1.4" />
          <circle cx="392" cy="255" r="1.4" />
          <circle cx="312" cy="298" r="1.4" />
          <circle cx="392" cy="298" r="1.4" />
        </g>

        <path d="M414 128c-8 0-8 12-8 24v48c0 16 0 20-8 20" fill="none" stroke="#1F4FA8" strokeWidth="1.1" />
        <g fill="#161A1D">
          <circle cx="50" cy="132" r="1.8" />
          <circle cx="414" cy="132" r="1.8" />
          <circle cx="50" cy="228" r="1.8" />
          <circle cx="414" cy="228" r="1.8" />
        </g>

        <rect x="440" y="42" width="58" height="284" fill="#F7F8F5" stroke="#161A1D" strokeWidth="1.2" />
        <text x="446" y="60" className="svg-kicker">LIVE PORTS</text>
        <g stroke="#1F4FA8" strokeWidth="1.1" fill="none">
          <path d="M422 93h30M422 181h30M422 269h30" />
        </g>
        <g fill="#1F4FA8">
          <circle cx="422" cy="93" r="2" />
          <circle cx="422" cy="181" r="2" />
          <circle cx="422" cy="269" r="2" />
        </g>
        <g fill="#F3F4F1" stroke="#1F4FA8" strokeWidth="1.2">
          <rect x="452" y="80" width="28" height="26" />
          <rect x="452" y="168" width="28" height="26" />
          <rect x="452" y="256" width="28" height="26" />
        </g>
        <text x="466" y="97" textAnchor="middle" className="svg-port">01</text>
        <text x="466" y="185" textAnchor="middle" className="svg-port">02</text>
        <text x="466" y="273" textAnchor="middle" className="svg-port">03</text>

        <g>
          <rect x="514" y="42" width="232" height="126" fill="#F7F8F5" stroke="#161A1D" strokeWidth="1.1" />
          <text x="528" y="62" className="svg-label">LOCAL INSTRUMENT</text>
          <text x="528" y="82" className="svg-meta">No upload path.</text>
          <text x="528" y="98" className="svg-meta">No background clean.</text>
          <text x="528" y="114" className="svg-meta">Read-only until reviewed.</text>
          <path d="M528 134h72" stroke="#2F6B4F" strokeWidth="2" />
          <rect x="610" y="127" width="14" height="14" fill="#2F6B4F" />
        </g>
        <g>
          <rect x="514" y="180" width="232" height="146" fill="#F7F8F5" stroke="#161A1D" strokeWidth="1.1" />
          <text x="528" y="200" className="svg-label">STARTUP LOAD</text>
          <text x="528" y="232" className="svg-value">{health ? formatCount(startup) : "—"}</text>
          <text x="528" y="250" className="svg-meta">enabled entries</text>
          <path d="M528 266h108" stroke="#D9DDD6" />
          <text x="528" y="284" className="svg-meta">Report only in this build.</text>
          <text x="528" y="300" className="svg-meta">Nothing is disabled from here.</text>
        </g>

        <g transform="translate(514 342)">
          <circle cx="4" cy="-4" r="3" fill="#2F6B4F" />
          <text x="14" y="0" className="svg-meta">Live values, read-only until review</text>
        </g>
      </svg>

      <div className="callout-grid">
        <button
          className="callout"
          onClick={() => onSelect("privacy")}
          disabled={!health}
          aria-label={
            health
              ? `Review privacy evidence: ${formatBytes(privacy)} across ${formatCount(health.summary.privacy_items)} items`
              : "Privacy evidence is not measured yet"
          }
        >
          <span className="callout-number">01</span>
          <span className="callout-copy">
            <span className="callout-label">{healthGroupLabel("privacy")}</span>
            <strong>{health ? formatBytes(privacy) : "Not measured"}</strong>
            <span className="callout-meta">
              {health ? `${formatCount(health.summary.privacy_items)} browser and session items` : "Run a check first"}
            </span>
          </span>
          <Icon name="arrow" size={18} />
        </button>
        <button
          className="callout"
          onClick={() => onSelect("space")}
          disabled={!health}
          aria-label={
            health
              ? `Review space evidence: ${formatBytes(space)} across ${formatCount(health.summary.space_items)} items`
              : "Space evidence is not measured yet"
          }
        >
          <span className="callout-number">02</span>
          <span className="callout-copy">
            <span className="callout-label">{healthGroupLabel("space")}</span>
            <strong>{health ? formatBytes(space) : "Not measured"}</strong>
            <span className="callout-meta">
              {health ? `${formatCount(health.summary.space_items)} temporary and leftover items` : "Run a check first"}
            </span>
          </span>
          <Icon name="arrow" size={18} />
        </button>
        <button
          className="callout"
          onClick={() => onSelect("advanced")}
          disabled={!health}
          aria-label={
            health
              ? `Review advanced evidence: ${formatCount(registry)} registry issues and ${formatCount(startup)} startup entries`
              : "Advanced evidence is not measured yet"
          }
        >
          <span className="callout-number">03</span>
          <span className="callout-copy">
            <span className="callout-label">Advanced</span>
            <strong>{health ? `${formatCount(registry)} registry` : "Not measured"}</strong>
            <span className="callout-meta">
              {health ? `${formatCount(startup)} startup entries. Fixes take a backup.` : "Run a check first"}
            </span>
          </span>
          <Icon name="arrow" size={18} />
        </button>
      </div>

      <div className="storage-band" aria-label={drive ? `${drive.name} storage composition` : "Storage composition unavailable"}>
        <div className="storage-head">
          <span className="kicker">System disk</span>
          <span>{drive ? `${drive.name} · ${formatBytes(total)}` : "Storage unavailable"}</span>
        </div>
        {drive && total > 0 ? (
          <>
            <div className="storage-bar" role="img" aria-label={`${formatBytes(other)} other used, ${formatBytes(identifiedClamped)} identified, ${formatBytes(freeClamped)} free`}>
              <span className="storage-other" style={{ width: `${formatPercent(otherClamped, total)}` }} />
              <span className="storage-identified" style={{ width: `${formatPercent(identifiedClamped, total)}` }} />
              <span className="storage-free" style={{ width: `${formatPercent(freeClamped, total)}` }} />
            </div>
            <div className="storage-legend">
              <span><i className="swatch swatch-other" />Other used {formatBytes(otherClamped)}</span>
              <span><i className="swatch swatch-identified" />Identified {formatBytes(identifiedClamped)}</span>
              <span><i className="swatch swatch-free" />Free {formatBytes(freeClamped)}</span>
            </div>
          </>
        ) : (
          <p className="muted">The system disk could not be read.</p>
        )}
      </div>
    </div>
  );
}
