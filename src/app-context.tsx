import { createContext, useContext, type ReactNode } from "react";
import type {
  Bootstrap,
  CleanPayload,
  HealthPayload,
  MonitorSnapshot,
  SaveSettingsResult,
  ScanReport,
  Settings,
  View,
} from "./types";

export type ToolId =
  | "uninstaller"
  | "startup"
  | "disk"
  | "duplicates"
  | "plugins"
  | "restore"
  | "wipe"
  | "software"
  | "drivers"
  | "monitor"
  | "cloud"
  | "processes"
  | "largefiles"
  | "emptyfolders"
  | "portable"
  | "maintenance"
  | "sysmanagers"
  | "quarantine"
  | "systemhealth"
  | "privacy"
  | "security"
  | "scanhistory"
  | "ruleauthoring";

export type ToastTone = "info" | "success" | "error";

export interface ConfirmSpec {
  title: string;
  consequence: string;
  details?: ReactNode;
  confirmLabel: string;
  destructive?: boolean;
  onConfirm: () => Promise<void> | void;
}

export interface ReviewOptions {
  group?: string;
  title?: string;
}

export interface AppContextValue {
  bootstrap: Bootstrap;
  settings: Settings;
  health: HealthPayload | null;
  lastClean: CleanPayload | null;
  customScan: ScanReport | null;
  monitor: MonitorSnapshot;
  /** High or critical indicators left over from the last security review. */
  securityAlert: number;
  refreshSecurityAlert: () => Promise<void>;
  busy: string | null;
  setBusy: (busy: string | null) => void;
  isAdmin: boolean;
  view: View;
  tool: ToolId;
  navigate: (view: View) => void;
  setTool: (tool: ToolId) => void;
  setHealth: (health: HealthPayload | null) => void;
  setCustomScan: (report: ScanReport | null) => void;
  setLastClean: (report: CleanPayload | null) => void;
  setMonitor: (snapshot: MonitorSnapshot) => void;
  saveSettings: (next: Settings) => Promise<SaveSettingsResult>;
  patchSettings: (patch: Partial<Settings>) => void;
  refreshBootstrap: () => Promise<void>;
  notify: (message: string, tone?: ToastTone) => void;
  confirm: (spec: ConfirmSpec) => void;
  openReview: (scan: ScanReport, options?: ReviewOptions) => void;
}

export const AppContext = createContext<AppContextValue | null>(null);

export function useApp() {
  const value = useContext(AppContext);
  if (!value) {
    throw new Error("useApp must be used inside the Clovaya app shell.");
  }
  return value;
}
