import { useApp } from "../app-context";
import { MonitorTool } from "./tools/MonitorTool";
import {
  PluginsTool,
  RestoreTool,
  StartupTool,
  UninstallerTool,
} from "./tools/system-tools";
import { DiskTool, DuplicatesTool, WipeTool } from "./tools/space-tools";
import { CloudTool, DriversTool, SoftwareTool } from "./tools/update-tools";
import { LargeFilesTool } from "./tools/LargeFilesTool";
import { EmptyFoldersTool } from "./tools/EmptyFoldersTool";
import { PortableAppsTool } from "./tools/PortableAppsTool";
import { MaintenanceTool } from "./tools/MaintenanceTool";
import { SystemManagersTool } from "./tools/SystemManagersTool";
import { QuarantineTool } from "./tools/QuarantineTool";
import { SystemHealthTool } from "./tools/SystemHealthTool";
import { PrivacyTool } from "./tools/PrivacyTool";
import { ScanHistoryTool } from "./tools/ScanHistoryTool";
import { RuleAuthoringTool } from "./tools/RuleAuthoringTool";
import { ProcessTool } from "./tools/ProcessTool";
import { SecurityTool } from "./tools/SecurityTool";

export function ToolsView() {
  const { tool } = useApp();
  switch (tool) {
    case "uninstaller":
      return <UninstallerTool />;
    case "startup":
      return <StartupTool />;
    case "disk":
      return <DiskTool />;
    case "duplicates":
      return <DuplicatesTool />;
    case "plugins":
      return <PluginsTool />;
    case "restore":
      return <RestoreTool />;
    case "wipe":
      return <WipeTool />;
    case "software":
      return <SoftwareTool />;
    case "drivers":
      return <DriversTool />;
    case "monitor":
      return <MonitorTool />;
    case "cloud":
      return <CloudTool />;
    case "processes":
      return <ProcessTool />;
    case "largefiles":
      return <LargeFilesTool />;
    case "emptyfolders":
      return <EmptyFoldersTool />;
    case "portable":
      return <PortableAppsTool />;
    case "maintenance":
      return <MaintenanceTool />;
    case "sysmanagers":
      return <SystemManagersTool />;
    case "quarantine":
      return <QuarantineTool />;
    case "systemhealth":
      return <SystemHealthTool />;
    case "privacy":
      return <PrivacyTool />;
    case "security":
      return <SecurityTool />;
    case "scanhistory":
      return <ScanHistoryTool />;
    case "ruleauthoring":
      return <RuleAuthoringTool />;
    default:
      return <UninstallerTool />;
  }
}
