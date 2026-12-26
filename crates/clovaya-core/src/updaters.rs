use std::path::PathBuf;
use std::process::Command;

use crate::model::{
    DriverUpdate, DriverUpdateReport, InstallReport, SoftwarePackage, SoftwareUpdateReport,
    UpdateProgress, WindowsUpdateItem,
};
use crate::util;

/// Invoked with each item's progress state. `emit` is cheap and must not block.
pub type ProgressFn<'a> = dyn Fn(UpdateProgress) + Send + Sync + 'a;

pub fn winget_path() -> Option<PathBuf> {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let p = PathBuf::from(local)
            .join("Microsoft")
            .join("WindowsApps")
            .join("winget.exe");
        if p.exists() {
            return Some(p);
        }
    }
    let out = Command::new("where.exe").arg("winget.exe").output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .map(|s| PathBuf::from(s.trim()))
}

pub fn scan_software() -> SoftwareUpdateReport {
    let mut report = SoftwareUpdateReport {
        source: "winget + Windows Update Agent".into(),
        ..Default::default()
    };
    match scan_winget() {
        Ok(packages) => {
            report.packages = packages;
        }
        Err(e) => {
            report.error = Some(e);
        }
    }
    match scan_windows_updates() {
        Ok(updates) => {
            report.windows_updates = updates;
        }
        Err(e) => {
            let msg = format!("Windows Update: {e}");
            report.output = if report.output.is_empty() {
                msg
            } else {
                format!("{}\n{}", report.output, msg)
            };
        }
    }
    report.available = !report.packages.is_empty() || !report.windows_updates.is_empty();
    report
}

fn scan_winget() -> Result<Vec<SoftwarePackage>, String> {
    let Some(winget) = winget_path() else {
        return Err(
            "winget is not installed. Install App Installer from the Microsoft Store to update desktop programs."
                .into(),
        );
    };
    let output = Command::new(&winget)
        .args([
            "upgrade",
            "--include-unknown",
            "--accept-source-agreements",
            "--disable-interactivity",
        ])
        .output()
        .map_err(|e| format!("Could not run winget: {e}"))?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        if text.contains("No installed package found") {
            return Ok(Vec::new());
        }
        return Err(text.trim().to_string());
    }
    Ok(parse_winget_table(&text))
}

fn parse_winget_table(text: &str) -> Vec<SoftwarePackage> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(header) =
        lines.find(|l| l.contains("Name") && l.contains("Id") && l.contains("Version"))
    else {
        return Vec::new();
    };
    let columns = ["Name", "Id", "Version", "Available", "Source"];
    let positions: Vec<Option<usize>> = columns.iter().map(|name| header.find(name)).collect();
    if positions.iter().any(|p| p.is_none()) {
        return Vec::new();
    }
    let positions: Vec<usize> = positions.into_iter().flatten().collect();
    let mut out = Vec::new();
    for line in lines {
        if line.trim_start().starts_with('-') {
            continue;
        }
        if line.len() < positions[1] {
            continue;
        }
        let slice = |i: usize| -> String {
            let start = positions[i];
            let end = positions.get(i + 1).copied().unwrap_or(line.len());
            if start >= line.len() {
                return String::new();
            }
            line.get(start..end.min(line.len()))
                .unwrap_or("")
                .trim()
                .to_string()
        };
        let name = slice(0);
        let id = slice(1);
        let current = slice(2);
        let available = slice(3);
        let source = slice(4);
        if name.is_empty() || id.is_empty() {
            continue;
        }
        out.push(SoftwarePackage {
            id,
            name,
            current_version: current,
            available_version: available,
            source: if source.is_empty() {
                "winget".into()
            } else {
                source
            },
        });
    }
    out
}

pub fn scan_windows_updates() -> Result<Vec<WindowsUpdateItem>, String> {
    let script = r#"
$ErrorActionPreference = 'Stop'
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $items = @()
  foreach ($u in $result.Updates) {
    $items += [pscustomobject]@{
      id = $u.Identity.UpdateID
      title = $u.Title
      kind = 'Software'
      size = [int64]$u.MaxDownloadSize
      severity = if ($u.MsrcSeverity) { $u.MsrcSeverity } else { 'Unspecified' }
    }
  }
  @($items) | ConvertTo-Json -Compress
} catch {
  Write-Error $_.Exception.Message
  exit 1
}
"#;
    let out = util::run_powershell(script)?;
    if out.trim().is_empty() || out.trim() == "[]" {
        return Ok(Vec::new());
    }
    let value: serde_json::Value = serde_json::from_str(&out)
        .map_err(|e| format!("Could not read Windows Update list: {e}"))?;
    let array = if value.is_array() {
        value.as_array().cloned().unwrap_or_default()
    } else {
        vec![value]
    };
    Ok(array
        .into_iter()
        .filter_map(|v| {
            Some(WindowsUpdateItem {
                id: v.get("id")?.as_str()?.to_string(),
                title: v.get("title")?.as_str()?.to_string(),
                kind: v
                    .get("kind")
                    .and_then(|k| k.as_str())
                    .unwrap_or("Software")
                    .into(),
                size: v.get("size").and_then(|s| s.as_u64()).unwrap_or(0),
                severity: v
                    .get("severity")
                    .and_then(|s| s.as_str())
                    .unwrap_or("Unspecified")
                    .into(),
            })
        })
        .collect())
}

pub fn install_software(ids: &[String], windows_update_ids: &[String]) -> InstallReport {
    install_software_with_progress(ids, windows_update_ids, &|_| {})
}

pub fn install_software_with_progress(
    ids: &[String],
    windows_update_ids: &[String],
    progress: &ProgressFn,
) -> InstallReport {
    let mut report = InstallReport::default();
    let total = ids.len() + windows_update_ids.len();
    let mut index = 0usize;
    let emit = |index: usize, name: &str, status: &str, message: &str| {
        progress(UpdateProgress {
            id: name.to_string(),
            name: name.to_string(),
            index,
            total,
            status: status.to_string(),
            message: message.to_string(),
        });
    };
    if !ids.is_empty() {
        let Some(winget) = winget_path() else {
            report
                .failed
                .push("winget is not installed; desktop program updates were skipped.".into());
            return report;
        };
        for id in ids {
            emit(index, id, "running", "Installing package…");
            let output = Command::new(&winget)
                .args([
                    "upgrade",
                    "--id",
                    id,
                    "--exact",
                    "--silent",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                    "--disable-interactivity",
                ])
                .output();
            match output {
                Ok(out) => {
                    let text = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    if !report.output.is_empty() {
                        report.output.push_str("\n\n");
                    }
                    report.output.push_str(text.trim());
                    if out.status.success() {
                        report.ok += 1;
                        if text.to_ascii_lowercase().contains("restart") {
                            report.requires_reboot = true;
                        }
                        emit(index, id, "ok", "Updated.");
                    } else {
                        let message = text.trim().lines().last().unwrap_or("failed").to_string();
                        report.failed.push(format!("{id}: {message}"));
                        emit(index, id, "failed", &message);
                    }
                }
                Err(e) => {
                    report.failed.push(format!("{id}: {e}"));
                    emit(index, id, "failed", &e.to_string());
                }
            }
            index += 1;
        }
    }
    if !windows_update_ids.is_empty() {
        let mut script = String::from(
            r#"
$ErrorActionPreference = 'Stop'
$ids = @(
"#,
        );
        for (i, id) in windows_update_ids.iter().enumerate() {
            if i > 0 {
                script.push(',');
            }
            script.push_str(&util::ps_quote(id));
        }
        script.push_str(
            r#"
)
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $result.Updates) {
  if ($ids -contains $u.Identity.UpdateID) {
    try { $u.AcceptEula() } catch {}
    $toInstall.Add($u) | Out-Null
  }
}
if ($toInstall.Count -eq 0) { 'No matching Windows updates.'; exit 0 }
$downloader = $session.CreateUpdateDownloader()
$downloader.Updates = $toInstall
$download = $downloader.Download()
if ($download.ResultCode -ne 2) { Write-Error "Download failed ($($download.ResultCode))."; exit 1 }
$installer = $session.CreateUpdateInstaller()
$installer.Updates = $toInstall
$result2 = $installer.Install()
if ($result2.ResultCode -ne 2) { Write-Error "Install failed ($($result2.ResultCode))."; exit 1 }
"reboot=" + $result2.RebootRequired
"#,
        );
        for id in windows_update_ids {
            emit(index, id, "running", "Installing via Windows Update Agent…");
            index += 1;
        }
        match util::run_powershell(&script) {
            Ok(out) => {
                report.ok += windows_update_ids.len() as u64;
                for (offset, id) in windows_update_ids.iter().enumerate() {
                    // The agent installs these as one batch; report per-item ok.
                    emit(
                        total - windows_update_ids.len() + offset,
                        id,
                        "ok",
                        "Installed.",
                    );
                }
                if out.to_ascii_lowercase().contains("reboot=true") {
                    report.requires_reboot = true;
                }
                if !report.output.is_empty() {
                    report.output.push_str("\n\n");
                }
                report.output.push_str(out.trim());
            }
            Err(e) => {
                report.failed.push(format!("Windows Update: {e}"));
                for (offset, id) in windows_update_ids.iter().enumerate() {
                    emit(total - windows_update_ids.len() + offset, id, "failed", &e);
                }
            }
        }
    }
    report
}

/// A pluggable source of driver updates.
///
/// Clovaya ships exactly one provider, [`WindowsUpdateDriverProvider`], backed
/// by the Windows Update Agent driver category. No third-party driver-update
/// catalogue is configured, and `pnputil /add-driver` is never used to install
/// from an arbitrary source. Another implementation can satisfy this trait
/// without changing the call sites.
pub trait DriverUpdateProvider: Send + Sync {
    /// Stable id, e.g. `"windows-update"`.
    fn id(&self) -> &'static str;
    /// Human name shown in the interface.
    fn name(&self) -> &'static str;
    fn scan(&self) -> DriverUpdateReport;
}

/// The default and only shipped driver-update provider.
pub struct WindowsUpdateDriverProvider;

impl DriverUpdateProvider for WindowsUpdateDriverProvider {
    fn id(&self) -> &'static str {
        "windows-update"
    }

    fn name(&self) -> &'static str {
        "Windows Update Agent"
    }

    fn scan(&self) -> DriverUpdateReport {
        scan_drivers_wua()
    }
}

/// Scan using a caller-chosen provider.
pub fn scan_drivers_with(provider: &dyn DriverUpdateProvider) -> DriverUpdateReport {
    provider.scan()
}

pub fn scan_drivers() -> DriverUpdateReport {
    scan_drivers_with(&WindowsUpdateDriverProvider)
}

fn scan_drivers_wua() -> DriverUpdateReport {
    let script = r#"
$ErrorActionPreference = 'Stop'
try {
  $session = New-Object -ComObject Microsoft.Update.Session
  $searcher = $session.CreateUpdateSearcher()
  $result = $searcher.Search("IsInstalled=0 and Type='Driver'")
  $items = @()
  foreach ($u in $result.Updates) {
    $items += [pscustomobject]@{
      id = $u.Identity.UpdateID
      title = $u.Title
      device = if ($u.DriverModel) { $u.DriverModel } else { $u.Title }
      version = if ($u.DriverVerDate) { $u.DriverVerDate.ToString('yyyy-MM-dd') } else { '' }
      date = if ($u.DriverVerDate) { $u.DriverVerDate.ToString('yyyy-MM-dd') } else { '' }
      class = if ($u.DriverClass) { $u.DriverClass } else { 'Other' }
      manufacturer = if ($u.DriverManufacturer) { $u.DriverManufacturer } else { '' }
      hidden = [bool]$u.IsHidden
      optional = [bool]$u.BrowseOnly
    }
  }
  @($items) | ConvertTo-Json -Compress
} catch {
  Write-Error $_.Exception.Message
  exit 1
}
"#;
    let out = match util::run_powershell(script) {
        Ok(o) => o,
        Err(e) => {
            return DriverUpdateReport {
                error: Some(e),
                ..Default::default()
            };
        }
    };
    if out.trim().is_empty() || out.trim() == "[]" {
        return DriverUpdateReport {
            available: false,
            output:
                "Windows Update reported no driver packages for this PC, including the optional \
                     and previously hidden ones it does not offer automatically."
                    .into(),
            ..Default::default()
        };
    }
    let value: serde_json::Value = match serde_json::from_str(&out) {
        Ok(v) => v,
        Err(e) => {
            return DriverUpdateReport {
                error: Some(format!("Could not read driver list: {e}")),
                ..Default::default()
            };
        }
    };
    let array = if value.is_array() {
        value.as_array().cloned().unwrap_or_default()
    } else {
        vec![value]
    };
    let drivers: Vec<DriverUpdate> = array
        .into_iter()
        .filter_map(|v| {
            Some(DriverUpdate {
                id: v.get("id")?.as_str()?.to_string(),
                title: v.get("title")?.as_str()?.to_string(),
                device: v
                    .get("device")
                    .and_then(|s| s.as_str())
                    .unwrap_or("Device")
                    .into(),
                version: v
                    .get("version")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .into(),
                date: v.get("date").and_then(|s| s.as_str()).unwrap_or("").into(),
                class: v
                    .get("class")
                    .and_then(|s| s.as_str())
                    .unwrap_or("Other")
                    .into(),
                manufacturer: v
                    .get("manufacturer")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .into(),
                installed: false,
                optional: v
                    .get("optional")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false),
                hidden: v
                    .get("hidden")
                    .and_then(|value| value.as_bool())
                    .unwrap_or(false),
            })
        })
        .collect();
    let mut drivers = drivers;
    // Ordinary offers first, then optional, then anything previously hidden.
    drivers.sort_by(|a, b| {
        a.hidden
            .cmp(&b.hidden)
            .then_with(|| a.optional.cmp(&b.optional))
            .then_with(|| a.title.cmp(&b.title))
    });
    DriverUpdateReport {
        available: !drivers.is_empty(),
        drivers,
        output: "Driver packages come only from Windows Update. They are signed by Microsoft or the device vendor. Optional and previously hidden driver offers are included and labelled, because Windows does not install those automatically."
            .into(),
        error: None,
    }
}

pub fn install_drivers(ids: &[String]) -> InstallReport {
    install_drivers_with_progress(ids, &|_| {})
}

pub fn install_drivers_with_progress(ids: &[String], progress: &ProgressFn) -> InstallReport {
    let mut report = InstallReport::default();
    let total = ids.len();
    let emit = |index: usize, name: &str, status: &str, message: &str| {
        progress(UpdateProgress {
            id: name.to_string(),
            name: name.to_string(),
            index,
            total,
            status: status.to_string(),
            message: message.to_string(),
        });
    };
    if ids.is_empty() {
        report.failed.push("No drivers were selected.".into());
        return report;
    }
    if !util::is_admin() {
        report.failed.push(
            "Driver installation requires administrator rights. Restart Clovaya elevated and try again."
                .into(),
        );
        return report;
    }
    match crate::tools::create_restore_point("Clovaya before driver update") {
        Ok(msg) => report.output.push_str(&msg),
        Err(e) => report
            .output
            .push_str(&format!("Restore point was not created: {e}")),
    }
    let mut script = String::from(
        r#"
$ErrorActionPreference = 'Stop'
$ids = @(
"#,
    );
    for (i, id) in ids.iter().enumerate() {
        if i > 0 {
            script.push(',');
        }
        script.push_str(&util::ps_quote(id));
    }
    script.push_str(
        r#"
)
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and Type='Driver'")
$toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $result.Updates) {
  if ($ids -contains $u.Identity.UpdateID) {
    try { $u.AcceptEula() } catch {}
    $toInstall.Add($u) | Out-Null
  }
}
if ($toInstall.Count -eq 0) { Write-Error 'No matching driver packages were found.'; exit 1 }
$downloader = $session.CreateUpdateDownloader()
$downloader.Updates = $toInstall
$download = $downloader.Download()
if ($download.ResultCode -ne 2) { Write-Error "Download failed ($($download.ResultCode))."; exit 1 }
$installer = $session.CreateUpdateInstaller()
$installer.Updates = $toInstall
$result2 = $installer.Install()
if ($result2.ResultCode -ne 2) { Write-Error "Install failed ($($result2.ResultCode))."; exit 1 }
"reboot=" + $result2.RebootRequired
"#,
    );
    for id in ids {
        emit(
            ids.iter().position(|other| other == id).unwrap_or(0),
            id,
            "running",
            "Installing driver via Windows Update Agent…",
        );
    }
    match util::run_powershell(&script) {
        Ok(out) => {
            report.ok = ids.len() as u64;
            for (i, id) in ids.iter().enumerate() {
                emit(i, id, "ok", "Installed.");
            }
            if out.to_ascii_lowercase().contains("reboot=true") {
                report.requires_reboot = true;
            }
            report.output.push_str("\n");
            report.output.push_str(out.trim());
            report.output.push_str(
                "\nIf a device stops working, open System Restore and choose the restore point created before this update.",
            );
        }
        Err(e) => {
            report.failed.push(e.clone());
            for (i, id) in ids.iter().enumerate() {
                emit(i, id, "failed", &e);
            }
        }
    }
    report
}
