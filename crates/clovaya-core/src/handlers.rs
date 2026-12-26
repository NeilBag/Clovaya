use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::browser;
use crate::model::Risk;
use crate::paths;
use crate::util;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpecialItem {
    pub display: String,
    pub path: Option<String>,
    pub bytes: u64,
    pub items: u64,
    pub handler: String,
    pub detail: Option<String>,
    pub risk: Risk,
    pub locked: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpecialClean {
    pub bytes: u64,
    pub items: u64,
    pub message: String,
}

const KEYS: &[&str] = &[
    "N_TEMP_RECYCLEBIN",
    "N_RECYCLEBIN",
    "N_DNS_CACHE",
    "N_WINDOWS_EVENT_LOGS",
    "N_EVENTLOG",
    "N_RECENT_DOCS",
    "N_JUMP_LISTS",
    "N_THUMBNAIL_CACHE",
    "N_FONT_CACHE",
    "N_SHADER_CACHE",
    "N_PREFETCH",
    "N_WER",
    "N_WINDOWS_UPDATE_CACHE",
    "N_DELIVERY_OPTIMIZATION",
    "N_CLOUD_GOOGLE_DRIVE",
    "N_CLOUD_ONEDRIVE",
    "N_NOTIFICATION_CACHE",
];

pub fn is_supported(key: &str) -> bool {
    let key = key.trim().to_ascii_uppercase();
    if browser::parse_key(&key).is_some() {
        return true;
    }
    KEYS.contains(&key.as_str())
}

pub fn scan(key: &str) -> Result<Vec<SpecialItem>, String> {
    let key = key.trim().to_ascii_uppercase();
    if let Some(_) = browser::parse_key(&key) {
        return Ok(Vec::new());
    }
    match key.as_str() {
        "N_TEMP_RECYCLEBIN" | "N_RECYCLEBIN" => scan_recycle_bin(),
        "N_DNS_CACHE" => Ok(vec![SpecialItem {
            display: "DNS resolver cache".into(),
            path: None,
            bytes: 0,
            items: 1,
            handler: "special_dns".into(),
            detail: Some(
                "Clears the local name-resolution cache. It refills automatically.".into(),
            ),
            risk: Risk::Safe,
            locked: false,
        }]),
        "N_WINDOWS_EVENT_LOGS" | "N_EVENTLOG" => scan_event_logs(),
        "N_RECENT_DOCS" => Ok(dir_items(
            &[r"%APPDATA%\Microsoft\Windows\Recent"],
            "Recent items",
            "special_recent",
            Risk::Caution,
            "Shortcuts to recently opened files. The files themselves are not removed.",
        )),
        "N_JUMP_LISTS" => Ok(dir_items(
            &[
                r"%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations",
                r"%APPDATA%\Microsoft\Windows\Recent\CustomDestinations",
            ],
            "Taskbar jump lists",
            "special_jump_lists",
            Risk::Caution,
            "Recent-file lists attached to taskbar icons. Personal files are untouched.",
        )),
        "N_THUMBNAIL_CACHE" => Ok(thumbnail_items()),
        "N_FONT_CACHE" => Ok(dir_items(
            &[r"%SystemRoot%\ServiceProfiles\LocalService\AppData\Local\FontCache"],
            "Font cache",
            "special_font_cache",
            Risk::Safe,
            "Cached font data. Windows rebuilds it on demand.",
        )),
        "N_SHADER_CACHE" => Ok(dir_items(
            &[
                r"%LOCALAPPDATA%\D3DSCache",
                r"%LOCALAPPDATA%\Microsoft\DirectX Shader Cache",
            ],
            "DirectX shader cache",
            "special_shader_cache",
            Risk::Safe,
            "Cached compiled shaders. Games rebuild them on next launch.",
        )),
        "N_PREFETCH" => Ok(pattern_items(
            r"%SystemRoot%\Prefetch",
            &["*.pf"],
            "Prefetch data",
            "special_prefetch",
            Risk::Safe,
            "Windows application launch traces. Windows rebuilds them over time.",
        )),
        "N_WER" => Ok(dir_items(
            &[
                r"%ProgramData%\Microsoft\Windows\WER\ReportArchive",
                r"%ProgramData%\Microsoft\Windows\WER\ReportQueue",
                r"%LOCALAPPDATA%\Microsoft\Windows\WER",
            ],
            "Windows Error Reporting",
            "special_wer",
            Risk::Safe,
            "Crash-report queues and archives. No application data is removed.",
        )),
        "N_WINDOWS_UPDATE_CACHE" => Ok(dir_items(
            &[r"%SystemRoot%\SoftwareDistribution\Download"],
            "Windows Update download cache",
            "special_update_cache",
            Risk::Caution,
            "Downloaded update packages. Some files may be in use; a reboot may be needed.",
        )),
        "N_DELIVERY_OPTIMIZATION" => Ok(dir_items(
            &[
                r"%SystemRoot%\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
            ],
            "Delivery Optimization cache",
            "special_delivery",
            Risk::Safe,
            "Peer-to-peer update cache. Windows rebuilds it as needed.",
        )),
        "N_CLOUD_GOOGLE_DRIVE" => Ok(google_drive_items()),
        "N_CLOUD_ONEDRIVE" => Ok(onedrive_items()),
        "N_NOTIFICATION_CACHE" => Ok(dir_items(
            &[r"%LOCALAPPDATA%\Microsoft\Windows\Notifications"],
            "Notification cache",
            "special_notifications",
            Risk::Caution,
            "Stored notification history. Current notifications may be cleared.",
        )),
        _ => Err(format!("Unsupported special key: {key}")),
    }
}

pub fn clean(item: &SpecialItem, secure: bool, passes: u32) -> Result<SpecialClean, String> {
    let handler = item.handler.as_str();
    let path = item.path.as_deref().map(Path::new);
    match handler {
        "special_dns" => {
            let out = std::process::Command::new("ipconfig.exe")
                .arg("/flushdns")
                .output()
                .map_err(|e| format!("Could not flush DNS: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(SpecialClean {
                bytes: 0,
                items: 1,
                message: "DNS cache flushed.".into(),
            })
        }
        "special_recycle" => clean_recycle_bin(),
        "special_event_logs" => clean_event_logs(item),
        "special_thumbnail" => {
            let Some(path) = path else {
                return Err("Missing thumbnail cache folder".into());
            };
            delete_matching(path, &["thumbcache_*.db", "iconcache_*.db"], secure, passes)
        }
        "special_prefetch" => {
            let Some(path) = path else {
                return Err("Missing Prefetch folder".into());
            };
            delete_matching(path, &["*.pf"], secure, passes)
        }
        "special_update_cache" | "special_delivery" => {
            let Some(path) = path else {
                return Err("Missing cache folder".into());
            };
            delete_contents(path, secure, passes, item.bytes)
        }
        "special_recent"
        | "special_jump_lists"
        | "special_wer"
        | "special_notifications"
        | "special_cloud_google"
        | "special_cloud_onedrive"
        | "special_font_cache"
        | "special_shader_cache" => {
            let Some(path) = path else {
                return Err("Missing cache folder".into());
            };
            delete_contents(path, secure, passes, item.bytes)
        }
        _ => Err(format!("Unknown special handler: {handler}")),
    }
}

pub fn clean_browser(
    item: &browser::BrowserItem,
    allowlist: &[crate::model::CookieEntry],
    secure: bool,
    passes: u32,
) -> Result<SpecialClean, String> {
    let Some(path) = item.path.as_ref() else {
        return Err("Browser item has no path".into());
    };
    let r = browser::clean_item(&item.handler, path, allowlist, secure, passes)?;
    Ok(SpecialClean {
        bytes: r.bytes,
        items: r.items,
        message: r.message,
    })
}

fn scan_recycle_bin() -> Result<Vec<SpecialItem>, String> {
    let script = "$shell = New-Object -ComObject Shell.Application; $bin = $shell.Namespace(10); $items = @($bin.Items()); $size = 0; foreach ($i in $items) { $size += [int64]$i.Size }; [pscustomobject]@{count=$items.Count; size=$size} | ConvertTo-Json -Compress";
    let out = util::run_powershell(script).unwrap_or_default();
    let value: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    let count = value.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
    let size = value.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    if count == 0 && size == 0 {
        return Ok(Vec::new());
    }
    Ok(vec![SpecialItem {
        display: "Recycle Bin".into(),
        path: None,
        bytes: size,
        items: count,
        handler: "special_recycle".into(),
        detail: Some("Items you already deleted. Emptying the Recycle Bin makes them unrecoverable by normal means.".into()),
        risk: Risk::Caution,
        locked: false,
    }])
}

fn clean_recycle_bin() -> Result<SpecialClean, String> {
    let before = scan_recycle_bin()
        .ok()
        .and_then(|v| v.first().map(|i| (i.bytes, i.items)))
        .unwrap_or((0, 0));
    let script = "Clear-RecycleBin -Force -ErrorAction Stop";
    util::run_powershell(script)?;
    Ok(SpecialClean {
        bytes: before.0,
        items: before.1,
        message: "Recycle Bin emptied.".into(),
    })
}

fn scan_event_logs() -> Result<Vec<SpecialItem>, String> {
    let script = "$logs = Get-WinEvent -ListLog Application,System -ErrorAction SilentlyContinue; $size = 0; $count = 0; foreach ($l in $logs) { $size += [int64]$l.FileSize; $count += [int64]$l.RecordCount }; [pscustomobject]@{size=$size; count=$count} | ConvertTo-Json -Compress";
    let out = util::run_powershell(script).unwrap_or_default();
    let value: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    let size = value.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    let count = value.get("count").and_then(|v| v.as_u64()).unwrap_or(0);
    if size == 0 && count == 0 {
        return Ok(Vec::new());
    }
    Ok(vec![SpecialItem {
        display: "Application and System event logs".into(),
        path: None,
        bytes: size,
        items: count,
        handler: "special_event_logs".into(),
        detail: Some("Clears the Application and System logs only. Security and audit logs are never touched. Administrator rights are required.".into()),
        risk: Risk::Caution,
        locked: false,
    }])
}

fn clean_event_logs(item: &SpecialItem) -> Result<SpecialClean, String> {
    for log in ["Application", "System"] {
        let out = std::process::Command::new("wevtutil.exe")
            .args(["cl", log])
            .output()
            .map_err(|e| format!("Could not clear {log} log: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "Could not clear {log} log. Administrator rights are required. {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    Ok(SpecialClean {
        bytes: item.bytes,
        items: item.items,
        message: "Application and System event logs cleared.".into(),
    })
}

fn dir_items(
    templates: &[&str],
    label: &str,
    handler: &str,
    risk: Risk,
    detail: &str,
) -> Vec<SpecialItem> {
    let mut out = Vec::new();
    for template in templates {
        let Ok(expanded) = paths::expand_env(template) else {
            continue;
        };
        let path = PathBuf::from(expanded);
        if !path.exists() {
            continue;
        }
        let (bytes, items) = dir_size(&path);
        if bytes == 0 && items == 0 {
            continue;
        }
        out.push(SpecialItem {
            display: if templates.len() == 1 {
                label.to_string()
            } else {
                format!(
                    "{label} — {}",
                    path.file_name().unwrap_or_default().to_string_lossy()
                )
            },
            path: Some(path.to_string_lossy().to_string()),
            bytes,
            items,
            handler: handler.into(),
            detail: Some(detail.into()),
            risk,
            locked: false,
        });
    }
    out
}

fn pattern_items(
    template: &str,
    patterns: &[&str],
    label: &str,
    handler: &str,
    risk: Risk,
    detail: &str,
) -> Vec<SpecialItem> {
    let Ok(expanded) = paths::expand_env(template) else {
        return Vec::new();
    };
    let path = PathBuf::from(expanded);
    if !path.exists() {
        return Vec::new();
    }
    let mut bytes = 0u64;
    let mut items = 0u64;
    if let Ok(entries) = fs::read_dir(&path) {
        for entry in entries.flatten() {
            if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if patterns.iter().any(|p| paths::glob_match(&name, p)) {
                if let Ok(m) = entry.metadata() {
                    bytes = bytes.saturating_add(m.len());
                    items += 1;
                }
            }
        }
    }
    if items == 0 {
        return Vec::new();
    }
    vec![SpecialItem {
        display: label.into(),
        path: Some(path.to_string_lossy().to_string()),
        bytes,
        items,
        handler: handler.into(),
        detail: Some(detail.into()),
        risk,
        locked: false,
    }]
}

fn thumbnail_items() -> Vec<SpecialItem> {
    let mut out = Vec::new();
    for template in [
        r"%LOCALAPPDATA%\Microsoft\Windows\Explorer",
        r"%LOCALAPPDATA%\Microsoft\Windows\Explorer\ThumbCache",
    ] {
        let Ok(expanded) = paths::expand_env(template) else {
            continue;
        };
        let path = PathBuf::from(expanded);
        if !path.exists() {
            continue;
        }
        let mut bytes = 0u64;
        let mut items = 0u64;
        if let Ok(entries) = fs::read_dir(&path) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if paths::glob_match(&name, "thumbcache_*.db")
                    || paths::glob_match(&name, "iconcache_*.db")
                {
                    if let Ok(m) = entry.metadata() {
                        bytes = bytes.saturating_add(m.len());
                        items += 1;
                    }
                }
            }
        }
        if items > 0 {
            out.push(SpecialItem {
                display: "Explorer thumbnail and icon cache".into(),
                path: Some(path.to_string_lossy().to_string()),
                bytes,
                items,
                handler: "special_thumbnail".into(),
                detail: Some(
                    "Cached previews and icons. Explorer rebuilds them as you browse.".into(),
                ),
                risk: Risk::Safe,
                locked: false,
            });
        }
    }
    out
}

fn google_drive_items() -> Vec<SpecialItem> {
    let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) else {
        return Vec::new();
    };
    let base = local.join("Google").join("DriveFS");
    if !base.exists() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for entry in walkdir::WalkDir::new(&base)
        .max_depth(3)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if entry.file_type().is_dir()
            && entry
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("content_cache")
        {
            let (bytes, items) = dir_size(entry.path());
            if bytes > 0 {
                out.push(SpecialItem {
                    display: format!(
                        "Google Drive cache — {}",
                        entry
                            .path()
                            .parent()
                            .and_then(|p| p.file_name())
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| "profile".into())
                    ),
                    path: Some(entry.path().to_string_lossy().to_string()),
                    bytes,
                    items,
                    handler: "special_cloud_google".into(),
                    detail: Some("Local cache for Drive files. Cached files are downloaded again when needed. Nothing is removed from Google Drive.".into()),
                    risk: Risk::Safe,
                    locked: false,
                });
            }
        }
    }
    out
}

fn onedrive_items() -> Vec<SpecialItem> {
    let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) else {
        return Vec::new();
    };
    let base = local.join("Microsoft").join("OneDrive");
    if !base.exists() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for name in ["logs", "setup\\logs"] {
        let path = base.join(name);
        let (bytes, items) = dir_size(&path);
        if bytes > 0 {
            out.push(SpecialItem {
                display: format!("OneDrive cache — {name}"),
                path: Some(path.to_string_lossy().to_string()),
                bytes,
                items,
                handler: "special_cloud_onedrive".into(),
                detail: Some(
                    "Local OneDrive log cache. Files in your OneDrive folder are not touched."
                        .into(),
                ),
                risk: Risk::Safe,
                locked: false,
            });
        }
    }
    out
}

fn dir_size(path: &Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut items = 0u64;
    for entry in walkdir::WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if entry.file_type().is_file() {
            if let Ok(m) = entry.metadata() {
                bytes = bytes.saturating_add(m.len());
                items += 1;
            }
        }
    }
    (bytes, items)
}

fn delete_matching(
    path: &Path,
    patterns: &[&str],
    secure: bool,
    passes: u32,
) -> Result<SpecialClean, String> {
    let mut out = SpecialClean::default();
    let mut errors = Vec::new();
    let Ok(entries) = fs::read_dir(path) else {
        return Err(format!("{}: cannot read folder", path.display()));
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !patterns.iter().any(|p| paths::glob_match(&name, p)) {
            continue;
        }
        let bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        let r = if secure {
            crate::wipe::secure_delete_file(&entry.path(), passes)
        } else {
            fs::remove_file(entry.path()).map_err(|e| e.to_string())
        };
        match r {
            Ok(()) => {
                out.bytes = out.bytes.saturating_add(bytes);
                out.items += 1;
            }
            Err(e) => errors.push(format!("{}: {e}", entry.path().display())),
        }
    }
    if errors.is_empty() {
        out.message = format!("Removed {} files.", out.items);
        Ok(out)
    } else {
        Err(errors.join("; "))
    }
}

fn delete_contents(
    path: &Path,
    secure: bool,
    passes: u32,
    _expected_bytes: u64,
) -> Result<SpecialClean, String> {
    if !path.exists() {
        return Ok(SpecialClean {
            bytes: 0,
            items: 0,
            message: "Nothing left to remove.".into(),
        });
    }
    if paths::is_reparse_point(path) {
        return Err(format!("{} is a reparse point", path.display()));
    }
    let mut out = SpecialClean::default();
    let mut errors = Vec::new();
    for entry in walkdir::WalkDir::new(path)
        .follow_links(false)
        .contents_first(true)
        .into_iter()
        .flatten()
    {
        let p = entry.path();
        if p == path {
            continue;
        }
        if entry.file_type().is_file() {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let r = if secure {
                crate::wipe::secure_delete_file(p, passes)
            } else {
                fs::remove_file(p).map_err(|e| e.to_string())
            };
            match r {
                Ok(()) => {
                    out.bytes = out.bytes.saturating_add(size);
                    out.items += 1;
                }
                Err(e) => errors.push(format!("{}: {e}", p.display())),
            }
        } else if entry.file_type().is_dir() {
            let _ = fs::remove_dir(p);
        }
    }
    if errors.is_empty() {
        out.message = format!("Removed {} files.", out.items);
        Ok(out)
    } else if out.items > 0 {
        out.message = format!(
            "Removed {} files; {} items were in use.",
            out.items,
            errors.len()
        );
        Ok(out)
    } else {
        Err(errors.join("; "))
    }
}
