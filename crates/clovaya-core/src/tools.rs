use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use blake3::Hasher;

use crate::model::{
    CloudProvider, CloudReport, ContextMenuEntry, DiskAnalysis, DiskEntry, DiskFile, DriveInfo,
    DuplicateFile, DuplicateGroup, DuplicateReport, EmptyFolderReport, Finding, FindingKind,
    LargeFileReport, MinidumpEntry, PluginEntry, PortableApp, PortableAppsReport, PrivacyTrace,
    ProcessEntry, QuarantineBatch, RestorePoint, Risk, ScheduledTaskEntry, ServiceEntry,
    StartupEntry, SystemInfo, TypeEntry, UninstallEntry,
};
use crate::paths;
use crate::util;

// ---------------------------------------------------------------------------
// System information
// ---------------------------------------------------------------------------

pub fn system_info() -> SystemInfo {
    let mut drives = Vec::new();
    for root in util::logical_drives() {
        let (total, free, kind) = util::drive_space(&root);
        if total == 0 {
            continue;
        }
        let kind_label = match kind {
            2 => "Removable",
            3 => "Fixed",
            4 => "Network",
            5 => "CD-ROM",
            6 => "RAM disk",
            _ => "Drive",
        };
        drives.push(DriveInfo {
            name: format!("{} ({})", kind_label, root.trim_end_matches('\\')),
            mount: root.clone(),
            total_bytes: total,
            free_bytes: free,
            kind: kind_label.into(),
            is_system: util::is_system_drive(&root),
        });
    }
    drives.sort_by_key(|d| !d.is_system);
    SystemInfo {
        hostname: util::hostname(),
        os_name: util::os_version_string(),
        os_version: util::os_version_string(),
        arch: std::env::consts::ARCH.into(),
        is_admin: util::is_admin(),
        user: util::username(),
        app_version: env!("CARGO_PKG_VERSION").into(),
        data_dir: util::app_data_dir().to_string_lossy().to_string(),
        drives,
    }
}

// ---------------------------------------------------------------------------
// Uninstaller
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub fn list_uninstallers() -> Vec<UninstallEntry> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let mut out = Vec::new();
    for (hive, hive_name, path, is_64, view) in [
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            true,
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            false,
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            true,
            KEY_WOW64_64KEY,
        ),
    ] {
        let Ok(root) = WinRegKey::predef(hive).open_subkey_with_flags(path, KEY_READ | view) else {
            continue;
        };
        for name in root.enum_keys().flatten() {
            let Ok(key) = root.open_subkey_with_flags(&name, KEY_READ | view) else {
                continue;
            };
            let display = key
                .get_value::<String, _>("DisplayName")
                .unwrap_or_default();
            if display.trim().is_empty() {
                continue;
            }
            let system_component = key
                .get_value::<u32, _>("SystemComponent")
                .map(|v| v == 1)
                .unwrap_or(false);
            let size_bytes =
                util::parse_size_kb(key.get_value::<String, _>("EstimatedSize").ok().as_deref());
            let size_bytes = if size_bytes == 0 {
                key.get_value::<u32, _>("EstimatedSize")
                    .map(|v| v as u64 * 1024)
                    .unwrap_or(0)
            } else {
                size_bytes
            };
            out.push(UninstallEntry {
                id: util::make_id(&[hive_name, path, &name]),
                name: display,
                publisher: key.get_value::<String, _>("Publisher").unwrap_or_default(),
                version: key
                    .get_value::<String, _>("DisplayVersion")
                    .unwrap_or_default(),
                install_date: util::human_date(
                    &key.get_value::<String, _>("InstallDate")
                        .unwrap_or_default(),
                ),
                size_bytes,
                install_location: key
                    .get_value::<String, _>("InstallLocation")
                    .unwrap_or_default(),
                uninstall_string: key
                    .get_value::<String, _>("UninstallString")
                    .unwrap_or_default(),
                quiet_uninstall_string: key
                    .get_value::<String, _>("QuietUninstallString")
                    .unwrap_or_default(),
                hive: hive_name.into(),
                key: name,
                system_component,
                is_64,
            });
        }
    }
    out.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    out
}

#[cfg(not(windows))]
pub fn list_uninstallers() -> Vec<UninstallEntry> {
    Vec::new()
}

pub fn uninstall(entry: &UninstallEntry, quiet: bool) -> Result<String, String> {
    let command = if quiet && !entry.quiet_uninstall_string.trim().is_empty() {
        entry.quiet_uninstall_string.clone()
    } else {
        entry.uninstall_string.clone()
    };
    if command.trim().is_empty() {
        return Err("This program did not register an uninstall command.".into());
    }
    let (exe, args) = parse_uninstall_command(&command);
    // Expand %ENV% references in both the program path and arguments
    // (MsiExec and some vendor stubs use REG_EXPAND_SZ values).
    let exe = paths::expand_env(&exe).unwrap_or(exe);
    let args: Vec<String> = args
        .iter()
        .map(|arg| paths::expand_env(arg).unwrap_or_else(|_| arg.clone()))
        .collect();
    let mut child = Command::new(&exe)
        .args(&args)
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied || e.kind() == std::io::ErrorKind::NotFound {
                format!(
                    "Could not start the uninstaller for {} ({}). {}",
                    entry.name,
                    exe,
                    if e.kind() == std::io::ErrorKind::NotFound {
                        "The uninstaller file was not found — the program may already be removed."
                    } else {
                        "This uninstaller needs administrator rights. Use “Restart as administrator” in Clovaya, then retry."
                    }
                )
            } else {
                format!("Could not launch uninstaller for {}: {e}", entry.name)
            }
        })?;
    // Give the uninstaller a moment to start. If it exits immediately with a
    // failure code (e.g. elevation denied), say so instead of claiming success.
    std::thread::sleep(std::time::Duration::from_millis(750));
    match child.try_wait() {
        Ok(Some(status)) if !status.success() => Err(format!(
            "The uninstaller for {} exited without starting (code {}). It may need administrator rights — try “Restart as administrator” in Clovaya.",
            entry.name,
            status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".into())
        )),
        Ok(Some(_)) => Ok(format!(
            "The uninstaller for {} already finished. Refresh the list to check.",
            entry.name
        )),
        Ok(None) => Ok(format!(
            "Uninstaller launched for {}. Finish it in its own window.",
            entry.name
        )),
        Err(error) => Err(format!(
            "Could not check the uninstaller for {}: {error}",
            entry.name
        )),
    }
}

/// Splits a registry `UninstallString` into the program path and its
/// arguments. Handles the common shapes: `"C:\path with spaces\uninst.exe" /S`,
/// `C:\path\uninst.exe /S`, and `MsiExec.exe /X{GUID}`.
pub fn parse_uninstall_command(command: &str) -> (String, Vec<String>) {
    let command = command.trim();
    if let Some(rest) = command.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            let exe = rest[..end].to_string();
            let args = split_args(&rest[end + 1..]);
            return (exe, args);
        }
    }
    // Unquoted: the executable ends at the first ".exe" (case-insensitive).
    if let Some(end) = command.to_ascii_lowercase().find(".exe") {
        let exe = command[..end + 4].to_string();
        let args = split_args(&command[end + 4..]);
        return (exe, args);
    }
    // Bare program name with arguments (e.g. MsiExec.exe /X{GUID}).
    let mut parts = command.split_whitespace();
    let exe = parts.next().unwrap_or("").to_string();
    let args: Vec<String> = parts.map(|s| s.to_string()).collect();
    (exe, args)
}

fn split_args(text: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    for ch in text.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        args.push(current);
    }
    args
}

pub fn delete_uninstall_entry(entry: &UninstallEntry) -> Result<(), String> {
    let parent = if entry.is_64 {
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    } else {
        r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
    };
    let path = format!("{}\\{}\\{}", entry.hive, parent, entry.key);
    let out = Command::new("reg.exe")
        .args(["delete", &path, "/f"])
        .output()
        .map_err(|e| format!("Could not run reg.exe: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub fn list_startup() -> Vec<StartupEntry> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let mut out = Vec::new();
    for (hive, hive_name, path, approved_path) in [
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
        ),
    ] {
        let Ok(root) =
            WinRegKey::predef(hive).open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY)
        else {
            continue;
        };
        let approved = WinRegKey::predef(hive)
            .open_subkey_with_flags(approved_path, KEY_READ)
            .ok();
        for (name, _) in root.enum_values().flatten() {
            let Ok(command) = root.get_value::<String, _>(&name) else {
                continue;
            };
            let enabled = approved
                .as_ref()
                .and_then(|k| k.get_raw_value(&name).ok())
                .map(|v| v.bytes.first().map(|b| b & 1 == 0).unwrap_or(true))
                .unwrap_or(true);
            out.push(StartupEntry {
                id: util::make_id(&["startup-reg", hive_name, path, &name]),
                name,
                command: command.clone(),
                location: format!("{hive_name}\\{path}"),
                kind: "registry".into(),
                enabled,
                impact: startup_impact(&command),
                publisher: String::new(),
                source: "Registry Run".into(),
            });
        }
    }
    // Startup folders.
    for (template, label, approved_path) in [
        (
            r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
            "Startup folder (user)",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        ),
        (
            r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
            "Startup folder (all users)",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        ),
    ] {
        let Ok(expanded) = paths::expand_env(template) else {
            continue;
        };
        let dir = PathBuf::from(expanded);
        let approved = WinRegKey::predef(HKEY_CURRENT_USER)
            .open_subkey_with_flags(approved_path, KEY_READ)
            .ok();
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if name.eq_ignore_ascii_case("desktop.ini") {
                    continue;
                }
                let enabled = approved
                    .as_ref()
                    .and_then(|k| k.get_raw_value(&name).ok())
                    .map(|v| v.bytes.first().map(|b| b & 1 == 0).unwrap_or(true))
                    .unwrap_or(true);
                out.push(StartupEntry {
                    id: util::make_id(&["startup-file", &entry.path().to_string_lossy()]),
                    name: name.clone(),
                    command: entry.path().to_string_lossy().to_string(),
                    location: dir.to_string_lossy().to_string(),
                    kind: "file".into(),
                    enabled,
                    impact: "Unrated".into(),
                    publisher: String::new(),
                    source: label.into(),
                });
            }
        }
    }
    out.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
    });
    out
}

#[cfg(not(windows))]
pub fn list_startup() -> Vec<StartupEntry> {
    Vec::new()
}

fn startup_impact(command: &str) -> String {
    let lower = command.to_ascii_lowercase();
    if lower.contains("update")
        || lower.contains("updater")
        || lower.contains("teams")
        || lower.contains("discord")
        || lower.contains("steam")
    {
        "Medium".into()
    } else if lower.contains("security")
        || lower.contains("defender")
        || lower.contains("antivirus")
    {
        "Protected".into()
    } else {
        "Unrated".into()
    }
}

#[cfg(windows)]
pub fn set_startup_enabled(entry: &StartupEntry, enabled: bool) -> Result<(), String> {
    if startup_impact(&entry.command) == "Protected" {
        return Err("Clovaya protects Windows and security startup entries.".into());
    }
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let (hive, path, value_name) = if entry.kind == "registry" {
        let hive = if entry.location.starts_with("HKLM") {
            HKEY_LOCAL_MACHINE
        } else {
            HKEY_CURRENT_USER
        };
        let approved = if entry.location.contains("WOW6432Node") || entry.location.contains("Run32")
        {
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"
        } else {
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
        };
        (hive, approved.to_string(), entry.name.clone())
    } else {
        (
            HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder"
                .to_string(),
            entry.name.clone(),
        )
    };
    let root = WinRegKey::predef(hive)
        .open_subkey_with_flags(&path, KEY_SET_VALUE)
        .or_else(|_| WinRegKey::predef(hive).create_subkey(&path).map(|(k, _)| k))
        .map_err(|e| format!("Could not open StartupApproved: {e}"))?;
    let mut bytes = [0u8; 12];
    bytes[0] = if enabled { 0x02 } else { 0x03 };
    root.set_raw_value(
        &value_name,
        &winreg::RegValue {
            bytes: bytes.to_vec(),
            vtype: REG_BINARY,
        },
    )
    .map_err(|e| format!("Could not update startup approval: {e}"))
}

#[cfg(not(windows))]
pub fn set_startup_enabled(_entry: &StartupEntry, _enabled: bool) -> Result<(), String> {
    Err("Startup management is only available on Windows".into())
}

pub fn delete_startup(entry: &StartupEntry) -> Result<(), String> {
    if startup_impact(&entry.command) == "Protected" {
        return Err("Clovaya protects Windows and security startup entries.".into());
    }
    if entry.kind == "file" {
        fs::remove_file(&entry.command).map_err(|e| e.to_string())
    } else if entry.location.starts_with("HKLM") {
        let path = entry
            .location
            .strip_prefix("HKLM\\")
            .unwrap_or(&entry.location);
        let out = Command::new("reg.exe")
            .args(["delete", &format!("HKLM\\{path}"), "/v", &entry.name, "/f"])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    } else {
        let path = entry
            .location
            .strip_prefix("HKCU\\")
            .unwrap_or(&entry.location);
        let out = Command::new("reg.exe")
            .args(["delete", &format!("HKCU\\{path}"), "/v", &entry.name, "/f"])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
}

// ---------------------------------------------------------------------------
// Browser plugins / extensions
// ---------------------------------------------------------------------------

pub fn list_plugins() -> Vec<PluginEntry> {
    let mut out = Vec::new();
    for profile in crate::browser::all_profiles() {
        match profile.family {
            crate::browser::BrowserFamily::Chromium => {
                out.extend(scan_chromium_extensions(&profile));
            }
            crate::browser::BrowserFamily::Firefox => {
                let path = profile.root.join("extensions.json");
                let Ok(text) = fs::read_to_string(&path) else {
                    continue;
                };
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                    continue;
                };
                let Some(addons) = value.get("addons").and_then(|a| a.as_array()) else {
                    continue;
                };
                for addon in addons {
                    let id = addon.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    if id.is_empty() {
                        continue;
                    }
                    let name = addon
                        .get("defaultLocale")
                        .and_then(|l| l.get("name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or(id);
                    out.push(PluginEntry {
                        id: format!("{}:{}", profile.browser_id, id),
                        browser: profile.browser_name.into(),
                        profile: profile.name.clone(),
                        name: name.into(),
                        version: addon
                            .get("version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .into(),
                        publisher: addon
                            .get("creator")
                            .and_then(|v| v.get("name"))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .into(),
                        enabled: addon
                            .get("active")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false),
                        kind: addon
                            .get("type")
                            .and_then(|v| v.as_str())
                            .unwrap_or("extension")
                            .into(),
                        path: addon
                            .get("path")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .into(),
                        location: profile.root.to_string_lossy().to_string(),
                    });
                }
            }
            crate::browser::BrowserFamily::InternetExplorer => {}
        }
    }
    out.sort_by(|a, b| {
        a.browser.cmp(&b.browser).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
    out
}

fn scan_chromium_extensions(profile: &crate::browser::BrowserProfile) -> Vec<PluginEntry> {
    let mut out = Vec::new();
    let states: HashMap<String, bool> = fs::read_to_string(profile.root.join("Preferences"))
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|value| {
            value
                .get("extensions")
                .and_then(|extensions| extensions.get("settings"))
                .and_then(|settings| settings.as_object())
                .cloned()
        })
        .map(|settings| {
            settings
                .into_iter()
                .filter_map(|(id, extension)| {
                    let state = extension.get("state")?.as_i64()?;
                    Some((id, state == 1))
                })
                .collect()
        })
        .unwrap_or_default();
    let Ok(entries) = fs::read_dir(profile.root.join("Extensions")) else {
        return out;
    };
    for entry in entries.flatten() {
        if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
            continue;
        }
        let id = entry.file_name().to_string_lossy().to_string();
        let Ok(versions) = fs::read_dir(entry.path()) else {
            continue;
        };
        let mut candidates: Vec<PathBuf> = versions
            .flatten()
            .filter(|version| {
                version
                    .file_type()
                    .map(|kind| kind.is_dir())
                    .unwrap_or(false)
            })
            .map(|version| version.path())
            .filter(|version| version.join("manifest.json").exists())
            .collect();
        candidates.sort();
        let Some(path) = candidates.pop() else {
            continue;
        };
        let Ok(text) = fs::read_to_string(path.join("manifest.json")) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let name = localized_extension_name(&manifest, &path).unwrap_or_else(|| id.clone());
        let version = manifest
            .get("version")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let publisher = manifest
            .get("author")
            .and_then(|author| {
                author
                    .get("email")
                    .and_then(|value| value.as_str())
                    .or_else(|| author.as_str())
            })
            .unwrap_or("");
        let enabled = states.get(&id).copied().unwrap_or(true);
        out.push(PluginEntry {
            id: format!("{}:{}:{}", profile.browser_id, profile.name, id),
            browser: profile.browser_name.into(),
            profile: profile.name.clone(),
            name,
            version: version.into(),
            publisher: publisher.into(),
            enabled,
            kind: "Extension".into(),
            path: path.to_string_lossy().to_string(),
            location: profile.root.to_string_lossy().to_string(),
        });
    }
    out
}

fn localized_extension_name(manifest: &serde_json::Value, path: &Path) -> Option<String> {
    let raw = manifest.get("name")?.as_str()?;
    let Some(key) = raw
        .strip_prefix("__MSG_")
        .and_then(|value| value.strip_suffix("__"))
    else {
        return Some(raw.into());
    };
    let locale = manifest
        .get("default_locale")
        .and_then(|value| value.as_str())
        .unwrap_or("en");
    for candidate in [locale, "en", "en_US"] {
        let Ok(text) =
            fs::read_to_string(path.join("_locales").join(candidate).join("messages.json"))
        else {
            continue;
        };
        let Ok(messages) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let message = messages
            .get(key)
            .or_else(|| messages.get(&key.to_ascii_lowercase()))
            .and_then(|message| message.get("message"))
            .and_then(|value| value.as_str());
        if let Some(message) = message {
            return Some(message.into());
        }
    }
    Some(raw.into())
}

// ---------------------------------------------------------------------------
// Disk analyzer
// ---------------------------------------------------------------------------

pub fn analyze_disk(root: &str) -> DiskAnalysis {
    let started = Instant::now();
    let root_path = PathBuf::from(root);
    let mut out = DiskAnalysis {
        root: root.into(),
        ..Default::default()
    };
    if !root_path.exists() {
        out.errors
            .push("The selected folder does not exist.".into());
        return out;
    }
    let mut dir_sizes: HashMap<String, (u64, u64)> = HashMap::new();
    let mut type_sizes: HashMap<String, (u64, u64)> = HashMap::new();
    // (bytes, path, modified) — the ISO date is formatted only for the
    // survivors at the end, not for every file walked (up to 250k).
    let mut largest: Vec<(u64, String, Option<std::time::SystemTime>)> = Vec::new();
    // After the first trim, only files larger than the current 80th largest
    // can still reach the final top 40, so most files never allocate a path
    // string for `largest` at all.
    let mut largest_threshold = 0u64;
    let mut largest_trimmed = false;
    let mut files = 0u64;
    let mut dirs = 0u64;
    for entry in walkdir::WalkDir::new(&root_path)
        .follow_links(false)
        .max_depth(64)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            !skip_disk_dir(e.path())
        })
        .flatten()
    {
        if entry.file_type().is_dir() {
            dirs += 1;
            continue;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        if files >= 250_000 {
            out.truncated = true;
            break;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let size = meta.len();
        files += 1;
        out.total_bytes = out.total_bytes.saturating_add(size);
        let top = entry
            .path()
            .strip_prefix(&root_path)
            .ok()
            .and_then(|p| p.components().next())
            .map(|c| c.as_os_str().to_string_lossy())
            .unwrap_or_else(|| std::borrow::Cow::Borrowed("Files"));
        // Probe by borrowed `&str` first so repeat hits (the common case)
        // never allocate an owned key.
        let entry_dir = match dir_sizes.get_mut(top.as_ref()) {
            Some(value) => value,
            None => dir_sizes.entry(top.into_owned()).or_default(),
        };
        entry_dir.0 = entry_dir.0.saturating_add(size);
        entry_dir.1 += 1;
        let ext_cow = entry
            .path()
            .extension()
            .map(|e| e.to_string_lossy())
            .unwrap_or_default();
        let ext: std::borrow::Cow<'_, str> = if ext_cow.is_empty() {
            std::borrow::Cow::Borrowed("no extension")
        } else if ext_cow.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(ext_cow.to_ascii_lowercase())
        } else {
            ext_cow
        };
        let t = match type_sizes.get_mut(ext.as_ref()) {
            Some(value) => value,
            None => type_sizes.entry(ext.into_owned()).or_default(),
        };
        t.0 = t.0.saturating_add(size);
        t.1 += 1;
        if !largest_trimmed || size > largest_threshold {
            largest.push((
                size,
                entry.path().to_string_lossy().to_string(),
                meta.modified().ok(),
            ));
            if largest.len() > 200 {
                largest.sort_by(|a, b| b.0.cmp(&a.0));
                largest.truncate(80);
                largest_threshold = largest.last().map(|e| e.0).unwrap_or(0);
                largest_trimmed = true;
            }
        }
    }
    out.file_count = files;
    out.dir_count = dirs;
    let mut top_dirs: Vec<DiskEntry> = dir_sizes
        .into_iter()
        .map(|(path, (bytes, files))| DiskEntry { path, bytes, files })
        .collect();
    top_dirs.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    top_dirs.truncate(30);
    out.top_dirs = top_dirs;
    let mut types: Vec<TypeEntry> = type_sizes
        .into_iter()
        .map(|(kind, (bytes, files))| TypeEntry { kind, bytes, files })
        .collect();
    types.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    types.truncate(20);
    out.types = types;
    largest.sort_by(|a, b| b.0.cmp(&a.0));
    largest.truncate(40);
    out.largest = largest
        .into_iter()
        .map(|(bytes, path, modified)| DiskFile {
            path,
            bytes,
            modified: modified.map(util::system_time_iso).unwrap_or_default(),
        })
        .collect();
    if started.elapsed().as_secs() > 120 {
        out.errors
            .push("The scan took longer than two minutes; results may be incomplete.".into());
    }
    out
}

fn skip_disk_dir(path: &Path) -> bool {
    const MARKERS: &[&str] = &[
        r"\$recycle.bin",
        r"\system volume information",
        r"\windows\winsxs",
        r"\windows\servicing",
        r"\windows\system32\config",
        r"\windows\system32\driverstore",
    ];
    // Runs for every walked entry. Search the borrowed bytes
    // case-insensitively instead of allocating a lower-cased copy per path;
    // only non-UTF-8 paths fall back to the lossy allocation.
    match path.to_str() {
        Some(text) => {
            let bytes = text.as_bytes();
            MARKERS
                .iter()
                .any(|marker| contains_ascii_ci(bytes, marker.as_bytes()))
        }
        None => {
            let s = path.to_string_lossy().to_ascii_lowercase();
            MARKERS.iter().any(|marker| s.contains(marker))
        }
    }
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
}

// ---------------------------------------------------------------------------
// Duplicate finder
// ---------------------------------------------------------------------------

pub fn find_duplicates(roots: Vec<String>, min_size: u64) -> DuplicateReport {
    let mut report = DuplicateReport {
        roots: roots.clone(),
        ..Default::default()
    };
    let min_size = min_size.max(1);
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    for root in &roots {
        let root_path = PathBuf::from(root);
        if !root_path.exists() {
            report.errors.push(format!("{root} does not exist"));
            continue;
        }
        for entry in walkdir::WalkDir::new(&root_path)
            .follow_links(false)
            .max_depth(64)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !skip_disk_dir(e.path()))
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.len() < min_size {
                continue;
            }
            report.scanned += 1;
            by_size
                .entry(meta.len())
                .or_default()
                .push(entry.path().to_path_buf());
            if report.scanned >= 120_000 {
                report
                    .errors
                    .push("Stopped after 120,000 files. Choose a smaller folder.".into());
                break;
            }
        }
    }
    let mut groups = Vec::new();
    for (size, files) in by_size {
        if files.len() < 2 {
            continue;
        }
        let mut by_prefix: HashMap<String, Vec<PathBuf>> = HashMap::new();
        for file in files {
            let Ok(prefix) = hash_prefix(&file) else {
                continue;
            };
            by_prefix.entry(prefix).or_default().push(file);
        }
        for (_, candidates) in by_prefix {
            if candidates.len() < 2 {
                continue;
            }
            let mut by_hash: HashMap<String, Vec<PathBuf>> = HashMap::new();
            for file in candidates {
                let Ok(hash) = hash_file(&file) else {
                    continue;
                };
                by_hash.entry(hash).or_default().push(file);
            }
            for (hash, candidates) in by_hash {
                if candidates.len() < 2 {
                    continue;
                }
                let wasted = size.saturating_mul(candidates.len() as u64 - 1);
                report.wasted_bytes = report.wasted_bytes.saturating_add(wasted);
                let files = candidates
                    .into_iter()
                    .map(|p| DuplicateFile {
                        modified: fs::metadata(&p)
                            .and_then(|m| m.modified())
                            .map(util::system_time_iso)
                            .unwrap_or_default(),
                        path: p.to_string_lossy().to_string(),
                    })
                    .collect();
                groups.push(DuplicateGroup {
                    id: util::make_id(&[&hash, &size.to_string()]),
                    size,
                    hash,
                    files,
                    wasted_bytes: wasted,
                });
            }
        }
        if groups.len() >= 500 {
            report
                .errors
                .push("Stopped at 500 duplicate groups.".into());
            break;
        }
    }
    groups.sort_by(|a, b| b.wasted_bytes.cmp(&a.wasted_bytes));
    report.groups = groups;
    report
}

fn hash_prefix(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 64 * 1024];
    let n = f.read(&mut buf).map_err(|e| e.to_string())?;
    Ok(blake3::hash(&buf[..n]).to_hex().to_string())
}

fn hash_file(path: &Path) -> Result<String, String> {
    use std::io::Read;
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Hasher::new();
    let mut buf = [0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

// ---------------------------------------------------------------------------
// Restore points
// ---------------------------------------------------------------------------

pub fn list_restore_points() -> Vec<RestorePoint> {
    let script = "Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Select-Object SequenceNumber,Description,CreationTime,RestorePointType | ConvertTo-Json -Compress";
    let Ok(out) = util::run_powershell(script) else {
        return Vec::new();
    };
    if out.trim().is_empty() {
        return Vec::new();
    }
    let value: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    let values = if value.is_array() {
        value.as_array().cloned().unwrap_or_default()
    } else {
        vec![value]
    };
    let mut out = Vec::new();
    for v in values {
        out.push(RestorePoint {
            sequence: v
                .get("SequenceNumber")
                .and_then(|n| n.as_u64())
                .unwrap_or(0) as u32,
            description: v
                .get("Description")
                .and_then(|n| n.as_str())
                .unwrap_or("Restore point")
                .into(),
            created: v
                .get("CreationTime")
                .and_then(|n| n.as_str())
                .unwrap_or("")
                .into(),
            kind: v
                .get("RestorePointType")
                .and_then(|n| n.as_u64())
                .map(restore_kind)
                .unwrap_or("Application install")
                .into(),
        });
    }
    out.sort_by_key(|r| std::cmp::Reverse(r.sequence));
    out
}

fn restore_kind(v: u64) -> &'static str {
    match v {
        0 => "Application install",
        1 => "Application uninstall",
        2 => "Driver install",
        3 => "System change",
        4 => "Cancelled operation",
        6 => "Restore",
        7 => "Backup recovery",
        8 => "Scheduled checkpoint",
        9 => "Device driver package",
        10 => "Signed driver",
        11 => "Modify settings",
        12 => "Cancelled operation",
        13 => "Backup recovery",
        _ => "System change",
    }
}

pub fn create_restore_point(description: &str) -> Result<String, String> {
    let description = description.replace('\'', "");
    let script = format!(
        "Checkpoint-Computer -Description '{}' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop; 'ok'",
        if description.trim().is_empty() {
            "Clovaya before cleaning"
        } else {
            &description
        }
    );
    util::run_powershell(&script)?;
    Ok("Restore point created.".into())
}

pub fn delete_restore_point(sequence: u32) -> Result<(), String> {
    #[cfg(windows)]
    {
        #[link(name = "srclient")]
        unsafe extern "system" {
            fn SRRemoveRestorePoint(dwrpnum: u32) -> u32;
        }
        let code = unsafe { SRRemoveRestorePoint(sequence) };
        if code == 0 {
            Ok(())
        } else {
            Err(format!(
                "Windows could not remove restore point {sequence} (error {code}). Administrator rights may be required."
            ))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = sequence;
        Err("Restore points are only available on Windows".into())
    }
}

// ---------------------------------------------------------------------------
// Performance / processes
// ---------------------------------------------------------------------------

pub fn list_processes(suspended: &HashSet<u32>) -> Vec<ProcessEntry> {
    let mut sys = sysinfo::System::new_all();
    sys.refresh_all();
    let current = std::process::id();
    let mut out = Vec::new();
    for (pid, process) in sys.processes() {
        let pid = pid.as_u32();
        if pid <= 4 {
            continue;
        }
        let name = process.name().to_string_lossy().to_string();
        if name.is_empty() {
            continue;
        }
        let (safe, reason) = suspend_safety(pid, &name, current);
        let memory = process.memory();
        let impact = if memory >= 1024 * 1024 * 1024 {
            3
        } else if memory >= 500 * 1024 * 1024 {
            2
        } else if memory >= 200 * 1024 * 1024 {
            1
        } else {
            0
        };
        out.push(ProcessEntry {
            pid,
            name,
            memory_bytes: memory,
            publisher: String::new(),
            impact,
            state: if suspended.contains(&pid) {
                "Sleeping".into()
            } else {
                "Active".into()
            },
            safe_to_suspend: safe,
            reason,
        });
    }
    out.sort_by(|a, b| {
        b.memory_bytes
            .cmp(&a.memory_bytes)
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

fn suspend_safety(pid: u32, name: &str, current: u32) -> (bool, String) {
    if pid == current {
        return (false, "This is Clovaya".into());
    }
    let lower = name.to_ascii_lowercase();
    let protected = [
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "winlogon.exe",
        "explorer.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "taskhostw.exe",
        "ctfmon.exe",
        "securityhealthservice.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "clovaya.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "searchindexer.exe",
        "runtimebroker.exe",
    ];
    for p in protected {
        if lower == p {
            return (false, "Windows or security process".into());
        }
    }
    if lower.contains("antivirus") || lower.contains("defender") || lower.contains("security") {
        return (false, "Security process".into());
    }
    if pid < 100 {
        return (false, "System process".into());
    }
    (true, "Can be suspended temporarily".into())
}

#[cfg(windows)]
pub fn suspend_process(pid: u32) -> Result<(), String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_ACCESS_RIGHTS};
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtSuspendProcess(processhandle: HANDLE) -> i32;
    }
    let handle = unsafe { OpenProcess(PROCESS_ACCESS_RIGHTS(0x0800), false, pid) }
        .map_err(|e| format!("Could not open process {pid}: {e}"))?;
    let status = unsafe { NtSuspendProcess(handle) };
    let _ = unsafe { CloseHandle(handle) };
    if status >= 0 {
        Ok(())
    } else {
        Err(format!(
            "Could not suspend process {pid} (status {status:#x})"
        ))
    }
}

#[cfg(windows)]
pub fn resume_process(pid: u32) -> Result<(), String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_ACCESS_RIGHTS};
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtResumeProcess(processhandle: HANDLE) -> i32;
    }
    let handle = unsafe { OpenProcess(PROCESS_ACCESS_RIGHTS(0x0800), false, pid) }
        .map_err(|e| format!("Could not open process {pid}: {e}"))?;
    let status = unsafe { NtResumeProcess(handle) };
    let _ = unsafe { CloseHandle(handle) };
    if status >= 0 {
        Ok(())
    } else {
        Err(format!(
            "Could not resume process {pid} (status {status:#x})"
        ))
    }
}

#[cfg(not(windows))]
pub fn suspend_process(_pid: u32) -> Result<(), String> {
    Err("Process suspension is only available on Windows".into())
}

#[cfg(not(windows))]
pub fn resume_process(_pid: u32) -> Result<(), String> {
    Err("Process suspension is only available on Windows".into())
}

// ---------------------------------------------------------------------------
// Cloud
// ---------------------------------------------------------------------------

pub fn scan_cloud() -> CloudReport {
    let mut report = CloudReport::default();
    for (id, name, key, path) in [
        (
            "google-drive",
            "Google Drive",
            "N_CLOUD_GOOGLE_DRIVE",
            r"%LOCALAPPDATA%\Google\DriveFS",
        ),
        (
            "onedrive",
            "OneDrive",
            "N_CLOUD_ONEDRIVE",
            r"%LOCALAPPDATA%\Microsoft\OneDrive",
        ),
    ] {
        let expanded = paths::expand_env(path).unwrap_or_default();
        let detected = !expanded.is_empty() && Path::new(&expanded).exists();
        let items = crate::handlers::scan(key).unwrap_or_default();
        let mut provider = CloudProvider {
            id: id.into(),
            name: name.into(),
            detected,
            path: expanded,
            bytes: 0,
            items: 0,
            note: if detected {
                "Local cache found. Cloud files themselves are not touched.".into()
            } else {
                "Not installed or no local cache found.".into()
            },
        };
        for item in items {
            provider.bytes = provider.bytes.saturating_add(item.bytes);
            provider.items = provider.items.saturating_add(item.items);
            report.total_bytes = report.total_bytes.saturating_add(item.bytes);
            report.total_items = report.total_items.saturating_add(item.items);
            report.findings.push(Finding {
                id: util::make_id(&[
                    id,
                    item.handler.as_str(),
                    item.path.as_deref().unwrap_or(""),
                ]),
                section_key: format!("cloud-{id}"),
                section_name: provider.name.clone(),
                category: "Cloud".into(),
                health_group: "space".into(),
                kind: FindingKind::Special,
                display: item.display,
                path: item.path,
                root: None,
                registry: None,
                bytes: item.bytes,
                items: item.items,
                risk: Risk::Safe,
                requires_reboot: false,
                locked: item.locked,
                selected: false,
                handler: Some(item.handler),
                detail: item.detail,
                safety_note: None,
            });
        }
        report.providers.push(provider);
    }
    report
}

pub fn clean_cloud(finding: &Finding) -> Result<(u64, u64, String), String> {
    let handler = finding
        .handler
        .as_ref()
        .ok_or_else(|| "Cloud finding has no handler".to_string())?;
    let item = crate::handlers::SpecialItem {
        display: finding.display.clone(),
        path: finding.path.clone(),
        bytes: finding.bytes,
        items: finding.items,
        handler: handler.clone(),
        detail: finding.detail.clone(),
        risk: finding.risk,
        locked: finding.locked,
    };
    let r = crate::handlers::clean(&item, false, 1)?;
    Ok((r.bytes, r.items, r.message))
}

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

pub fn open_path(path: &str) -> Result<(), String> {
    util::open_in_explorer(Path::new(path))
}

pub fn open_url(url: &str) -> Result<(), String> {
    util::open_url(url)
}

pub fn search_index_size() -> u64 {
    let path =
        PathBuf::from(r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb");
    fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
}

pub fn rebuild_search_index() -> Result<String, String> {
    // Stop the Windows Search service, delete the index DB, restart.
    let _ = Command::new("net").args(["stop", "WSearch"]).output();
    let db =
        PathBuf::from(r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb");
    let _ = fs::remove_file(&db);
    let out = Command::new("net").args(["start", "WSearch"]).output();
    match out {
        Ok(o) if o.status.success() => {
            Ok("Search index rebuilt. It will repopulate in the background.".into())
        }
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => Err(e.to_string()),
    }
}

pub fn clean_windows_update_cache() -> Result<u64, String> {
    let dir = PathBuf::from(r"C:\Windows\SoftwareDistribution\Download");
    if !dir.exists() {
        return Ok(0);
    }
    let mut removed = 0u64;
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let ok = if p.is_dir() {
                fs::remove_dir_all(&p).is_ok()
            } else {
                fs::remove_file(&p).is_ok()
            };
            if ok {
                removed = removed.saturating_add(size);
            }
        }
    }
    Ok(removed)
}

pub fn cleanup_winsxs(reset_base: bool) -> Result<String, String> {
    let cancel = std::sync::atomic::AtomicBool::new(false);
    cleanup_winsxs_with_cancel(reset_base, &cancel, &|_| {})
}

/// DISM cleanup with progress callbacks and cooperative cancellation.
/// Progress is derived from the DISM log file (last percentage seen);
/// when `cancel` is set the DISM process is killed.
pub fn cleanup_winsxs_with_cancel(
    reset_base: bool,
    cancel: &std::sync::atomic::AtomicBool,
    progress: &dyn Fn(u32),
) -> Result<String, String> {
    use std::io::Read;
    let mut args = vec!["/Online", "/Cleanup-Image", "/StartComponentCleanup"];
    if reset_base {
        args.push("/ResetBase");
    }
    let mut child = Command::new("dism.exe")
        .args(&args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not run DISM: {e}"))?;
    let log_path = PathBuf::from(r"C:\Windows\Logs\DISM\dism.log");
    let mut last_percent = 0u32;
    loop {
        if cancel.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = child.kill();
            return Err("DISM cleanup was cancelled.".into());
        }
        // Poll the DISM log for the latest percentage.
        if let Ok(text) = fs::read_to_string(&log_path) {
            for line in text.lines().rev().take(50) {
                if let Some(pos) = line.rfind('%') {
                    let prefix = &line[..pos];
                    let digits: String = prefix
                        .chars()
                        .rev()
                        .take_while(|c| c.is_ascii_digit())
                        .collect::<String>()
                        .chars()
                        .rev()
                        .collect();
                    if let Ok(value) = digits.parse::<u32>() {
                        if value != last_percent && value <= 100 {
                            last_percent = value;
                            progress(value);
                        }
                        break;
                    }
                }
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut stdout = String::new();
                let mut stderr = String::new();
                if let Some(mut out) = child.stdout.take() {
                    let _ = out.read_to_string(&mut stdout);
                }
                if let Some(mut err) = child.stderr.take() {
                    let _ = err.read_to_string(&mut stderr);
                }
                if status.success() {
                    progress(100);
                    return Ok(stdout.trim().to_string());
                }
                return Err(stderr.trim().to_string());
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(500)),
            Err(error) => return Err(error.to_string()),
        }
    }
}

pub fn find_broken_shortcuts(roots: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for root in &roots {
        let root_path = PathBuf::from(root);
        if !root_path.exists() {
            continue;
        }
        for entry in walkdir::WalkDir::new(&root_path)
            .follow_links(false)
            .max_depth(8)
            .into_iter()
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Some(ext) = path.extension() else {
                continue;
            };
            if !ext.eq_ignore_ascii_case("lnk") {
                continue;
            }
            // Read the .lnk target via PowerShell to avoid a COM dependency.
            let script = format!(
                "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{}'); if (-not (Test-Path $s.TargetPath)) {{ 'BROKEN' }}",
                path.to_string_lossy().replace('\'', "''")
            );
            let ok = Command::new("powershell.exe")
                .args(["-NoProfile", "-Command", &script])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).contains("BROKEN"))
                .unwrap_or(false);
            if ok {
                out.push(path.to_string_lossy().to_string());
            }
        }
    }
    out
}

pub fn delete_broken_shortcuts(paths: Vec<String>) -> Result<u64, String> {
    let mut removed = 0u64;
    for p in paths {
        if fs::remove_file(&p).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(windows)]
pub fn list_context_menu() -> Vec<ContextMenuEntry> {
    use winreg::RegKey;
    use winreg::enums::*;
    let mut out = Vec::new();
    let scopes = [
        (r"HKCR\*\shell", "* (all files)"),
        (r"HKCR\Directory\shell", "Folders"),
        (r"HKCR\Directory\Background\shell", "Folder background"),
    ];
    for (scope_path, scope_label) in scopes {
        let sub = scope_path.trim_start_matches("HKCR\\");
        let Ok(key) = RegKey::predef(HKEY_CLASSES_ROOT).open_subkey_with_flags(sub, KEY_READ)
        else {
            continue;
        };
        for name in key.enum_keys().filter_map(|k| k.ok()) {
            let cmd = key
                .open_subkey_with_flags(&format!("{name}\\command"), KEY_READ)
                .ok()
                .and_then(|c| c.get_value::<String, _>("").ok())
                .unwrap_or_default();
            out.push(ContextMenuEntry {
                scope: scope_label.into(),
                name: name.clone(),
                command: cmd,
                key_path: format!("{scope_path}\\{name}"),
            });
        }
    }
    out
}

#[cfg(not(windows))]
pub fn list_context_menu() -> Vec<ContextMenuEntry> {
    Vec::new()
}

pub fn list_services() -> Vec<ServiceEntry> {
    let out = Command::new("sc").args(["query", "state=", "all"]).output();
    let Ok(out) = out else { return Vec::new() };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut services = Vec::new();
    let mut current_name = String::new();
    let mut display = String::new();
    let mut state = String::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("SERVICE_NAME:") {
            if !current_name.is_empty() {
                services.push(ServiceEntry {
                    name: current_name.clone(),
                    display_name: display.clone(),
                    state: state.clone(),
                    start_type: String::new(),
                });
            }
            current_name = rest.trim().to_string();
            display.clear();
            state.clear();
        } else if let Some(rest) = t.strip_prefix("DISPLAY_NAME:") {
            display = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("STATE:") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            state = parts.get(1).copied().unwrap_or("").to_string();
        }
    }
    if !current_name.is_empty() {
        services.push(ServiceEntry {
            name: current_name,
            display_name: display,
            state,
            start_type: String::new(),
        });
    }
    services
}

pub fn list_scheduled_tasks() -> Vec<ScheduledTaskEntry> {
    let out = Command::new("schtasks")
        .args(["/Query", "/FO", "CSV", "/NH"])
        .output();
    let Ok(out) = out else { return Vec::new() };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut entries = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line
            .split(',')
            .map(|c| c.trim().trim_matches('"'))
            .collect();
        if cols.len() < 3 {
            continue;
        }
        if cols[0].is_empty() {
            continue;
        }
        entries.push(ScheduledTaskEntry {
            name: cols[0].to_string(),
            next_run: cols[1].to_string(),
            status: cols[2].to_string(),
            task_to_run: String::new(),
        });
    }
    entries
}

pub fn quarantine_list() -> Vec<QuarantineBatch> {
    let root = util::quarantine_dir();
    if !root.exists() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let manifest = p.join("manifest.json");
            if !manifest.exists() {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&manifest) {
                if let Ok(batch) = serde_json::from_str::<QuarantineBatch>(&text) {
                    out.push(batch);
                }
            }
        }
    }
    out.sort_by(|a, b| b.created.cmp(&a.created));
    out
}

/// Batch ids are folder names directly under the Quarantine folder. Accept only
/// a single plain name made of characters Clovaya generates, so an id read from
/// a manifest or passed over IPC can never step outside the Quarantine folder.
fn quarantine_batch_dir(batch_id: &str) -> Result<PathBuf, String> {
    let id = batch_id.trim();
    if id.is_empty()
        || id == "."
        || id == ".."
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("That quarantine batch name is not valid.".into());
    }
    Ok(util::quarantine_dir().join(id))
}

pub fn quarantine_restore(batch_id: &str) -> Result<u64, String> {
    let batch_dir = quarantine_batch_dir(batch_id)?;
    let manifest_path = batch_dir.join("manifest.json");
    let text = fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
    let batch: QuarantineBatch = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let canonical_batch = fs::canonicalize(&batch_dir).map_err(|e| e.to_string())?;
    let mut restored = 0u64;
    for e in &batch.entries {
        let qpath = PathBuf::from(&e.quarantined);
        let orig = PathBuf::from(&e.original);
        // Only restore files that are really inside this batch folder, and only
        // to an absolute file path (never a drive root or a folder).
        let Ok(canonical_q) = fs::canonicalize(&qpath) else {
            continue;
        };
        if !canonical_q.starts_with(&canonical_batch) || !canonical_q.is_file() {
            continue;
        }
        if !orig.is_absolute() || orig.parent().is_none() || orig.file_name().is_none() {
            continue;
        }
        if let Some(parent) = orig.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let restored_ok = fs::rename(&canonical_q, &orig).is_ok()
            || (fs::copy(&canonical_q, &orig).is_ok() && fs::remove_file(&canonical_q).is_ok());
        if restored_ok {
            restored += 1;
        }
    }
    let _ = fs::remove_dir_all(&batch_dir);
    Ok(restored)
}

pub fn quarantine_purge(batch_id: &str) -> Result<(), String> {
    let batch_dir = quarantine_batch_dir(batch_id)?;
    fs::remove_dir_all(&batch_dir).map_err(|e| e.to_string())
}

pub fn quarantine_auto_purge(days: u64) {
    let root = util::quarantine_dir();
    if !root.exists() {
        return;
    }
    let cutoff = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86_400);
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let manifest = p.join("manifest.json");
            if let Ok(meta) = fs::metadata(&manifest) {
                if let Ok(modified) = meta.modified() {
                    if modified < cutoff {
                        let _ = fs::remove_dir_all(&p);
                    }
                }
            }
        }
    }
}

pub fn battery_report() -> Result<String, String> {
    let path = util::app_data_dir().join("battery-report.html");
    let _ = std::fs::create_dir_all(util::app_data_dir());
    let out = Command::new("powercfg.exe")
        .args(["/batteryreport", "/output", &path.to_string_lossy()])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(path.to_string_lossy().to_string())
}

pub fn minidump_scan() -> Vec<MinidumpEntry> {
    let dir = PathBuf::from(r"C:\Windows\Minidump");
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(&dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("dmp"))
            .unwrap_or(false)
        {
            let meta = entry.metadata().ok();
            out.push(MinidumpEntry {
                file: path.to_string_lossy().to_string(),
                bug_check: minidump_bug_check(&path),
                driver: String::new(),
                size_bytes: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                modified: meta
                    .and_then(|m| m.modified().ok())
                    .map(util::system_time_iso)
                    .unwrap_or_default(),
            });
        }
    }
    out.sort_by(|a, b| b.modified.cmp(&a.modified));
    out
}

/// Best-effort bug-check from the minidump exception stream.
/// Walks the stream directory, finds the ExceptionStream (type 6), and maps
/// the exception code to plain English. Full kernel bug checks need a kernel
/// dump; this covers the common user-mode exception codes.
fn minidump_bug_check(path: &Path) -> String {
    use std::io::{Read, Seek};
    let Ok(mut file) = fs::File::open(path) else {
        return "Unknown".into();
    };
    let mut header = [0u8; 32];
    if file.read(&mut header).unwrap_or(0) < 32 {
        return "Unknown".into();
    }
    if &header[0..4] != b"MDMP" {
        return "Unknown".into();
    }
    let stream_count = u32::from_le_bytes(header[8..12].try_into().unwrap_or([0; 4]));
    let stream_rva = u32::from_le_bytes(header[12..16].try_into().unwrap_or([0; 4])) as usize;
    if stream_count == 0 || stream_count > 512 {
        return "Minidump (MDMP)".into();
    }
    // Read the stream directory.
    let mut dir = vec![0u8; stream_count as usize * 12];
    if file
        .seek(std::io::SeekFrom::Start(stream_rva as u64))
        .is_err()
    {
        return "Minidump (MDMP)".into();
    }
    if file.read(&mut dir).unwrap_or(0) < dir.len() {
        return "Minidump (MDMP)".into();
    }
    // Find the exception stream (type 6).
    let mut exception_rva: Option<usize> = None;
    for i in 0..stream_count as usize {
        let stream_type = u32::from_le_bytes(dir[i * 12..i * 12 + 4].try_into().unwrap_or([0; 4]));
        let data_rva =
            u32::from_le_bytes(dir[i * 12 + 8..i * 12 + 12].try_into().unwrap_or([0; 4]));
        if stream_type == 6 {
            exception_rva = Some(data_rva as usize);
            break;
        }
    }
    let Some(rva) = exception_rva else {
        return "Minidump (MDMP)".into();
    };
    if file.seek(std::io::SeekFrom::Start(rva as u64)).is_err() {
        return "Minidump (MDMP)".into();
    }
    let mut exc = [0u8; 32];
    if file.read(&mut exc).unwrap_or(0) < 16 {
        return "Minidump (MDMP)".into();
    }
    let code = u32::from_le_bytes(exc[8..12].try_into().unwrap_or([0; 4]));
    let name = match code {
        0xC000_0005 => "Access violation (0xC0000005)",
        0xC000_0096 => "Privileged instruction (0xC0000096)",
        0xC000_00FD => "Stack overflow (0xC00000FD)",
        0xC000_0409 => "Stack buffer overrun (0xC0000409)",
        0xC000_0374 => "Heap corruption (0xC0000374)",
        0xC000_0142 => "DLL initialization failed (0xC0000142)",
        0x4001_0006 => "Fatal app exit (0x40010006)",
        0xE06D_7363 => "C++ exception (0xE06D7363)",
        _ => return format!("Exception 0x{code:08X}"),
    };
    name.into()
}

pub fn disk_health() -> String {
    // Best-effort: read Win32_DiskDrive via PowerShell.
    let script = "Get-CimInstance Win32_DiskDrive | Select-Object Model,Status,Size | ConvertTo-Json -Compress";
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", script])
        .output();
    let mut text = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => "Unable to read disk health.".into(),
    };
    // TRIM / defrag advice (read-only): check the TRIM setting and media type.
    let trim = Command::new("fsutil.exe")
        .args(["behavior", "query", "DisableDeleteNotify"])
        .output();
    let trim_on = trim
        .map(|o| {
            let s = String::from_utf8_lossy(&o.stdout).to_ascii_lowercase();
            s.contains("disabledeletenotify = 0") || s.contains("deletenotify = enabled")
        })
        .unwrap_or(false);
    let media = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-Command",
            "(Get-PhysicalDisk | Select-Object -First 1 MediaType).MediaType",
        ])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    text.push_str("\n\nTRIM/defrag advice (read-only):\n");
    if media.eq_ignore_ascii_case("SSD") {
        text.push_str(&format!(
            "- Media: SSD. Defrag is not needed (and harms SSDs).\n- TRIM: {}",
            if trim_on {
                "enabled. Nothing to do."
            } else {
                "disabled. Send `fsutil behavior set DisableDeleteNotify 0` in an elevated prompt to enable TRIM."
            }
        ));
    } else if media.eq_ignore_ascii_case("HDD") {
        text.push_str(
            "- Media: HDD. A periodic defrag may help; Windows usually schedules it automatically.",
        );
    } else {
        text.push_str(&format!(
            "- Media: {media}. TRIM: {}.",
            if trim_on {
                "enabled"
            } else {
                "disabled or unknown"
            }
        ));
    }
    text
}

pub fn startup_impact_report() -> Vec<(String, u64)> {
    // Read Diagnostics-Performance event log for boot degradation entries.
    let script = "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Diagnostics-Performance/Operational'; Id=101,102,103} -MaxEvents 50 -ErrorAction SilentlyContinue | Select-Object Id,TimeCreated,Message | ConvertTo-Json -Compress";
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", script])
        .output();
    let mut result = Vec::new();
    if let Ok(o) = out {
        if o.status.success() {
            // Return raw as a single pseudo-entry for the UI to display.
            let text = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !text.is_empty() {
                result.push((text, 0));
            }
        }
    }
    result
}

pub fn hosts_view() -> String {
    let path = PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
    fs::read_to_string(&path).unwrap_or_else(|e| format!("Could not read hosts file: {e}"))
}

pub fn dns_flush() -> Result<String, String> {
    let out = Command::new("ipconfig.exe")
        .arg("/flushdns")
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok("DNS cache flushed.".into())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn windows_privacy_traces() -> Vec<PrivacyTrace> {
    let mut out = Vec::new();
    let candidates = [
        (r"%APPDATA%\Microsoft\Windows\Recent", "Recent documents"),
        (
            r"%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations",
            "Jump lists (auto)",
        ),
        (
            r"%APPDATA%\Microsoft\Windows\Recent\CustomDestinations",
            "Jump lists (custom)",
        ),
        (
            r"%LOCALAPPDATA%\Microsoft\Windows\Explorer\ActivitiesCache.db",
            "Timeline (Activities)",
        ),
        (
            r"%LOCALAPPDATA%\Microsoft\Windows\ConnectedDevicesPlatform\ActivitiesCache.db",
            "Location history",
        ),
        (
            r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb",
            "Search index",
        ),
    ];
    for (tmpl, name) in candidates {
        if let Ok(expanded) = paths::expand_env(tmpl) {
            let p = PathBuf::from(&expanded);
            if p.exists() {
                let bytes = if p.is_file() {
                    fs::metadata(&p).map(|m| m.len()).unwrap_or(0)
                } else {
                    dir_size(&p)
                };
                out.push(PrivacyTrace {
                    name: name.into(),
                    path: expanded,
                    bytes,
                });
            }
        }
    }
    // Thumbnail cache DBs in the Explorer folder (glob via read_dir).
    if let Ok(explorer) = paths::expand_env(r"%LOCALAPPDATA%\Microsoft\Windows\Explorer") {
        let dir = PathBuf::from(&explorer);
        if dir.is_dir() {
            let mut bytes = 0u64;
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if name.starts_with("thumbcache_") && name.ends_with(".db") {
                        bytes =
                            bytes.saturating_add(entry.metadata().map(|m| m.len()).unwrap_or(0));
                    }
                }
            }
            if bytes > 0 {
                out.push(PrivacyTrace {
                    name: "Thumbnail cache".into(),
                    path: explorer,
                    bytes,
                });
            }
        }
    }
    out
}

/// Total bytes of regular files under a directory (top level only, capped).
fn dir_size(dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten().take(10_000) {
            if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                total = total.saturating_add(entry.metadata().map(|m| m.len()).unwrap_or(0));
            }
        }
    }
    total
}

pub fn scan_history_list() -> Vec<String> {
    let dir = util::app_data_dir().join("scans");
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(&dir) {
        let mut files: Vec<(std::time::SystemTime, std::path::PathBuf)> = entries
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("json"))
            .map(|e| {
                let modified = e
                    .metadata()
                    .and_then(|meta| meta.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                (modified, e.path())
            })
            .collect();
        // Newest first, so the report saved immediately before another sits at the next index.
        files.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        out = files
            .into_iter()
            .map(|(_, path)| path.to_string_lossy().to_string())
            .collect();
    }
    out
}

pub fn uninstall_leftovers(app_name: &str, install_location: &str) -> Vec<String> {
    let mut out = Vec::new();
    let name = app_name.trim();
    if name.is_empty() {
        return out;
    }
    let lower = name.to_ascii_lowercase();
    // Common leftover locations
    let roots = [
        std::env::var("ProgramFiles").unwrap_or_default(),
        std::env::var("ProgramFiles(x86)").unwrap_or_default(),
        std::env::var("ProgramData").unwrap_or_default(),
        std::env::var("APPDATA").unwrap_or_default(),
        std::env::var("LOCALAPPDATA").unwrap_or_default(),
    ];
    for root in roots {
        if root.is_empty() {
            continue;
        }
        let root_path = PathBuf::from(&root);
        if let Ok(entries) = fs::read_dir(&root_path) {
            for e in entries.flatten() {
                let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                if n.contains(&lower) && e.path().is_dir() {
                    out.push(e.path().to_string_lossy().to_string());
                }
            }
        }
    }
    // Start Menu
    if let Ok(appdata) = std::env::var("APPDATA") {
        let start = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs");
        if let Ok(entries) = fs::read_dir(&start) {
            for e in entries.flatten() {
                let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                if n.contains(&lower) {
                    out.push(e.path().to_string_lossy().to_string());
                }
            }
        }
    }
    // Dedup with install_location
    if !install_location.is_empty() {
        out.retain(|p| p != install_location);
        out.insert(0, install_location.to_string());
    }
    out.dedup();
    out
}

pub fn force_uninstall(id: &str) -> Result<String, String> {
    let entry = list_uninstallers()
        .into_iter()
        .find(|e| e.id == id)
        .ok_or_else(|| "That program is no longer in the uninstall list.".to_string())?;
    // Delete the uninstall registry leaf. `entry.key` is the leaf name;
    // the parent is the Uninstall hive (honouring the WOW64 view the entry
    // was read through).
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::*;
        let root = if entry.hive == "HKLM" {
            RegKey::predef(HKEY_LOCAL_MACHINE)
        } else {
            RegKey::predef(HKEY_CURRENT_USER)
        };
        let parent_path = if entry.is_64 {
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        } else {
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
        };
        let Ok(parent) = root.open_subkey_with_flags(parent_path, KEY_WRITE) else {
            return Err(format!(
                "Could not open the uninstall registry for {}. Administrator rights may be required.",
                entry.name
            ));
        };
        if let Err(error) = parent.delete_subkey_all(&entry.key) {
            return Err(format!(
                "Could not remove the uninstall entry for {}: {error}. Administrator rights may be required.",
                entry.name
            ));
        }
    }
    // Remove install dir (only reached once the registry entry is gone).
    // The location is registry data, so treat it as untrusted: never recursively
    // delete a drive root, Windows folder, profile/data root or reparse point,
    // even if a broken uninstall entry names one.
    let mut removed_dir = false;
    if !entry.install_location.trim().is_empty() {
        let location = PathBuf::from(entry.install_location.trim());
        if install_folder_is_safe_to_remove(&location) && fs::remove_dir_all(&location).is_ok() {
            removed_dir = true;
        }
    }
    Ok(if removed_dir {
        format!("Removed entry and install folder for {}.", entry.name)
    } else {
        format!(
            "Removed entry for {}. (Its install folder was not removed — it may need administrator rights or was already gone.)",
            entry.name
        )
    })
}

fn comparable_path(path: &Path) -> String {
    paths::display_path(path)
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

/// Guards `force_uninstall` before it recursively removes an application's
/// install folder read from the registry.
fn install_folder_is_safe_to_remove(location: &Path) -> bool {
    let Ok(canonical) = fs::canonicalize(location) else {
        return false;
    };
    if canonical.parent().is_none() || paths::is_reparse_point(location) {
        return false;
    }
    // `deny_reason` is written for cleaner rules, which refuse every top-level
    // Program Files entry. Removing an application's own folder there is the
    // normal case for a force uninstall, so allow only that one reason.
    if let Some(reason) = paths::deny_reason(&canonical) {
        if reason != "top-level Program Files entry" {
            return false;
        }
    }
    // Never delete a profile or data root itself.
    let target = comparable_path(&canonical);
    for name in [
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "ProgramData",
        "TEMP",
        "TMP",
    ] {
        if let Ok(value) = std::env::var(name) {
            if let Ok(root) = fs::canonicalize(&value) {
                if target == comparable_path(&root) {
                    return false;
                }
            }
        }
    }
    true
}

/// Launches vendor uninstallers for the selected entries one at a time.
/// Vendor uninstallers are interactive, so each is started in turn and the
/// caller is told to finish one before the next — nothing is removed by
/// Clovaya itself in batch mode.
pub fn uninstall_batch(ids: &[String], quiet: bool) -> Vec<(String, String)> {
    let entries = list_uninstallers();
    let mut results = Vec::new();
    for id in ids {
        match entries.iter().find(|entry| &entry.id == id) {
            Some(entry) => match uninstall(entry, quiet) {
                Ok(message) => results.push((entry.name.clone(), message)),
                Err(error) => results.push((entry.name.clone(), error)),
            },
            None => results.push((id.clone(), "No longer in the uninstall list.".into())),
        }
    }
    results
}

pub fn clear_mui_cache() -> Result<u64, String> {
    let mut removed = 0u64;
    // Icon cache
    let icon = std::env::var("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("IconCache.db"))
        .unwrap_or_default();
    if icon.exists() {
        if fs::remove_file(&icon).is_ok() {
            removed += 1;
        }
    }
    // Thumbnail cache already handled by N_THUMBNAIL_CACHE; MUI cache folder
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let mui = PathBuf::from(local)
            .join("Microsoft")
            .join("Windows")
            .join("Explorer");
        if let Ok(entries) = fs::read_dir(&mui) {
            for e in entries.flatten() {
                let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                if n.starts_with("iconcache_") || n.starts_with("thumbcache_") {
                    let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                    if e.path().is_file() && fs::remove_file(e.path()).is_ok() {
                        removed = removed.saturating_add(size);
                    }
                }
            }
        }
    }
    Ok(removed)
}

pub fn fix_associations() -> Result<String, String> {
    // Reset a handful of common associations to Windows defaults via assoc/ftype.
    let pairs = [
        (".txt", "txtfile"),
        (".html", "htmlfile"),
        (".htm", "htmlfile"),
        (".jpg", "jpegfile"),
        (".png", "pngfile"),
    ];
    // Back up the current associations first so the change is reversible.
    let backup_dir = util::backup_dir();
    let _ = fs::create_dir_all(&backup_dir);
    let mut backup_text = String::new();
    for (ext, _) in pairs {
        let current = Command::new("cmd")
            .args(["/C", &format!("assoc {ext}")])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        backup_text.push_str(&format!("{current}\n"));
    }
    let backup_path = backup_dir.join(format!("associations_{}.txt", util::timestamp_compact()));
    let _ = fs::write(&backup_path, &backup_text);
    let mut out = format!(
        "Backed up current associations to {}.\n",
        backup_path.to_string_lossy()
    );
    for (ext, prog) in pairs {
        let _ = Command::new("cmd")
            .args(["/C", &format!("assoc {}={}", ext, prog)])
            .output();
        out.push_str(&format!("{ext} -> {prog}\n"));
    }
    Ok(out)
}

pub fn reveal_in_explorer(path: &str) -> Result<(), String> {
    let path = Path::new(path);
    if path.is_dir() {
        util::open_in_explorer(path)
    } else if let Some(parent) = path.parent() {
        util::open_in_explorer(parent)
    } else {
        Err("No folder to open".into())
    }
}

/// Deletes files the user explicitly checked in the Large files list.
/// Drive roots and denylisted system locations are refused.
pub fn delete_large_files(paths: Vec<String>) -> Result<u64, String> {
    let mut removed = 0u64;
    for raw in paths {
        let path = PathBuf::from(&raw);
        if path.is_dir() {
            continue;
        }
        let canonical = fs::canonicalize(&path).map_err(|e| e.to_string())?;
        if canonical.parent().is_none() {
            return Err("Drive roots are never deleted.".into());
        }
        if let Some(reason) = crate::paths::deny_reason(&canonical) {
            return Err(reason);
        }
        let size = fs::metadata(&canonical).map(|m| m.len()).unwrap_or(0);
        fs::remove_file(&canonical).map_err(|e| e.to_string())?;
        removed = removed.saturating_add(size);
    }
    Ok(removed)
}

/// Changes a service start type (view + disable/enable, never delete).
/// `start_type` is "auto" (Automatic) or "disabled". Requires elevation.
pub fn set_service_start(name: &str, start_type: &str) -> Result<(), String> {
    let start_value = match start_type {
        "auto" => "auto",
        "disabled" => "disabled",
        other => return Err(format!("Unknown start type {other}. Use auto or disabled.")),
    };
    if name.trim().is_empty() {
        return Err("Enter a service name.".into());
    }
    let out = Command::new("sc.exe")
        .args(["config", name.trim(), "start=", start_value])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Enables or disables a scheduled task (schtasks). Requires elevation.
pub fn set_task_enabled(name: &str, enabled: bool) -> Result<(), String> {
    if name.trim().is_empty() {
        return Err("Enter a task name.".into());
    }
    let action = if enabled { "/ENABLE" } else { "/DISABLE" };
    let out = Command::new("schtasks")
        .args(["/Change", "/TN", name.trim(), action])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Saves new hosts content after backing up the current file.
/// Requires administrator rights; fails gracefully otherwise.
pub fn hosts_save(text: &str) -> Result<String, String> {
    let path = PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
    let backup_dir = util::backup_dir();
    fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    let backup = backup_dir.join(format!("hosts_{}.bak", util::timestamp_compact()));
    if path.exists() {
        fs::copy(&path, &backup).map_err(|e| format!("Could not back up hosts file: {e}"))?;
    }
    fs::write(&path, text)
        .map_err(|e| format!("Could not write hosts file (administrator rights required?): {e}"))?;
    Ok(backup.to_string_lossy().to_string())
}

// ---------------------------------------------------------------------------
// Large / old file finder
// ---------------------------------------------------------------------------

pub fn find_large_files(
    roots: Vec<String>,
    min_size: u64,
    older_than_days: u64,
    top_n: usize,
) -> LargeFileReport {
    let min_size = min_size.max(1);
    let cutoff = if older_than_days > 0 {
        Some(
            std::time::SystemTime::now() - std::time::Duration::from_secs(older_than_days * 86_400),
        )
    } else {
        None
    };
    let top_n = top_n.clamp(1, 5000);
    let mut report = LargeFileReport {
        roots: roots.clone(),
        min_size,
        older_than_days,
        ..Default::default()
    };
    let mut candidates: Vec<DiskFile> = Vec::new();
    for root in &roots {
        let root_path = PathBuf::from(root);
        if !root_path.exists() {
            report.errors.push(format!("{root} does not exist"));
            continue;
        }
        for entry in walkdir::WalkDir::new(&root_path)
            .follow_links(false)
            .max_depth(64)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !skip_disk_dir(e.path()))
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let size = meta.len();
            if size < min_size {
                continue;
            }
            let modified = meta.modified().ok();
            if let (Some(cutoff), Some(m)) = (cutoff, modified) {
                if m > cutoff {
                    continue; // too recent
                }
            }
            report.scanned += 1;
            candidates.push(DiskFile {
                path: entry.path().to_string_lossy().to_string(),
                bytes: size,
                modified: modified.map(util::system_time_iso).unwrap_or_default(),
            });
            if report.scanned >= 200_000 {
                report.truncated = true;
                report.errors.push("Stopped after 200,000 files.".into());
                break;
            }
        }
        if report.truncated {
            break;
        }
    }
    candidates.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    candidates.truncate(top_n);
    report.total_bytes = candidates.iter().map(|f| f.bytes).sum();
    report.files = candidates;
    report
}

// ---------------------------------------------------------------------------
// Empty folder finder
// ---------------------------------------------------------------------------

pub fn find_empty_folders(roots: Vec<String>, keep_hidden: bool) -> EmptyFolderReport {
    // When `keep_hidden` is set, hidden folders (leading dot or Windows hidden
    // attribute) are never reported as candidates.
    let mut report = EmptyFolderReport {
        roots: roots.clone(),
        ..Default::default()
    };
    for root in &roots {
        let root_path = PathBuf::from(root);
        if !root_path.exists() {
            report.errors.push(format!("{root} does not exist"));
            continue;
        }
        for entry in walkdir::WalkDir::new(&root_path)
            .follow_links(false)
            .max_depth(64)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !skip_disk_dir(e.path()))
            .flatten()
        {
            if !entry.file_type().is_dir() || entry.depth() == 0 {
                continue;
            }
            if keep_hidden {
                let name = entry.file_name().to_string_lossy();
                let hidden = name.starts_with('.')
                    || entry
                        .metadata()
                        .map(|m| {
                            #[cfg(windows)]
                            {
                                use std::os::windows::fs::MetadataExt;
                                m.file_attributes() & 0x2 != 0
                            }
                            #[cfg(not(windows))]
                            {
                                let _ = m;
                                false
                            }
                        })
                        .unwrap_or(false);
                if hidden {
                    continue;
                }
            }
            let Ok(mut rd) = fs::read_dir(entry.path()) else {
                continue;
            };
            if rd.next().is_none() {
                report
                    .folders
                    .push(entry.path().to_string_lossy().to_string());
                report.count += 1;
            }
        }
    }
    report.folders.sort();
    report
}

pub fn delete_empty_folders(paths: Vec<String>) -> Result<u64, String> {
    let mut removed = 0u64;
    for p in paths {
        if fs::remove_dir(&p).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

// ---------------------------------------------------------------------------
// Portable apps detector
// ---------------------------------------------------------------------------

pub fn detect_portable_apps(roots: Vec<String>) -> PortableAppsReport {
    let mut report = PortableAppsReport::default();
    let mut seen: HashSet<String> = HashSet::new();
    for root in &roots {
        let root_path = PathBuf::from(root);
        if !root_path.exists() {
            report.errors.push(format!("{root} does not exist"));
            continue;
        }
        for entry in walkdir::WalkDir::new(&root_path)
            .follow_links(false)
            .max_depth(4)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !skip_disk_dir(e.path()))
            .flatten()
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Some(ext) = path.extension() else {
                continue;
            };
            if !ext.eq_ignore_ascii_case("exe") {
                continue;
            }
            // Heuristic: an exe directly in a folder that also contains no uninstaller
            // entry is treated as a portable app. We only surface top-level exes in
            // non-Program-Files locations to keep noise low.
            let parent = path.parent().unwrap_or(path);
            let parent_str = parent.to_string_lossy().to_ascii_lowercase();
            if parent_str.contains("program files") {
                continue;
            }
            let name = path
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let key = path.to_string_lossy().to_string();
            if seen.insert(key.clone()) {
                report.apps.push(PortableApp {
                    name,
                    path: parent.to_string_lossy().to_string(),
                    exe: path.to_string_lossy().to_string(),
                });
            }
        }
    }
    report.apps.sort_by(|a, b| a.name.cmp(&b.name));
    // Cross-check running processes: an exe outside Program Files with no
    // uninstall-registry entry is likely portable, even if the folder scan
    // above missed it (e.g. a process started from a temp or USB location).
    let installed: HashSet<String> = list_uninstallers()
        .iter()
        .map(|entry| entry.install_location.to_ascii_lowercase())
        .collect();
    let mut sys = sysinfo::System::new_all();
    sys.refresh_all();
    for process in sys.processes().values() {
        let Some(exe_path) = process.exe() else {
            continue;
        };
        let exe = exe_path.to_string_lossy().to_string();
        if exe.is_empty() {
            continue;
        }
        let lower = exe.to_ascii_lowercase();
        if lower.contains("program files") || lower.contains("windows\\system32") {
            continue;
        }
        let parent = PathBuf::from(&exe)
            .parent()
            .map(|p| p.to_string_lossy().to_string());
        if let Some(parent) = parent {
            if installed
                .iter()
                .any(|loc| !loc.is_empty() && parent.starts_with(loc))
            {
                continue;
            }
            let key = exe.clone();
            if seen.insert(key.clone()) {
                let name = PathBuf::from(&exe)
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                report.apps.push(PortableApp {
                    name,
                    path: parent,
                    exe,
                });
            }
        }
    }
    report.apps.sort_by(|a, b| a.name.cmp(&b.name));
    report
}

// ---------------------------------------------------------------------------
// Software inventory enrichment helpers
// ---------------------------------------------------------------------------

pub fn enrich_uninstallers(mut entries: Vec<UninstallEntry>) -> Vec<UninstallEntry> {
    // Entries already carry publisher/install_date where the registry provided them.
    // This pass normalises empty strings to None-equivalent display and sorts by name.
    // `sort_by_cached_key` computes each lower-cased key once, instead of
    // allocating two per comparison.
    entries.sort_by_cached_key(|entry| entry.name.to_lowercase());
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_disk_dir_matches_case_insensitively_without_false_positives() {
        assert!(skip_disk_dir(Path::new(r"C:\Windows\WinSxS\amd64_x")));
        assert!(skip_disk_dir(Path::new(r"D:\$Recycle.Bin\S-1-5")));
        assert!(skip_disk_dir(Path::new(
            r"C:\Windows\System32\DriverStore\FileRepository"
        )));
        assert!(!skip_disk_dir(Path::new(
            r"C:\Users\me\Documents\winsxs-notes"
        )));
        assert!(!skip_disk_dir(Path::new(r"C:\Windows\Temp\scratch")));
        assert!(contains_ascii_ci(
            b"xxSYSTEM VOLUME INFORMATIONyy",
            b"system volume information"
        ));
        assert!(!contains_ascii_ci(b"short", b"a longer needle"));
    }

    #[test]
    fn force_uninstall_never_targets_system_or_profile_roots() {
        assert!(!install_folder_is_safe_to_remove(Path::new(r"C:\")));
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        assert!(!install_folder_is_safe_to_remove(
            &Path::new(&system_root).join("System32")
        ));
        if let Ok(temp) = std::env::var("TEMP") {
            assert!(!install_folder_is_safe_to_remove(Path::new(&temp)));
        }
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("Some App");
        fs::create_dir_all(&app).unwrap();
        assert!(install_folder_is_safe_to_remove(&app));
    }

    #[test]
    fn quarantine_batch_names_cannot_escape_the_quarantine_folder() {
        for bad in [
            "",
            " ",
            ".",
            "..",
            "../..",
            "a/b",
            "a\\b",
            "C:batch",
            "batch name",
            "x\0y",
        ] {
            assert!(
                quarantine_batch_dir(bad).is_err(),
                "{bad:?} must be rejected as a quarantine batch name"
            );
        }
        let root = util::quarantine_dir();
        assert_eq!(
            quarantine_batch_dir("security-11111111-2222-3333-4444-555555555555").unwrap(),
            root.join("security-11111111-2222-3333-4444-555555555555")
        );
        assert_eq!(
            quarantine_batch_dir("0f8fad5b-d9cb-469f-a165-70867728950e").unwrap(),
            root.join("0f8fad5b-d9cb-469f-a165-70867728950e")
        );
    }
}
