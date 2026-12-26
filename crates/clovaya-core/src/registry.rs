use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

use crate::model::{RegistryFixReport, RegistryIssue, RegistryReport, RegistryTarget, Risk};
use crate::paths;
use crate::rules::RegKey;
use crate::util;

#[derive(Debug, Clone)]
pub struct RegHit {
    pub key: String,
    pub value: Option<String>,
    pub display: String,
    pub detail: Option<String>,
    pub target: RegistryTarget,
}

pub fn scan_rule_key(rule: &RegKey) -> Result<Vec<RegHit>, String> {
    #[cfg(not(windows))]
    {
        let _ = rule;
        return Ok(Vec::new());
    }
    #[cfg(windows)]
    {
        use winreg::RegKey as WinRegKey;
        use winreg::enums::*;
        let expanded = paths::expand_env(&rule.path).unwrap_or_else(|_| rule.path.clone());
        let roots =
            expand_registry_path(&rule.hive, &expanded).unwrap_or_else(|_| vec![expanded.clone()]);
        let mut out = Vec::new();
        for path in roots {
            let full = format!("{}\\{}", rule.hive, path);
            let root = predef(&rule.hive)?;
            let key = match WinRegKey::predef(root)
                .open_subkey_with_flags(&path, KEY_READ | KEY_WOW64_64KEY)
            {
                Ok(k) => k,
                Err(_) => continue,
            };
            if let Some(value) = &rule.value {
                if value == "*" {
                    for (name, _) in key.enum_values().flatten() {
                        out.push(RegHit {
                            key: full.clone(),
                            value: Some(name.clone()),
                            display: format!(
                                "{}\\{}",
                                full,
                                if name.is_empty() { "(Default)" } else { &name }
                            ),
                            detail: Some("Registry value matched by the rule.".into()),
                            target: RegistryTarget {
                                hive: rule.hive.clone(),
                                path: path.clone(),
                                value: Some(name),
                            },
                        });
                    }
                } else if key.get_raw_value(value).is_ok() {
                    out.push(RegHit {
                        key: full.clone(),
                        value: Some(value.clone()),
                        display: format!("{}\\{}", full, value),
                        detail: Some("Registry value matched by the rule.".into()),
                        target: RegistryTarget {
                            hive: rule.hive.clone(),
                            path: path.clone(),
                            value: Some(value.clone()),
                        },
                    });
                }
            } else {
                out.push(RegHit {
                    key: full.clone(),
                    value: None,
                    display: full,
                    detail: Some("Registry key matched by the rule.".into()),
                    target: RegistryTarget {
                        hive: rule.hive.clone(),
                        path,
                        value: None,
                    },
                });
            }
        }
        Ok(out)
    }
}

#[cfg(windows)]
fn predef(hive: &str) -> Result<winreg::HKEY, String> {
    use winreg::enums::*;
    match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => Ok(HKEY_LOCAL_MACHINE),
        "HKCU" | "HKEY_CURRENT_USER" => Ok(HKEY_CURRENT_USER),
        "HKCR" | "HKEY_CLASSES_ROOT" => Ok(HKEY_CLASSES_ROOT),
        "HKU" | "HKEY_USERS" => Ok(HKEY_USERS),
        "HKCC" | "HKEY_CURRENT_CONFIG" => Ok(HKEY_CURRENT_CONFIG),
        other => Err(format!("Unknown registry hive: {other}")),
    }
}

#[cfg(windows)]
fn expand_registry_path(hive: &str, path: &str) -> Result<Vec<String>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    if !path.contains('*') {
        return Ok(vec![path.to_string()]);
    }
    let mut bases = vec![String::new()];
    for component in path.split('\\') {
        if !component.contains('*') {
            for base in &mut bases {
                if base.is_empty() {
                    base.push_str(component);
                } else {
                    base.push('\\');
                    base.push_str(component);
                }
            }
            continue;
        }
        let mut next = Vec::new();
        for base in &bases {
            let root = predef(hive)?;
            let key = if base.is_empty() {
                WinRegKey::predef(root)
            } else {
                match WinRegKey::predef(root)
                    .open_subkey_with_flags(base, KEY_READ | KEY_WOW64_64KEY)
                {
                    Ok(k) => k,
                    Err(_) => continue,
                }
            };
            for name in key.enum_keys().flatten() {
                if paths::glob_match(&name, component) {
                    let full = if base.is_empty() {
                        name
                    } else {
                        format!("{base}\\{name}")
                    };
                    next.push(full);
                    if next.len() >= 2_000 {
                        break;
                    }
                }
            }
        }
        bases = next;
    }
    Ok(bases)
}

pub fn delete_target(target: &RegistryTarget) -> Result<(), String> {
    #[cfg(not(windows))]
    {
        let _ = target;
        return Err("Registry cleaning is only available on Windows".into());
    }
    #[cfg(windows)]
    {
        let full = format!("{}\\{}", target.hive, target.path);
        let mut cmd = std::process::Command::new("reg.exe");
        cmd.args(["delete", &full]);
        if let Some(value) = &target.value {
            cmd.args(["/v", value]);
        }
        cmd.arg("/f");
        let output = cmd
            .output()
            .map_err(|e| format!("Could not run reg.exe: {e}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
        }
    }
}

pub fn scan_registry() -> RegistryReport {
    let started = Instant::now();
    let mut report = RegistryReport::default();
    let scanners: &[(
        &str,
        &str,
        fn(&mut u64) -> Result<Vec<RegistryIssue>, String>,
    )] = &[
        ("R_APP_PATHS", "Application paths", scan_app_paths),
        ("R_SHARED_DLLS", "Shared DLL references", scan_shared_dlls),
        ("R_OPEN_WITH", "Open-with entries", scan_open_with),
        ("R_FILE_EXTS", "File extensions", scan_file_exts),
        ("R_FONTS", "Font references", scan_fonts),
        ("R_HELP", "Help file references", scan_help),
        ("R_MUI_CACHE", "MUI cache", scan_mui_cache),
        ("R_SOUND_EVENTS", "Sound events", scan_sound_events),
        ("R_ACTIVEX", "ActiveX registrations", scan_activex),
        ("R_INTERFACES", "COM interfaces", scan_interfaces),
        ("R_SERVICES", "Service image paths", scan_services),
        ("R_INSTALLER", "Installer folders", scan_installer_folders),
        (
            "R_UNINSTALL_PATHS",
            "Uninstall locations",
            scan_uninstall_paths,
        ),
        ("R_RUN_STARTUP", "Startup commands", scan_run_startup),
    ];
    for (id, name, scanner) in scanners {
        match scanner(&mut report.scanned_keys) {
            Ok(mut issues) => {
                for issue in &mut issues {
                    if issue.scanner.is_empty() {
                        issue.scanner = (*id).into();
                        issue.scanner_name = (*name).into();
                    }
                    issue.id =
                        util::make_id(&[id, &issue.key, issue.value.as_deref().unwrap_or("")]);
                }
                report.issues.append(&mut issues);
                if report.issues.len() >= 8_000 {
                    report
                        .errors
                        .push("Registry review stopped at 8,000 findings.".into());
                    break;
                }
            }
            Err(e) => report.errors.push(format!("{name}: {e}")),
        }
    }
    report.issues.sort_by(|a, b| {
        a.scanner
            .cmp(&b.scanner)
            .then_with(|| a.key.cmp(&b.key))
            .then_with(|| a.value.cmp(&b.value))
    });
    report.scanned_keys = report.scanned_keys.max(report.issues.len() as u64);
    report.duration_ms = started.elapsed().as_millis() as u64;
    report
}

fn issue(
    scanner: &str,
    scanner_name: &str,
    key: String,
    value: Option<String>,
    problem: String,
    risk: Risk,
    fixable: bool,
) -> RegistryIssue {
    RegistryIssue {
        id: util::make_id(&[scanner, &key, value.as_deref().unwrap_or("")]),
        scanner: scanner.into(),
        scanner_name: scanner_name.into(),
        key,
        value,
        problem,
        risk,
        fixable,
        selected: false,
    }
}

#[cfg(windows)]
fn scan_app_paths(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let root = WinRegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for name in root.enum_keys().flatten() {
        *scanned += 1;
        let Ok(sub) = root.open_subkey_with_flags(&name, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        let path = sub.get_value::<String, _>("").unwrap_or_default();
        if path.trim().is_empty() {
            continue;
        }
        let expanded = paths::expand_env(&path).unwrap_or_else(|_| path.clone());
        let expanded = expanded.trim_matches('"');
        if !Path::new(expanded).exists() {
            out.push(issue(
                "R_APP_PATHS",
                "Application paths",
                format!(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{name}"),
                Some("".into()),
                format!("The registered executable does not exist: {path}"),
                Risk::Caution,
                true,
            ));
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_shared_dlls(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let root = WinRegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for (name, _) in root.enum_values().flatten() {
        *scanned += 1;
        if name.is_empty() {
            continue;
        }
        let expanded = paths::expand_env(&name).unwrap_or_else(|_| name.clone());
        if !Path::new(&expanded).exists() {
            out.push(issue(
                "R_SHARED_DLLS",
                "Shared DLL references",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs".into(),
                Some(name.clone()),
                format!("The shared DLL reference no longer exists: {name}"),
                Risk::Caution,
                true,
            ));
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_open_with(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let root = WinRegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .map_err(|e| e.to_string())?;
    let classes = WinRegKey::predef(HKEY_CLASSES_ROOT);
    let mut out = Vec::new();
    for ext in root.enum_keys().flatten() {
        *scanned += 1;
        let Ok(ext_key) = root.open_subkey_with_flags(&ext, KEY_READ | KEY_WOW64_64KEY) else {
            continue;
        };
        let Ok(open_with) =
            ext_key.open_subkey_with_flags("OpenWithProgids", KEY_READ | KEY_WOW64_64KEY)
        else {
            continue;
        };
        for (progid, _) in open_with.enum_values().flatten() {
            *scanned += 1;
            if progid.is_empty() {
                continue;
            }
            if classes.open_subkey_with_flags(&progid, KEY_READ).is_err() {
                out.push(issue(
                    "R_OPEN_WITH",
                    "Open-with entries",
                    format!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext}\OpenWithProgids"),
                    Some(progid.clone()),
                    format!("The handler '{progid}' is not registered."),
                    Risk::Caution,
                    true,
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_file_exts(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let classes = WinRegKey::predef(HKEY_CLASSES_ROOT);
    let mut out = Vec::new();
    for ext in classes.enum_keys().flatten().take(2_000) {
        *scanned += 1;
        if !ext.starts_with('.') || ext.len() > 20 {
            continue;
        }
        let Ok(key) = classes.open_subkey_with_flags(&ext, KEY_READ) else {
            continue;
        };
        let default = key.get_value::<String, _>("").unwrap_or_default();
        if !default.trim().is_empty() {
            if classes
                .open_subkey_with_flags(default.trim(), KEY_READ)
                .is_err()
            {
                out.push(issue(
                    "R_FILE_EXTS",
                    "File extensions",
                    format!(r"HKCR\{ext}"),
                    None,
                    format!(
                        "The extension points to a handler that is not registered: {}",
                        default.trim()
                    ),
                    Risk::Warning,
                    false,
                ));
            }
            continue;
        }
        let Ok(open_with) = key.open_subkey_with_flags("OpenWithProgids", KEY_READ) else {
            continue;
        };
        for (progid, _) in open_with.enum_values().flatten() {
            *scanned += 1;
            if progid.is_empty() {
                continue;
            }
            if classes.open_subkey_with_flags(&progid, KEY_READ).is_err() {
                out.push(issue(
                    "R_FILE_EXTS",
                    "File extensions",
                    format!(r"HKCR\{ext}\OpenWithProgids"),
                    Some(progid.clone()),
                    format!("The open-with handler '{progid}' is not registered."),
                    Risk::Warning,
                    true,
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_fonts(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let root = WinRegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts",
            KEY_READ | KEY_WOW64_64KEY,
        )
        .map_err(|e| e.to_string())?;
    let win = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let mut out = Vec::new();
    for (name, _) in root.enum_values().flatten() {
        *scanned += 1;
        let Ok(value) = root.get_value::<String, _>(&name) else {
            continue;
        };
        let file = Path::new(&value);
        let full = if file.is_absolute() {
            file.to_path_buf()
        } else {
            Path::new(&win).join("Fonts").join(file)
        };
        if !full.exists() {
            out.push(issue(
                "R_FONTS",
                "Font references",
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts".into(),
                Some(name.clone()),
                format!("Font file is missing: {}", full.display()),
                Risk::Safe,
                true,
            ));
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_help(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let root = match WinRegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Help",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        Ok(k) => k,
        Err(_) => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for (name, _) in root.enum_values().flatten() {
        *scanned += 1;
        let Ok(value) = root.get_value::<String, _>(&name) else {
            continue;
        };
        let expanded = paths::expand_env(&value).unwrap_or_else(|_| value.clone());
        if !Path::new(&expanded).exists() {
            out.push(issue(
                "R_HELP",
                "Help file references",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Help".into(),
                Some(name.clone()),
                format!("Help file is missing: {value}"),
                Risk::Safe,
                true,
            ));
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_mui_cache(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let path = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache";
    let root = match WinRegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(path, KEY_READ) {
        Ok(k) => k,
        Err(_) => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for (name, _) in root.enum_values().flatten() {
        *scanned += 1;
        if name.is_empty() {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        let mut exe = name.clone();
        for suffix in [
            ".friendlyappname",
            ".applicationcompany",
            ".applicationname",
        ] {
            if lower.ends_with(suffix) {
                exe = name[..name.len() - suffix.len()].to_string();
                break;
            }
        }
        if !Path::new(&exe).exists() {
            out.push(issue(
                "R_MUI_CACHE",
                "MUI cache",
                format!(r"HKCU\{path}"),
                Some(name.clone()),
                format!("Application path is missing: {exe}"),
                Risk::Safe,
                true,
            ));
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_sound_events(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let root = match WinRegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(r"AppEvents\Schemes\Apps", KEY_READ)
    {
        Ok(k) => k,
        Err(_) => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for app in root.enum_keys().flatten().take(100) {
        *scanned += 1;
        let Ok(app_key) = root.open_subkey_with_flags(&app, KEY_READ) else {
            continue;
        };
        for event in app_key.enum_keys().flatten().take(100) {
            *scanned += 1;
            let Some((sub, _)) = event.rsplit_once('\\') else {
                continue;
            };
            let _ = sub;
            let key_path = format!(r"AppEvents\Schemes\Apps\{app}\{event}\.Current");
            let Ok(current) =
                WinRegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(&key_path, KEY_READ)
            else {
                continue;
            };
            let Ok(value) = current.get_value::<String, _>("") else {
                continue;
            };
            if value.trim().is_empty() {
                continue;
            }
            let expanded = paths::expand_env(&value).unwrap_or_else(|_| value.clone());
            if !Path::new(&expanded).exists() {
                out.push(issue(
                    "R_SOUND_EVENTS",
                    "Sound events",
                    format!(r"HKCU\{key_path}"),
                    Some("".into()),
                    format!("Sound file is missing: {value}"),
                    Risk::Safe,
                    true,
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_activex(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let root = match WinRegKey::predef(HKEY_CLASSES_ROOT).open_subkey_with_flags("CLSID", KEY_READ)
    {
        Ok(k) => k,
        Err(_) => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for clsid in root.enum_keys().flatten().take(3_000) {
        *scanned += 1;
        let path = format!(r"CLSID\{clsid}\InprocServer32");
        let Ok(key) = root.open_subkey_with_flags(&path, KEY_READ) else {
            continue;
        };
        let Ok(dll) = key.get_value::<String, _>("") else {
            continue;
        };
        let expanded = paths::expand_env(&dll).unwrap_or_else(|_| dll.clone());
        if !expanded.trim().is_empty() && !Path::new(expanded.trim_matches('"')).exists() {
            out.push(issue(
                "R_ACTIVEX",
                "ActiveX registrations",
                format!(r"HKCR\{path}"),
                Some("".into()),
                format!("The registered DLL is missing: {dll}"),
                Risk::Warning,
                false,
            ));
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_interfaces(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let classes = WinRegKey::predef(HKEY_CLASSES_ROOT);
    let root = match classes.open_subkey_with_flags("Interface", KEY_READ) {
        Ok(k) => k,
        Err(_) => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for iface in root.enum_keys().flatten().take(2_000) {
        *scanned += 1;
        let path = format!(r"Interface\{iface}\ProxyStubClsid32");
        let Ok(key) = root.open_subkey_with_flags(&path, KEY_READ) else {
            continue;
        };
        let Ok(clsid) = key.get_value::<String, _>("") else {
            continue;
        };
        if classes
            .open_subkey_with_flags(format!(r"CLSID\{clsid}"), KEY_READ)
            .is_err()
        {
            out.push(issue(
                "R_INTERFACES",
                "COM interfaces",
                format!(r"HKCR\{path}"),
                Some("".into()),
                format!("Proxy stub CLSID is not registered: {clsid}"),
                Risk::Warning,
                false,
            ));
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_services(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let root = match WinRegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ)
    {
        Ok(k) => k,
        Err(_) => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for name in root.enum_keys().flatten().take(3_000) {
        *scanned += 1;
        let Ok(key) = root.open_subkey_with_flags(&name, KEY_READ) else {
            continue;
        };
        let Ok(image) = key.get_value::<String, _>("ImagePath") else {
            continue;
        };
        let exe = service_executable(&image);
        let expanded = resolve_service_image(&exe);
        if !expanded.trim().is_empty() && !Path::new(expanded.trim_matches('"')).exists() {
            out.push(issue(
                "R_SERVICES",
                "Service image paths",
                format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{name}"),
                Some("ImagePath".into()),
                format!("Service image is missing: {image}"),
                Risk::Warning,
                false,
            ));
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn service_executable(image: &str) -> String {
    let raw = image.trim().trim_matches('"');
    let lower = raw.to_ascii_lowercase();
    for extension in [".exe", ".sys", ".dll"] {
        if let Some(index) = lower.find(extension) {
            return raw[..index + extension.len()].to_string();
        }
    }
    raw.to_string()
}

#[cfg(windows)]
fn resolve_service_image(image: &str) -> String {
    let mut value = image.trim().trim_matches('"').to_string();
    if value.len() > 4 && value[..4].eq_ignore_ascii_case(r"\??\") {
        value = value[4..].to_string();
    }
    if value.len() > 4 && value[..4].eq_ignore_ascii_case(r"\\?\") {
        value = value[4..].to_string();
    }
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    if value.len() > 12 && value[..12].eq_ignore_ascii_case(r"\SystemRoot\") {
        value = format!(r"{}\{}", windows, &value[12..]);
    } else if value.len() > 11 && value[..11].eq_ignore_ascii_case(r"SystemRoot\") {
        value = format!(r"{}\{}", windows, &value[11..]);
    } else if value.len() > 9
        && (value[..9].eq_ignore_ascii_case(r"System32\")
            || value[..9].eq_ignore_ascii_case(r"SysWOW64\"))
    {
        value = format!(r"{}\{}", windows, value);
    }
    paths::expand_env(&value).unwrap_or(value)
}

#[cfg(windows)]
fn scan_installer_folders(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let root = match WinRegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        Ok(k) => k,
        Err(_) => return Ok(Vec::new()),
    };
    let mut out = Vec::new();
    for (name, _) in root.enum_values().flatten() {
        *scanned += 1;
        if name.is_empty() {
            continue;
        }
        if !Path::new(&name).exists() {
            out.push(issue(
                "R_INSTALLER",
                "Installer folders",
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders".into(),
                Some(name.clone()),
                "The installer folder reference no longer exists.".into(),
                Risk::Warning,
                false,
            ));
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_uninstall_paths(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let mut out = Vec::new();
    for (hive, hive_name, path, view) in [
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_WOW64_64KEY,
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_WOW64_64KEY,
        ),
    ] {
        let Ok(root) = WinRegKey::predef(hive).open_subkey_with_flags(path, KEY_READ | view) else {
            continue;
        };
        for name in root.enum_keys().flatten().take(1_000) {
            *scanned += 1;
            let Ok(key) = root.open_subkey_with_flags(&name, KEY_READ | view) else {
                continue;
            };
            let display = key
                .get_value::<String, _>("DisplayName")
                .unwrap_or_default();
            if display.trim().is_empty() {
                continue;
            }
            let location = key
                .get_value::<String, _>("InstallLocation")
                .unwrap_or_default();
            if location.trim().is_empty() {
                continue;
            }
            let expanded =
                paths::expand_env(location.trim_matches('"')).unwrap_or_else(|_| location.clone());
            if !Path::new(expanded.trim_matches('"')).exists() {
                out.push(issue(
                    "R_UNINSTALL_PATHS",
                    "Uninstall locations",
                    format!(r"{hive_name}\{path}\{name}"),
                    Some("InstallLocation".into()),
                    format!("{display} points to a missing folder: {location}"),
                    Risk::Warning,
                    false,
                ));
            }
        }
    }
    Ok(out)
}

#[cfg(windows)]
fn scan_run_startup(scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    use winreg::RegKey as WinRegKey;
    use winreg::enums::*;
    let mut out = Vec::new();
    for (hive, hive_name, path) in [
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            HKEY_LOCAL_MACHINE,
            "HKLM",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
        (
            HKEY_CURRENT_USER,
            "HKCU",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        ),
    ] {
        let Ok(root) = WinRegKey::predef(hive).open_subkey_with_flags(path, KEY_READ) else {
            continue;
        };
        for (name, _) in root.enum_values().flatten() {
            *scanned += 1;
            let Ok(cmd) = root.get_value::<String, _>(&name) else {
                continue;
            };
            let exe = extract_exe(&cmd);
            if let Some(exe) = exe {
                let expanded = paths::expand_env(&exe).unwrap_or(exe);
                if !Path::new(expanded.trim_matches('"')).exists() {
                    out.push(issue(
                        "R_RUN_STARTUP",
                        "Startup commands",
                        format!(r"{hive_name}\{path}"),
                        Some(name.clone()),
                        format!("Startup command points to a missing file: {cmd}"),
                        Risk::Caution,
                        false,
                    ));
                }
            }
        }
    }
    Ok(out)
}

fn extract_exe(command: &str) -> Option<String> {
    let command = command.trim();
    if command.starts_with('"') {
        command
            .strip_prefix('"')
            .and_then(|s| s.split('"').next())
            .map(|s| s.to_string())
    } else {
        command.split_whitespace().next().map(|s| s.to_string())
    }
}

#[cfg(not(windows))]
fn scan_app_paths(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_shared_dlls(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_open_with(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_file_exts(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_fonts(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_help(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_mui_cache(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_sound_events(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_activex(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_interfaces(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_services(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_installer_folders(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_uninstall_paths(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}
#[cfg(not(windows))]
fn scan_run_startup(_scanned: &mut u64) -> Result<Vec<RegistryIssue>, String> {
    Ok(Vec::new())
}

pub fn fix_issues(issues: &[RegistryIssue]) -> RegistryFixReport {
    let mut report = RegistryFixReport::default();
    let fixable: Vec<&RegistryIssue> = issues.iter().filter(|i| i.fixable).collect();
    if fixable.is_empty() {
        return report;
    }
    match backup_issues(&fixable) {
        Ok(backup) => report.backup_path = Some(backup),
        Err(error) => {
            report.failed.push(format!(
                "Nothing was changed because the registry backup could not be written: {error}"
            ));
            return report;
        }
    }
    for issue in fixable {
        let full = issue.key.clone();
        let mut cmd = std::process::Command::new("reg.exe");
        cmd.args(["delete", &full]);
        if let Some(value) = &issue.value {
            cmd.args(["/v", value]);
        }
        cmd.arg("/f");
        match cmd.output() {
            Ok(out) if out.status.success() => report.fixed += 1,
            Ok(out) => report.failed.push(format!(
                "{}: {}",
                full,
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => report.failed.push(format!("{full}: {e}")),
        }
    }
    report
}

/// `reg.exe export` writes UTF-16LE by default, with a byte-order mark. Reading
/// it as UTF-8 silently fails on every non-ASCII key and on the BOM itself, so
/// decode the bytes explicitly before joining the backup file.
fn read_reg_export(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).ok()
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).ok()
    } else {
        String::from_utf8(bytes).ok()
    }
}

pub fn backup_issues(issues: &[&RegistryIssue]) -> Result<String, String> {
    let dir = util::backup_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let target = dir.join(format!("registry_{}.reg", util::timestamp_compact()));
    let tmp = dir.join(format!("regtmp_{}", std::process::id()));
    let mut keys: BTreeMap<String, ()> = BTreeMap::new();
    for issue in issues {
        keys.insert(issue.key.clone(), ());
    }
    let mut content = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    let mut seen_sections: HashSet<String> = HashSet::new();
    fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    for (index, key) in keys.keys().enumerate() {
        let file = tmp.join(format!("{index}.reg"));
        let out = std::process::Command::new("reg.exe")
            .args(["export", key, file.to_str().unwrap_or(""), "/y"])
            .output();
        let Ok(out) = out else { continue };
        if !out.status.success() {
            continue;
        }
        let Some(text) = read_reg_export(&file) else {
            continue;
        };
        for section in text.split("\r\n\r\n").skip(1) {
            let header = section.lines().next().unwrap_or("");
            if header.starts_with('[') && seen_sections.insert(header.to_string()) {
                content.push_str(section.trim_end());
                content.push_str("\r\n\r\n");
            }
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    if content.trim() == "Windows Registry Editor Version 5.00" {
        return Err("Could not export any selected registry keys.".into());
    }
    let mut bytes = Vec::with_capacity(content.len() * 2 + 2);
    bytes.extend_from_slice(&[0xFF, 0xFE]);
    for unit in content.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    util::atomic_write(&target, &bytes).map_err(|e| e.to_string())?;
    Ok(target.to_string_lossy().to_string())
}
