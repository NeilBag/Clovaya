use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};

use crate::model::{CookieEntry, Risk};
use crate::paths;
use crate::util;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserFamily {
    Chromium,
    Firefox,
    InternetExplorer,
}

#[derive(Debug, Clone, Copy)]
pub struct BrowserDef {
    pub id: &'static str,
    pub name: &'static str,
    pub family: BrowserFamily,
    pub roots: &'static [&'static str],
    pub prefixes: &'static [&'static str],
}

pub static BROWSERS: &[BrowserDef] = &[
    BrowserDef {
        id: "chrome",
        name: "Google Chrome",
        family: BrowserFamily::Chromium,
        roots: &[
            r"%LOCALAPPDATA%\Google\Chrome\User Data",
            r"%LOCALAPPDATA%\Google\Chrome Beta\User Data",
            r"%LOCALAPPDATA%\Google\Chrome SxS\User Data",
        ],
        prefixes: &["N_CHROME_"],
    },
    BrowserDef {
        id: "edge",
        name: "Microsoft Edge",
        family: BrowserFamily::Chromium,
        roots: &[
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data",
            r"%LOCALAPPDATA%\Microsoft\Edge Beta\User Data",
            r"%LOCALAPPDATA%\Microsoft\Edge Dev\User Data",
            r"%LOCALAPPDATA%\Microsoft\Edge SxS\User Data",
        ],
        prefixes: &["N_EDGE_CHROMIUM_", "N_EDGE_"],
    },
    BrowserDef {
        id: "brave",
        name: "Brave",
        family: BrowserFamily::Chromium,
        roots: &[
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\User Data",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser-Beta\User Data",
        ],
        prefixes: &["N_BRAVE_"],
    },
    BrowserDef {
        id: "vivaldi",
        name: "Vivaldi",
        family: BrowserFamily::Chromium,
        roots: &[r"%LOCALAPPDATA%\Vivaldi\User Data"],
        prefixes: &["N_VIVALDI_"],
    },
    BrowserDef {
        id: "opera",
        name: "Opera",
        family: BrowserFamily::Chromium,
        roots: &[r"%APPDATA%\Opera Software\Opera Stable"],
        prefixes: &["N_OPERA_"],
    },
    BrowserDef {
        id: "opera_gx",
        name: "Opera GX",
        family: BrowserFamily::Chromium,
        roots: &[r"%APPDATA%\Opera Software\Opera GX Stable"],
        prefixes: &["N_OPERA_GX_"],
    },
    BrowserDef {
        id: "arc",
        name: "Arc",
        family: BrowserFamily::Chromium,
        roots: &[r"%LOCALAPPDATA%\Packages\TheBrowserCompany.Arc_*\LocalCache\Local\Arc\User Data"],
        prefixes: &["N_ARC_"],
    },
    BrowserDef {
        id: "ccleaner_browser",
        name: "Clovaya Browser",
        family: BrowserFamily::Chromium,
        roots: &[r"%LOCALAPPDATA%\ClovayaBrowser\User Data"],
        prefixes: &["N_CCLEANER_"],
    },
    BrowserDef {
        id: "avast",
        name: "Avast Secure Browser",
        family: BrowserFamily::Chromium,
        roots: &[r"%LOCALAPPDATA%\AVAST Software\Browser\User Data"],
        prefixes: &["N_AVAST_SECURE_BROWSER_"],
    },
    BrowserDef {
        id: "avg",
        name: "AVG Secure Browser",
        family: BrowserFamily::Chromium,
        roots: &[r"%LOCALAPPDATA%\AVG Software\Browser\User Data"],
        prefixes: &["N_AVG_SECURE_BROWSER_"],
    },
    BrowserDef {
        id: "avira",
        name: "Avira Secure Browser",
        family: BrowserFamily::Chromium,
        roots: &[r"%LOCALAPPDATA%\Avira\Browser\User Data"],
        prefixes: &["N_AVIRA_SECURE_BROWSER_"],
    },
    BrowserDef {
        id: "norton",
        name: "Norton Private Browser",
        family: BrowserFamily::Chromium,
        roots: &[r"%LOCALAPPDATA%\Norton\Browser\User Data"],
        prefixes: &["N_NORTON_SECURE_BROWSER_"],
    },
    BrowserDef {
        id: "firefox",
        name: "Firefox",
        family: BrowserFamily::Firefox,
        roots: &[r"%APPDATA%\Mozilla\Firefox"],
        prefixes: &["N_FIREFOX_"],
    },
    BrowserDef {
        id: "thunderbird",
        name: "Thunderbird",
        family: BrowserFamily::Firefox,
        roots: &[r"%APPDATA%\Thunderbird"],
        prefixes: &["N_THUNDERBIRD_"],
    },
    BrowserDef {
        id: "librewolf",
        name: "LibreWolf",
        family: BrowserFamily::Firefox,
        roots: &[r"%APPDATA%\LibreWolf"],
        prefixes: &["N_FIREFOX_"],
    },
    BrowserDef {
        id: "waterfox",
        name: "Waterfox",
        family: BrowserFamily::Firefox,
        roots: &[r"%APPDATA%\Waterfox"],
        prefixes: &["N_FIREFOX_"],
    },
    BrowserDef {
        id: "zen",
        name: "Zen Browser",
        family: BrowserFamily::Firefox,
        roots: &[r"%APPDATA%\zen"],
        prefixes: &["N_FIREFOX_"],
    },
    BrowserDef {
        id: "ie",
        name: "Internet Explorer",
        family: BrowserFamily::InternetExplorer,
        roots: &[r"%LOCALAPPDATA%\Microsoft\Windows"],
        prefixes: &["N_INT_", "N_IE_"],
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserKind {
    Cache,
    Cookies,
    History,
    Download,
    Form,
    Password,
    Session,
    LastDownloadLocation,
    CompactDatabases,
    RecentlyTypedUrls,
    SnapLocation,
    WebsiteIcons,
    InternetTemp,
    InternetCookies,
    InternetHistory,
    InternetTypedUrls,
}

#[derive(Debug, Clone)]
pub struct BrowserKey {
    pub browser: &'static BrowserDef,
    pub kind: BrowserKind,
}

pub fn parse_key(key: &str) -> Option<BrowserKey> {
    let key = key.trim().to_ascii_uppercase();
    for browser in BROWSERS {
        for prefix in browser.prefixes {
            if let Some(rest) = key.strip_prefix(prefix) {
                let kind = match rest {
                    "CACHE" => BrowserKind::Cache,
                    "COOKIES" => BrowserKind::Cookies,
                    "HISTORY" => BrowserKind::History,
                    "DOWNLOAD" => BrowserKind::Download,
                    "FORM" => BrowserKind::Form,
                    "PASSWORD" => BrowserKind::Password,
                    "SESSION" => BrowserKind::Session,
                    "LAST_DOWNLOAD_LOCATION" => BrowserKind::LastDownloadLocation,
                    "COMPACT_DATABASES" => BrowserKind::CompactDatabases,
                    "RECENTLY_TYPED_URLS" => BrowserKind::RecentlyTypedUrls,
                    "SNAP_LOCATION" => BrowserKind::SnapLocation,
                    "WEBSITE_ICONS" => BrowserKind::WebsiteIcons,
                    "TEMP" | "TEMPORARY" => BrowserKind::InternetTemp,
                    "TYPED_URLS" => BrowserKind::InternetTypedUrls,
                    _ => continue,
                };
                return Some(BrowserKey { browser, kind });
            }
        }
    }
    None
}

pub fn detect_special(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return false;
    }
    if let Some(key) = parse_key(&format!("{upper}_CACHE")) {
        return !profiles_for(key.browser).is_empty();
    }
    for browser in BROWSERS {
        let short = format!("N_{}", browser.id.to_ascii_uppercase());
        if upper == short || upper == format!("{short}_PROFILE") {
            return !profiles_for(browser).is_empty();
        }
        if let Some(stem) = upper.strip_prefix("N_") {
            if let Some(prefix) = browser.prefixes.iter().find(|p| p.starts_with("N_")) {
                let prefix_stem = prefix.trim_start_matches("N_").trim_end_matches('_');
                if stem == prefix_stem || stem.starts_with(&format!("{prefix_stem}_")) {
                    return !profiles_for(browser).is_empty();
                }
            }
        }
    }
    // Generic names used by third-party packs.
    match upper.as_str() {
        "CHROME" | "FIREFOX" | "EDGE" | "BRAVE" | "OPERA" | "VIVALDI" | "THUNDERBIRD" => {
            BROWSERS.iter().any(|b| {
                b.id.eq_ignore_ascii_case(&upper.to_ascii_lowercase())
                    && !profiles_for(b).is_empty()
            })
        }
        _ => false,
    }
}

#[derive(Debug, Clone)]
pub struct BrowserProfile {
    pub browser_id: &'static str,
    pub browser_name: &'static str,
    pub family: BrowserFamily,
    pub name: String,
    pub root: PathBuf,
}

pub fn profiles_for(browser: &'static BrowserDef) -> Vec<BrowserProfile> {
    let mut out = Vec::new();
    for template in browser.roots {
        let Ok(expanded) = paths::expand_env(template) else {
            continue;
        };
        let roots = if paths::contains_wildcards(&expanded) {
            paths::expand_root(&expanded).unwrap_or_default()
        } else {
            vec![PathBuf::from(expanded)]
        };
        for root in roots {
            if !root.exists() {
                continue;
            }
            match browser.family {
                BrowserFamily::InternetExplorer => {
                    // IE has one machine-level data set rather than browser profiles.
                    out.push(BrowserProfile {
                        browser_id: browser.id,
                        browser_name: browser.name,
                        family: browser.family,
                        name: "Default".into(),
                        root: root.clone(),
                    });
                }
                BrowserFamily::Chromium => {
                    if root.join("Preferences").exists() || root.join("History").exists() {
                        out.push(BrowserProfile {
                            browser_id: browser.id,
                            browser_name: browser.name,
                            family: browser.family,
                            name: "Default".into(),
                            root: root.clone(),
                        });
                    }
                    if let Ok(entries) = fs::read_dir(&root) {
                        for entry in entries.flatten() {
                            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                                continue;
                            }
                            let name = entry.file_name().to_string_lossy().to_string();
                            let p = entry.path();
                            if name == "Default"
                                || name.starts_with("Profile ")
                                || name == "Guest Profile"
                                || name == "System Profile"
                            {
                                if p.join("Preferences").exists()
                                    || p.join("History").exists()
                                    || p.join("Network").join("Cookies").exists()
                                {
                                    out.push(BrowserProfile {
                                        browser_id: browser.id,
                                        browser_name: browser.name,
                                        family: browser.family,
                                        name,
                                        root: p,
                                    });
                                }
                            }
                        }
                    }
                }
                BrowserFamily::Firefox => {
                    let profiles = root.join("Profiles");
                    if profiles.is_dir() {
                        if let Ok(entries) = fs::read_dir(&profiles) {
                            for entry in entries.flatten() {
                                if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                                    continue;
                                }
                                let p = entry.path();
                                if p.join("prefs.js").exists() || p.join("places.sqlite").exists() {
                                    out.push(BrowserProfile {
                                        browser_id: browser.id,
                                        browser_name: browser.name,
                                        family: browser.family,
                                        name: entry.file_name().to_string_lossy().to_string(),
                                        root: p,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| a.root.cmp(&b.root));
    out.dedup_by(|a, b| a.root == b.root);
    out
}

pub fn all_profiles() -> Vec<BrowserProfile> {
    let mut out = Vec::new();
    for browser in BROWSERS {
        out.extend(profiles_for(browser));
    }
    out
}

#[derive(Debug, Clone)]
pub struct BrowserItem {
    pub browser: String,
    pub profile: String,
    pub display: String,
    pub path: Option<PathBuf>,
    pub bytes: u64,
    pub items: u64,
    pub handler: String,
    pub detail: Option<String>,
    pub risk: Risk,
    pub locked: bool,
}

impl BrowserItem {
    pub fn id_parts(&self) -> Vec<&str> {
        vec![
            "browser",
            self.handler.as_str(),
            self.path
                .as_ref()
                .map(|p| p.to_str().unwrap_or(""))
                .unwrap_or(""),
        ]
    }
}

pub fn scan_key(key: &str, allowlist: &[CookieEntry]) -> Result<Vec<BrowserItem>, String> {
    let parsed = parse_key(key).ok_or_else(|| format!("Unknown browser action: {key}"))?;
    let profiles = profiles_for(parsed.browser);
    let mut items = Vec::new();
    for profile in profiles {
        let mut found = match parsed.kind {
            BrowserKind::Cache => scan_cache(&profile),
            BrowserKind::Cookies => scan_sqlite(&profile, "cookies", allowlist),
            BrowserKind::History => scan_sqlite(&profile, "history", allowlist),
            BrowserKind::Download => scan_downloads(&profile),
            BrowserKind::Form => scan_sqlite(&profile, "form", allowlist),
            BrowserKind::Password => scan_sqlite(&profile, "password", allowlist),
            BrowserKind::Session => scan_session(&profile),
            BrowserKind::LastDownloadLocation => scan_last_download(&profile),
            BrowserKind::CompactDatabases => scan_compact(&profile),
            BrowserKind::RecentlyTypedUrls => scan_sqlite(&profile, "typed", allowlist),
            BrowserKind::SnapLocation => scan_snap(&profile),
            BrowserKind::WebsiteIcons => scan_sqlite(&profile, "icons", allowlist),
            BrowserKind::InternetTemp => scan_ie(&profile, "temp"),
            BrowserKind::InternetCookies => scan_ie(&profile, "cookies"),
            BrowserKind::InternetHistory => scan_ie(&profile, "history"),
            BrowserKind::InternetTypedUrls => scan_ie(&profile, "typed"),
        }?;
        items.append(&mut found);
    }
    Ok(items)
}

fn display_profile(profile: &BrowserProfile) -> String {
    if profile.name == "Default" {
        profile.browser_name.to_string()
    } else {
        format!("{} — {}", profile.browser_name, profile.name)
    }
}

fn scan_cache(profile: &BrowserProfile) -> Result<Vec<BrowserItem>, String> {
    let dirs: Vec<PathBuf> = match profile.family {
        BrowserFamily::Chromium => [
            "Cache",
            "Code Cache",
            "GPUCache",
            "DawnCache",
            "GrShaderCache",
            "ShaderCache",
            "Service Worker\\CacheStorage",
        ]
        .iter()
        .map(|name| profile.root.join(name))
        .filter(|p| p.exists())
        .collect(),
        BrowserFamily::Firefox => ["cache2", "startupCache", "thumbnails"]
            .iter()
            .map(|name| profile.root.join(name))
            .filter(|p| p.exists())
            .collect(),
        BrowserFamily::InternetExplorer => Vec::new(),
    };
    let mut out = Vec::new();
    for dir in dirs {
        let (bytes, items) = dir_size(&dir);
        if bytes == 0 && items == 0 {
            continue;
        }
        out.push(BrowserItem {
            browser: profile.browser_name.into(),
            profile: profile.name.clone(),
            display: format!("{} — {}", display_profile(profile), cache_label(&dir)),
            path: Some(dir.clone()),
            bytes,
            items,
            handler: format!("browser_cache:{}", profile.browser_id),
            detail: Some("Browser cache. It is rebuilt on demand and contains no saved passwords or bookmarks.".into()),
            risk: Risk::Safe,
            locked: is_locked(&dir),
        });
    }
    Ok(out)
}

fn cache_label(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "cache".into())
}

fn scan_sqlite(
    profile: &BrowserProfile,
    kind: &str,
    _allowlist: &[CookieEntry],
) -> Result<Vec<BrowserItem>, String> {
    let (path, count_sql, label, handler, risk, detail) = match (profile.family, kind) {
        (BrowserFamily::Chromium, "cookies") => {
            let path = chromium_cookie_path(&profile.root);
            (
                path,
                "SELECT COUNT(*) FROM cookies",
                "Cookies",
                "browser_cookies",
                Risk::Caution,
                "Cookie store. Protected sites are kept; all other cookies are deleted.",
            )
        }
        (BrowserFamily::Chromium, "history") => (
            Some(profile.root.join("History")),
            "SELECT COUNT(*) FROM urls",
            "History",
            "browser_history",
            Risk::Caution,
            "Browsing history. Bookmarks are not stored in this database and are preserved.",
        ),
        (BrowserFamily::Chromium, "form") => (
            Some(profile.root.join("Web Data")),
            "SELECT COUNT(*) FROM autofill",
            "Form data",
            "browser_form",
            Risk::Caution,
            "Address and form autofill entries. Saved passwords are separate.",
        ),
        (BrowserFamily::Chromium, "password") => (
            Some(profile.root.join("Login Data")),
            "SELECT COUNT(*) FROM logins",
            "Saved passwords",
            "browser_password",
            Risk::Warning,
            "Saved password records. This does not change the password on any website.",
        ),
        (BrowserFamily::Chromium, "typed") => (
            Some(profile.root.join("History")),
            "SELECT COUNT(*) FROM keyword_search_terms",
            "Typed and search terms",
            "browser_typed",
            Risk::Caution,
            "Terms typed into the address bar and site search boxes.",
        ),
        (BrowserFamily::Chromium, "icons") => (
            Some(profile.root.join("Favicons")),
            "SELECT COUNT(*) FROM icon_mapping",
            "Website icons",
            "browser_icons",
            Risk::Safe,
            "Cached website icons. They are rebuilt when sites are visited.",
        ),
        (BrowserFamily::Firefox, "cookies") => (
            Some(profile.root.join("cookies.sqlite")),
            "SELECT COUNT(*) FROM moz_cookies",
            "Cookies",
            "browser_cookies",
            Risk::Caution,
            "Cookie store. Protected sites are kept; all other cookies are deleted.",
        ),
        (BrowserFamily::Firefox, "history") => (
            Some(profile.root.join("places.sqlite")),
            "SELECT COUNT(*) FROM moz_places",
            "History",
            "browser_history",
            Risk::Caution,
            "Browsing history. Bookmarked pages are preserved.",
        ),
        (BrowserFamily::Firefox, "form") => (
            Some(profile.root.join("formhistory.sqlite")),
            "SELECT COUNT(*) FROM moz_formhistory",
            "Form data",
            "browser_form",
            Risk::Caution,
            "Address and form autofill entries. Saved passwords are separate.",
        ),
        (BrowserFamily::Firefox, "password") => (
            Some(profile.root.join("logins.json")),
            "1",
            "Saved passwords",
            "browser_password_file",
            Risk::Warning,
            "Saved password file. This does not change the password on any website.",
        ),
        (BrowserFamily::Firefox, "typed") => (
            Some(profile.root.join("places.sqlite")),
            "SELECT COUNT(*) FROM moz_inputhistory",
            "Typed and search terms",
            "browser_typed",
            Risk::Caution,
            "Terms typed into the address bar and site search boxes.",
        ),
        (BrowserFamily::Firefox, "icons") => (
            Some(profile.root.join("favicons.sqlite")),
            "SELECT COUNT(*) FROM moz_icons",
            "Website icons",
            "browser_icons",
            Risk::Safe,
            "Cached website icons. They are rebuilt when sites are visited.",
        ),
        _ => return Ok(Vec::new()),
    };
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    if !path.exists() {
        return Ok(Vec::new());
    }
    let count = if count_sql == "1" {
        1
    } else {
        sqlite_count(&path, count_sql).unwrap_or(0)
    };
    let bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    Ok(vec![BrowserItem {
        browser: profile.browser_name.into(),
        profile: profile.name.clone(),
        display: format!("{} — {}", display_profile(profile), label),
        path: Some(path.clone()),
        bytes,
        items: if count == 0 && bytes > 0 { 1 } else { count },
        handler: handler.into(),
        detail: Some(detail.into()),
        risk,
        locked: is_locked(&path),
    }])
}

fn scan_downloads(profile: &BrowserProfile) -> Result<Vec<BrowserItem>, String> {
    let history = profile.root.join("History");
    if !history.exists() {
        return Ok(Vec::new());
    }
    let count = sqlite_count(&history, "SELECT COUNT(*) FROM downloads").unwrap_or(0);
    if count == 0 {
        return Ok(Vec::new());
    }
    Ok(vec![BrowserItem {
        browser: profile.browser_name.into(),
        profile: profile.name.clone(),
        display: format!("{} — Download history", display_profile(profile)),
        path: Some(history.clone()),
        bytes: fs::metadata(&history).map(|m| m.len()).unwrap_or(0),
        items: count,
        handler: "browser_downloads".into(),
        detail: Some(
            "Download history. The downloaded files stay where they are; only the record is removed."
                .into(),
        ),
        risk: Risk::Safe,
        locked: is_locked(&history),
    }])
}

fn scan_session(profile: &BrowserProfile) -> Result<Vec<BrowserItem>, String> {
    let mut files = Vec::new();
    match profile.family {
        BrowserFamily::Chromium => {
            for name in [
                "Current Session",
                "Current Tabs",
                "Last Session",
                "Last Tabs",
            ] {
                let p = profile.root.join(name);
                if p.exists() {
                    files.push(p);
                }
            }
        }
        BrowserFamily::Firefox => {
            for name in ["sessionstore.jsonlz4", "sessionstore.js"] {
                let p = profile.root.join(name);
                if p.exists() {
                    files.push(p);
                }
            }
            let dir = profile.root.join("sessionstore-backups");
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    if entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                        files.push(entry.path());
                    }
                }
            }
        }
        BrowserFamily::InternetExplorer => {}
    }
    let mut out = Vec::new();
    for p in files {
        let bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        out.push(BrowserItem {
            browser: profile.browser_name.into(),
            profile: profile.name.clone(),
            display: format!(
                "{} — {}",
                display_profile(profile),
                p.file_name().unwrap_or_default().to_string_lossy()
            ),
            path: Some(p.clone()),
            bytes,
            items: 1,
            handler: "browser_session_file".into(),
            detail: Some(
                "Saved session or open-tab state. The browser will not reopen these tabs automatically."
                    .into(),
            ),
            risk: Risk::Caution,
            locked: is_locked(&p),
        });
    }
    Ok(out)
}

fn scan_last_download(profile: &BrowserProfile) -> Result<Vec<BrowserItem>, String> {
    match profile.family {
        BrowserFamily::Chromium => {
            let p = profile.root.join("Preferences");
            if !p.exists() {
                return Ok(Vec::new());
            }
            let text = fs::read_to_string(&p).unwrap_or_default();
            let value = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| {
                    v.get("download")
                        .and_then(|d| d.get("default_directory"))
                        .and_then(|d| d.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default();
            Ok(vec![BrowserItem {
                browser: profile.browser_name.into(),
                profile: profile.name.clone(),
                display: format!("{} — Last download folder", display_profile(profile)),
                path: Some(p.clone()),
                bytes: fs::metadata(&p).map(|m| m.len()).unwrap_or(0),
                items: if value.is_empty() { 0 } else { 1 },
                handler: "browser_last_download".into(),
                detail: Some(if value.is_empty() {
                    "No saved download folder.".into()
                } else {
                    format!("Remembered folder: {value}")
                }),
                risk: Risk::Safe,
                locked: is_locked(&p),
            }])
        }
        BrowserFamily::Firefox => {
            let p = profile.root.join("prefs.js");
            if !p.exists() {
                return Ok(Vec::new());
            }
            Ok(vec![BrowserItem {
                browser: profile.browser_name.into(),
                profile: profile.name.clone(),
                display: format!("{} — Last download folder", display_profile(profile)),
                path: Some(p.clone()),
                bytes: fs::metadata(&p).map(|m| m.len()).unwrap_or(0),
                items: 1,
                handler: "browser_last_download".into(),
                detail: Some("Firefox's remembered download folder.".into()),
                risk: Risk::Safe,
                locked: is_locked(&p),
            }])
        }
        BrowserFamily::InternetExplorer => Ok(Vec::new()),
    }
}

fn scan_compact(profile: &BrowserProfile) -> Result<Vec<BrowserItem>, String> {
    let candidates: Vec<PathBuf> = match profile.family {
        BrowserFamily::Chromium => [
            "History",
            "Cookies",
            "Network\\Cookies",
            "Web Data",
            "Login Data",
            "Favicons",
        ]
        .iter()
        .map(|n| profile.root.join(n))
        .filter(|p| p.exists())
        .collect(),
        BrowserFamily::Firefox => [
            "places.sqlite",
            "cookies.sqlite",
            "formhistory.sqlite",
            "favicons.sqlite",
        ]
        .iter()
        .map(|n| profile.root.join(n))
        .filter(|p| p.exists())
        .collect(),
        BrowserFamily::InternetExplorer => Vec::new(),
    };
    let mut out = Vec::new();
    for p in candidates {
        out.push(BrowserItem {
            browser: profile.browser_name.into(),
            profile: profile.name.clone(),
            display: format!(
                "{} — Compact {}",
                display_profile(profile),
                p.file_name().unwrap_or_default().to_string_lossy()
            ),
            path: Some(p.clone()),
            bytes: fs::metadata(&p).map(|m| m.len()).unwrap_or(0),
            items: 1,
            handler: "browser_compact".into(),
            detail: Some(
                "Rebuilds the database file to reclaim free pages. No rows are removed.".into(),
            ),
            risk: Risk::Safe,
            locked: is_locked(&p),
        });
    }
    Ok(out)
}

fn scan_snap(profile: &BrowserProfile) -> Result<Vec<BrowserItem>, String> {
    if profile.family != BrowserFamily::Chromium {
        return Ok(Vec::new());
    }
    let p = profile.root.join("snapshots");
    if !p.exists() {
        return Ok(Vec::new());
    }
    let (bytes, items) = dir_size(&p);
    Ok(vec![BrowserItem {
        browser: profile.browser_name.into(),
        profile: profile.name.clone(),
        display: format!("{} — Snapshots", display_profile(profile)),
        path: Some(p.clone()),
        bytes,
        items,
        handler: "browser_snap".into(),
        detail: Some("Browser snapshot files.".into()),
        risk: Risk::Safe,
        locked: false,
    }])
}

fn scan_ie(profile: &BrowserProfile, kind: &str) -> Result<Vec<BrowserItem>, String> {
    if profile.family != BrowserFamily::InternetExplorer {
        return Ok(Vec::new());
    }
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let roaming = std::env::var("APPDATA").unwrap_or_default();
    let (path, label, risk) = match kind {
        "temp" => (
            PathBuf::from(local).join(r"Microsoft\Windows\INetCache"),
            "Internet cache",
            Risk::Safe,
        ),
        "cookies" => (
            PathBuf::from(roaming).join(r"Microsoft\Windows\Cookies"),
            "Cookies",
            Risk::Caution,
        ),
        "history" => (
            PathBuf::from(local).join(r"Microsoft\Windows\History"),
            "History",
            Risk::Caution,
        ),
        "typed" => (
            PathBuf::from(local).join(r"Microsoft\Windows\History\History.IE5"),
            "Typed addresses",
            Risk::Caution,
        ),
        _ => return Ok(Vec::new()),
    };
    if !path.exists() {
        return Ok(Vec::new());
    }
    let (bytes, items) = dir_size(&path);
    Ok(vec![BrowserItem {
        browser: "Internet Explorer".into(),
        profile: "Default".into(),
        display: format!("Internet Explorer — {label}"),
        path: Some(path.clone()),
        bytes,
        items,
        handler: format!("browser_ie:{kind}"),
        detail: Some(
            "Legacy Internet Explorer data. Modern Windows apps may still read it.".into(),
        ),
        risk,
        locked: false,
    }])
}

fn chromium_cookie_path(root: &Path) -> Option<PathBuf> {
    let network = root.join("Network").join("Cookies");
    if network.exists() {
        Some(network)
    } else {
        let legacy = root.join("Cookies");
        legacy.exists().then_some(legacy)
    }
}

fn sqlite_count(path: &Path, sql: &str) -> Option<u64> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let count: i64 = conn.query_row(sql, [], |row| row.get(0)).ok()?;
    Some(count.max(0) as u64)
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

pub fn is_locked(path: &Path) -> bool {
    if path.is_dir() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .share_mode(0x7)
            .open(path)
            .is_err()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BrowserCleanResult {
    pub bytes: u64,
    pub items: u64,
    pub message: String,
    pub backup_path: Option<String>,
}

pub fn clean_item(
    handler: &str,
    path: &Path,
    allowlist: &[CookieEntry],
    secure_delete: bool,
    passes: u32,
) -> Result<BrowserCleanResult, String> {
    if handler.starts_with("browser_cache") || handler == "browser_snap" {
        return delete_directory_contents(path, secure_delete, passes);
    }
    if handler == "browser_session_file" {
        let bytes = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if secure_delete {
            crate::wipe::secure_delete_file(path, passes)?;
        } else {
            fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        return Ok(BrowserCleanResult {
            bytes,
            items: 1,
            message: "Session file removed.".into(),
            backup_path: None,
        });
    }
    if handler == "browser_last_download" {
        return clear_last_download(path);
    }
    if handler == "browser_password_file" {
        let bytes = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let backup = backup_file(path)?;
        fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let key = path.with_file_name("key4.db");
        if key.exists() {
            let _ = backup_file(&key);
            let _ = fs::remove_file(&key);
        }
        return Ok(BrowserCleanResult {
            bytes,
            items: 1,
            message: "Saved password file removed. A local backup was kept.".into(),
            backup_path: Some(backup),
        });
    }
    if handler == "browser_compact" {
        return compact_database(path);
    }
    if handler == "browser_ie:temp"
        || handler == "browser_ie:cookies"
        || handler == "browser_ie:history"
        || handler == "browser_ie:typed"
    {
        return delete_directory_contents(path, secure_delete, passes);
    }
    // SQLite-backed handlers.
    clean_sqlite(handler, path, allowlist)
}

fn delete_directory_contents(
    path: &Path,
    secure_delete: bool,
    passes: u32,
) -> Result<BrowserCleanResult, String> {
    let mut bytes = 0u64;
    let mut items = 0u64;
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
            let res = if secure_delete {
                crate::wipe::secure_delete_file(p, passes)
            } else {
                fs::remove_file(p).map_err(|e| e.to_string())
            };
            match res {
                Ok(()) => {
                    bytes = bytes.saturating_add(size);
                    items += 1;
                }
                Err(e) => errors.push(format!("{}: {e}", p.display())),
            }
        } else if entry.file_type().is_dir() {
            let _ = fs::remove_dir(p);
        }
    }
    if errors.is_empty() {
        Ok(BrowserCleanResult {
            bytes,
            items,
            message: "Cache contents removed; the cache folder was kept.".into(),
            backup_path: None,
        })
    } else {
        Err(errors.join("; "))
    }
}

fn backup_file(path: &Path) -> Result<String, String> {
    let dir = util::backup_dir().join("browser");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "database".into());
    let target = dir.join(format!("{}_{}", util::timestamp_compact(), name));
    fs::copy(path, &target).map_err(|e| format!("could not back up {}: {e}", path.display()))?;
    Ok(target.to_string_lossy().to_string())
}

fn compact_database(path: &Path) -> Result<BrowserCleanResult, String> {
    let before = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let backup = backup_file(path)?;
    let conn = Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    conn.execute_batch("PRAGMA busy_timeout=3000; VACUUM;")
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let after = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    Ok(BrowserCleanResult {
        bytes: before.saturating_sub(after),
        items: 1,
        message: format!(
            "Database compacted ({} reclaimed).",
            util::format_bytes(before.saturating_sub(after))
        ),
        backup_path: Some(backup),
    })
}

fn clean_sqlite(
    handler: &str,
    path: &Path,
    allowlist: &[CookieEntry],
) -> Result<BrowserCleanResult, String> {
    if !path.exists() {
        return Err(format!("{} no longer exists", path.display()));
    }
    let backup = backup_file(path)?;
    let mut conn = Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(4))
        .map_err(|e| e.to_string())?;
    let before = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    let removed = match handler {
        "browser_history" => {
            if table_exists(&tx, "moz_places") {
                let before: i64 = tx
                    .query_row("SELECT COUNT(*) FROM moz_places", [], |r| r.get(0))
                    .unwrap_or(0);
                let _ = tx.execute("DELETE FROM moz_historyvisits", []);
                let _ = tx.execute(
                    "DELETE FROM moz_places WHERE id NOT IN (SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL)",
                    [],
                );
                before.max(0) as u64
            } else {
                let before: i64 = tx
                    .query_row("SELECT COUNT(*) FROM urls", [], |r| r.get(0))
                    .unwrap_or(0);
                for sql in [
                    "DELETE FROM visits",
                    "DELETE FROM visit_source",
                    "DELETE FROM urls",
                    "DELETE FROM keyword_search_terms",
                    "DELETE FROM segments",
                    "DELETE FROM segment_usage",
                ] {
                    let _ = tx.execute(sql, []);
                }
                before.max(0) as u64
            }
        }
        "browser_downloads" => {
            let before: i64 = tx
                .query_row("SELECT COUNT(*) FROM downloads", [], |r| r.get(0))
                .unwrap_or(0);
            for sql in [
                "DELETE FROM downloads_url_chains",
                "DELETE FROM downloads_slices",
                "DELETE FROM downloads",
            ] {
                let _ = tx.execute(sql, []);
            }
            before.max(0) as u64
        }
        "browser_form" => {
            if table_exists(&tx, "moz_formhistory") {
                let n: i64 = tx
                    .query_row("SELECT COUNT(*) FROM moz_formhistory", [], |r| r.get(0))
                    .unwrap_or(0);
                let _ = tx.execute("DELETE FROM moz_formhistory", []);
                n.max(0) as u64
            } else {
                let n: i64 = tx
                    .query_row("SELECT COUNT(*) FROM autofill", [], |r| r.get(0))
                    .unwrap_or(0);
                for sql in [
                    "DELETE FROM autofill",
                    "DELETE FROM autofill_profiles",
                    "DELETE FROM autofill_profile_names",
                    "DELETE FROM autofill_profile_emails",
                    "DELETE FROM autofill_profile_phones",
                ] {
                    let _ = tx.execute(sql, []);
                }
                n.max(0) as u64
            }
        }
        "browser_password" => {
            let n: i64 = tx
                .query_row("SELECT COUNT(*) FROM logins", [], |r| r.get(0))
                .unwrap_or(0);
            let _ = tx.execute("DELETE FROM logins", []);
            n.max(0) as u64
        }
        "browser_typed" => {
            if table_exists(&tx, "moz_inputhistory") {
                let n: i64 = tx
                    .query_row("SELECT COUNT(*) FROM moz_inputhistory", [], |r| r.get(0))
                    .unwrap_or(0);
                let _ = tx.execute("DELETE FROM moz_inputhistory", []);
                n.max(0) as u64
            } else {
                let n: i64 = tx
                    .query_row("SELECT COUNT(*) FROM keyword_search_terms", [], |r| {
                        r.get(0)
                    })
                    .unwrap_or(0);
                let _ = tx.execute("DELETE FROM keyword_search_terms", []);
                n.max(0) as u64
            }
        }
        "browser_icons" => {
            if table_exists(&tx, "moz_icons") {
                let n: i64 = tx
                    .query_row("SELECT COUNT(*) FROM moz_icons", [], |r| r.get(0))
                    .unwrap_or(0);
                let _ = tx.execute("DELETE FROM moz_icons", []);
                let _ = tx.execute("DELETE FROM moz_icons_to_pages", []);
                n.max(0) as u64
            } else {
                let n: i64 = tx
                    .query_row("SELECT COUNT(*) FROM icon_mapping", [], |r| r.get(0))
                    .unwrap_or(0);
                let _ = tx.execute("DELETE FROM icon_mapping", []);
                let _ = tx.execute("DELETE FROM favicons", []);
                n.max(0) as u64
            }
        }
        "browser_cookies" => {
            let mut hosts: Vec<String> = Vec::new();
            if table_exists(&tx, "moz_cookies") {
                let mut stmt = tx
                    .prepare("SELECT host FROM moz_cookies")
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(|e| e.to_string())?;
                for row in rows.flatten() {
                    hosts.push(row);
                }
                drop(stmt);
                let mut n = 0u64;
                for host in hosts {
                    if !cookie_allowed(&host, allowlist) {
                        n += tx
                            .execute("DELETE FROM moz_cookies WHERE host = ?1", [&host])
                            .unwrap_or(0) as u64;
                    }
                }
                n
            } else {
                let mut stmt = tx
                    .prepare("SELECT host_key FROM cookies")
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(|e| e.to_string())?;
                for row in rows.flatten() {
                    hosts.push(row);
                }
                drop(stmt);
                let mut n = 0u64;
                for host in hosts {
                    if !cookie_allowed(&host, allowlist) {
                        n += tx
                            .execute("DELETE FROM cookies WHERE host_key = ?1", [&host])
                            .unwrap_or(0) as u64;
                    }
                }
                n
            }
        }
        _ => return Err(format!("Unknown browser handler: {handler}")),
    };
    tx.commit().map_err(|e| e.to_string())?;
    let _ = conn.execute_batch("VACUUM;");
    let after = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    Ok(BrowserCleanResult {
        bytes: before.saturating_sub(after),
        items: removed,
        message: format!("Removed {removed} records. Backup kept."),
        backup_path: Some(backup),
    })
}

fn table_exists(conn: &Connection, table: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
        [table],
        |_| Ok(()),
    )
    .is_ok()
}

pub fn cookie_allowed(host: &str, allowlist: &[CookieEntry]) -> bool {
    let host = host.trim_start_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    for entry in allowlist {
        let raw = entry.url.trim();
        if raw.is_empty() {
            continue;
        }
        let candidate = raw
            .split("://")
            .nth(1)
            .unwrap_or(raw)
            .split('/')
            .next()
            .unwrap_or(raw)
            .split(':')
            .next()
            .unwrap_or(raw)
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if candidate.is_empty() {
            continue;
        }
        if host == candidate || host.ends_with(&format!(".{candidate}")) {
            return true;
        }
    }
    false
}

fn clear_last_download(path: &Path) -> Result<BrowserCleanResult, String> {
    if path.file_name().and_then(|s| s.to_str()) == Some("Preferences") {
        let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let mut value: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("Preferences: {e}"))?;
        if let Some(download) = value.get_mut("download").and_then(|v| v.as_object_mut()) {
            download.insert(
                "default_directory".into(),
                serde_json::Value::String(String::new()),
            );
        }
        let out = serde_json::to_vec_pretty(&value).map_err(|e| e.to_string())?;
        util::atomic_write(path, &out).map_err(|e| e.to_string())?;
        return Ok(BrowserCleanResult {
            bytes: 0,
            items: 1,
            message: "Remembered download folder cleared.".into(),
            backup_path: None,
        });
    }
    // Firefox prefs.js
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut out = String::new();
    for line in text.lines() {
        if line.contains("browser.download.dir") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    util::atomic_write(path, out.as_bytes()).map_err(|e| e.to_string())?;
    Ok(BrowserCleanResult {
        bytes: 0,
        items: 1,
        message: "Remembered download folder cleared.".into(),
        backup_path: None,
    })
}
