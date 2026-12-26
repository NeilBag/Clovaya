use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::model::{Risk, RuleSectionInfo, RuleSummary};
use crate::paths;
use crate::util;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RulePack {
    pub revision: u32,
    pub sections: Vec<Section>,
    pub by_category: BTreeMap<String, Vec<String>>,
    pub warnings: Vec<String>,
}

impl RulePack {
    pub fn section(&self, key: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.key == key)
    }

    pub fn selected_sections(&self, selected: &BTreeSet<String>) -> Vec<&Section> {
        if selected.is_empty() {
            self.sections
                .iter()
                .filter(|s| s.default_selected)
                .collect()
        } else {
            self.sections
                .iter()
                .filter(|s| selected.contains(&s.key))
                .collect()
        }
    }

    pub fn summary(&self) -> RuleSummary {
        let mut categories = BTreeMap::new();
        for s in &self.sections {
            *categories.entry(s.category.clone()).or_insert(0usize) += 1;
        }
        RuleSummary {
            revision: self.revision,
            section_count: self.sections.len(),
            categories,
            sections: self
                .sections
                .iter()
                .map(|s| RuleSectionInfo {
                    key: s.key.clone(),
                    name: s.name.clone(),
                    category: s.category.clone(),
                    health_group: s.health_group.clone(),
                    default_selected: s.default_selected,
                    risk: s.risk,
                    description: s.description.clone(),
                    file_keys: s.file_keys.len(),
                    reg_keys: s.reg_keys.len(),
                    special_keys: s.special_keys.len(),
                    warning: s.warning.clone(),
                    custom: s.custom,
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub key: String,
    pub name: String,
    pub id: u32,
    pub category: String,
    pub health_group: String,
    pub default_selected: bool,
    pub risk: Risk,
    pub description: Option<String>,
    pub warning: Option<String>,
    pub safety_note: Option<String>,
    pub detection: Detection,
    pub os_gate: Option<String>,
    pub file_keys: Vec<FileKey>,
    pub reg_keys: Vec<RegKey>,
    pub excludes: Vec<SectionExclude>,
    pub special_keys: Vec<String>,
    pub custom: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Detection {
    pub terms: Vec<DetectTerm>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DetectTerm {
    Registry { hive: String, path: String },
    File(String),
    Special(String),
}

impl Detection {
    pub fn matches(&self) -> bool {
        self.terms.is_empty() || self.terms.iter().any(|t| t.matches())
    }
}

impl DetectTerm {
    fn matches(&self) -> bool {
        match self {
            Self::Registry { hive, path } => registry_key_exists(hive, path),
            Self::File(template) => {
                let expanded = match paths::expand_env(template) {
                    Ok(p) => p,
                    Err(_) => return false,
                };
                if paths::contains_wildcards(&expanded) {
                    paths::expand_root(&expanded)
                        .map(|v| !v.is_empty())
                        .unwrap_or(false)
                } else {
                    Path::new(&expanded).exists()
                }
            }
            Self::Special(name) => crate::browser::detect_special(name),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileKey {
    pub root: String,
    pub patterns: Vec<String>,
    pub recurse: bool,
    pub remove_self: bool,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegKey {
    pub hive: String,
    pub path: String,
    pub value: Option<String>,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SectionExclude {
    File { path: String, patterns: Vec<String> },
    Reg { path: String },
}

impl SectionExclude {
    pub fn matches_file(&self, path: &str, file_name: &str) -> bool {
        match self {
            Self::File { path: p, patterns } => {
                let target = paths::normalize_for_compare(path);
                let root = paths::normalize_for_compare(p);
                if target != root && !target.starts_with(&(root + "\\")) {
                    return false;
                }
                if patterns.is_empty() {
                    return true;
                }
                patterns.iter().any(|pat| paths::glob_match(file_name, pat))
            }
            Self::Reg { .. } => false,
        }
    }

    pub fn matches_reg(&self, key: &str, value: Option<&str>) -> bool {
        match self {
            Self::Reg { path } => {
                let mut target = paths::normalize_for_compare(key);
                if let Some(value) = value {
                    target.push('|');
                    target.push_str(&value.to_ascii_lowercase());
                }
                let rule = paths::normalize_for_compare(path);
                target == rule || target.starts_with(&(rule + "\\"))
            }
            Self::File { .. } => false,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct RawSection {
    name: String,
    entries: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default)]
struct RawIni {
    sections: Vec<RawSection>,
}

fn parse_ini(text: &str) -> Result<RawIni, String> {
    let mut out = RawIni::default();
    let mut current: Option<usize> = None;
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim().trim_start_matches('\u{feff}').trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let name = inner.trim().to_string();
            if name.is_empty() {
                return Err(format!("line {}: empty section name", index + 1));
            }
            out.sections.push(RawSection {
                name,
                entries: Vec::new(),
            });
            current = Some(out.sections.len() - 1);
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            // Unknown malformed keys are warnings, not fatal; skip them.
            continue;
        };
        let Some(idx) = current else {
            return Err(format!("line {}: assignment outside a section", index + 1));
        };
        out.sections[idx]
            .entries
            .push((key.trim().to_ascii_lowercase(), value.trim().to_string()));
    }
    Ok(out)
}

fn num_suffix(key: &str, prefix: &str) -> Option<u32> {
    let rest = key.strip_prefix(prefix)?;
    if rest.is_empty() {
        Some(0)
    } else {
        rest.parse::<u32>().ok()
    }
}

fn categories() -> BTreeMap<u32, &'static str> {
    [
        (3001, "Internet Explorer"),
        (3002, "Windows Explorer"),
        (3003, "System"),
        (3004, "Advanced"),
        (3005, "Microsoft Edge (legacy)"),
        (3006, "Microsoft Edge"),
        (3007, "Downloads"),
        (3021, "Applications"),
        (3022, "Internet"),
        (3023, "Multimedia"),
        (3024, "Utilities"),
        (3025, "Windows"),
        (3026, "Firefox"),
        (3027, "Opera"),
        (3028, "Safari"),
        (3029, "Google Chrome"),
        (3030, "Thunderbird"),
        (3031, "Windows Store"),
        (3032, "Clovaya Browser"),
        (3033, "Vivaldi"),
        (3034, "Brave"),
        (3035, "Opera GX"),
        (3036, "Spotify"),
        (3037, "Avast Secure Browser"),
        (3038, "AVG Secure Browser"),
        (3039, "Arc Browser"),
        (3040, "iTunes"),
        (3042, "WhatsApp"),
        (3043, "Norton Private Browser"),
        (3044, "Avira Secure Browser"),
        (3501, "Registry"),
    ]
    .into_iter()
    .collect()
}

fn parse_bool(value: &str, default: bool) -> bool {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "checked" => true,
        "false" | "no" | "0" | "unchecked" => false,
        _ => default,
    }
}

fn infer_group(category: &str, name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.contains("registry") || category == "Registry" {
        return "advanced".into();
    }
    if category == "Google Chrome"
        || category == "Firefox"
        || category == "Opera"
        || category == "Safari"
        || category == "Microsoft Edge"
        || category == "Brave"
        || category == "Vivaldi"
        || category == "Opera GX"
        || category == "Thunderbird"
        || category == "Internet Explorer"
        || category == "Internet"
    {
        return "privacy".into();
    }
    if lower.contains("recycle") || lower.contains("history") || lower.contains("cookie") {
        return "privacy".into();
    }
    "space".into()
}

fn parse_section(raw: &RawSection, custom: bool) -> Result<Section, String> {
    let mut id = 0u32;
    let mut category_id = 3021u32;
    let mut name_override = None;
    let mut description = None;
    let mut warning = None;
    let mut safety_note = None;
    let mut group = None;
    let mut risk = Risk::Safe;
    let mut default_selected = true;
    let mut detect_os = None;
    let mut detection = Detection::default();
    let mut file_keys: Vec<(u32, FileKey)> = Vec::new();
    let mut reg_keys: Vec<(u32, RegKey)> = Vec::new();
    let mut excludes = Vec::new();
    let mut special_keys: Vec<(u32, String)> = Vec::new();

    for (key, value) in &raw.entries {
        if let Some(idx) = num_suffix(key, "filekey") {
            if let Some(fk) = parse_file_key(value)? {
                file_keys.push((idx, fk));
            }
            continue;
        }
        if let Some(idx) = num_suffix(key, "regkey") {
            if let Some(rk) = parse_reg_key(value) {
                reg_keys.push((idx, rk));
            }
            continue;
        }
        if let Some(_) = num_suffix(key, "excludekey") {
            if let Some(ex) = parse_exclude(value) {
                excludes.push(ex);
            }
            continue;
        }
        if let Some(idx) = num_suffix(key, "specialkey") {
            special_keys.push((idx, value.trim().to_ascii_uppercase()));
            continue;
        }
        if let Some(_) = num_suffix(key, "detectfile") {
            if !value.trim().is_empty() {
                detection.terms.push(DetectTerm::File(value.trim().into()));
            }
            continue;
        }
        if let Some(_) = num_suffix(key, "detect") {
            if let Some((hive, path)) = parse_detect_registry(value) {
                detection.terms.push(DetectTerm::Registry { hive, path });
            }
            continue;
        }
        if let Some(_) = num_suffix(key, "specialdetect") {
            if !value.trim().is_empty() {
                detection
                    .terms
                    .push(DetectTerm::Special(value.trim().to_ascii_uppercase()));
            }
            continue;
        }
        match key.as_str() {
            "id" => id = value.parse().unwrap_or(0),
            "langsecref" => category_id = value.parse().unwrap_or(3021),
            "langref" => {}
            "default" => default_selected = parse_bool(value, true),
            "detectos" => detect_os = Some(value.trim().to_string()),
            "name" => name_override = Some(value.trim().to_string()),
            "description" => description = Some(value.trim().to_string()),
            "warning" => warning = Some(value.trim().to_string()),
            "safetynote" => safety_note = Some(value.trim().to_string()),
            "group" => {
                let g = value.trim().to_ascii_lowercase();
                if matches!(g.as_str(), "privacy" | "space" | "advanced") {
                    group = Some(g);
                }
            }
            "risk" => {
                risk = match value.trim().to_ascii_lowercase().as_str() {
                    "warning" | "high" => Risk::Warning,
                    "caution" | "medium" => Risk::Caution,
                    _ => Risk::Safe,
                }
            }
            _ => {}
        }
    }

    file_keys.sort_by_key(|(i, _)| *i);
    reg_keys.sort_by_key(|(i, _)| *i);
    special_keys.sort_by_key(|(i, _)| *i);
    let name = name_override.unwrap_or_else(|| raw.name.clone());
    let category = categories()
        .get(&category_id)
        .copied()
        .unwrap_or("Applications")
        .to_string();
    let health_group = group.unwrap_or_else(|| infer_group(&category, &name));
    // The stable key comes from the section header, not the display-name
    // override. A user pack that renames a built-in section must still replace
    // the built-in's selection state rather than create a second section.
    let key = format!(
        "{}#{}",
        raw.name
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string(),
        id
    );
    Ok(Section {
        key,
        name,
        id,
        category,
        health_group,
        default_selected,
        risk,
        description,
        warning,
        safety_note,
        detection,
        os_gate: detect_os,
        file_keys: file_keys.into_iter().map(|(_, k)| k).collect(),
        reg_keys: reg_keys.into_iter().map(|(_, k)| k).collect(),
        excludes,
        special_keys: special_keys.into_iter().map(|(_, k)| k).collect(),
        custom,
    })
}

pub fn parse_file_key(value: &str) -> Result<Option<FileKey>, String> {
    let parts: Vec<&str> = value.split('|').collect();
    if parts.len() > 3 {
        return Err(format!(
            "FileKey has {} parts; at most 3 are allowed",
            parts.len()
        ));
    }
    let root = parts.first().map(|s| s.trim()).unwrap_or("").to_string();
    if root.is_empty() {
        return Ok(None);
    }
    let patterns = if parts.len() >= 2 && !parts[1].trim().is_empty() {
        parts[1]
            .split(';')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
    } else {
        vec!["*".into()]
    };
    let flag = parts.get(2).map(|s| s.trim());
    let recurse = matches!(flag, Some("RECURSE") | Some("REMOVESELF"));
    let remove_self = flag == Some("REMOVESELF");
    Ok(Some(FileKey {
        root,
        patterns: if patterns.is_empty() {
            vec!["*".into()]
        } else {
            patterns
        },
        recurse,
        remove_self,
        raw: value.trim().to_string(),
    }))
}

pub fn parse_reg_key(value: &str) -> Option<RegKey> {
    let mut parts = value.splitn(2, '|');
    let key = parts.next()?.trim();
    let val = parts.next().map(|v| v.trim().to_string());
    let (hive, path) = split_hive(key)?;
    Some(RegKey {
        hive,
        path,
        value: val.filter(|v| !v.is_empty()),
        raw: value.trim().to_string(),
    })
}

fn parse_detect_registry(value: &str) -> Option<(String, String)> {
    split_hive(value.trim())
}

pub fn split_hive(value: &str) -> Option<(String, String)> {
    let value = value.trim();
    let (hive, rest) = value.split_once('\\')?;
    let hive = match hive.trim().to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => "HKLM",
        "HKCU" | "HKEY_CURRENT_USER" => "HKCU",
        "HKCR" | "HKEY_CLASSES_ROOT" => "HKCR",
        "HKU" | "HKEY_USERS" => "HKU",
        "HKCC" | "HKEY_CURRENT_CONFIG" => "HKCC",
        _ => return None,
    };
    Some((hive.into(), rest.to_string()))
}

fn parse_exclude(value: &str) -> Option<SectionExclude> {
    let mut parts = value.split('|');
    let kind = parts.next()?.trim().to_ascii_uppercase();
    if kind == "FILE" {
        let path = parts.next()?.trim().to_string();
        let patterns = parts
            .next()
            .map(|p| {
                p.split(';')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        Some(SectionExclude::File { path, patterns })
    } else if kind == "REG" {
        Some(SectionExclude::Reg {
            path: parts.next()?.trim().to_string(),
        })
    } else {
        None
    }
}

pub fn build_pack(texts: &[(String, bool)]) -> RulePack {
    let mut warnings = Vec::new();
    let mut revision = 0u32;
    let mut sections_by_name: BTreeMap<String, Section> = BTreeMap::new();

    for (text, custom) in texts {
        if text.len() > 10 * 1024 * 1024 {
            warnings.push("A rule file was larger than 10 MB and was skipped.".into());
            continue;
        }
        let parsed = match parse_ini(text) {
            Ok(p) => p,
            Err(e) => {
                warnings.push(format!("Rule file could not be parsed: {e}"));
                continue;
            }
        };
        if parsed.sections.len() > 5_000 {
            warnings.push("A rule file contained more than 5,000 sections and was skipped.".into());
            continue;
        }
        for raw in &parsed.sections {
            if raw.name.eq_ignore_ascii_case("Global") {
                for (k, v) in &raw.entries {
                    if k == "revision" {
                        revision = v.parse().unwrap_or(revision);
                    }
                }
                continue;
            }
            match parse_section(raw, *custom) {
                Ok(section) => {
                    let lname = raw.name.to_ascii_lowercase();
                    if section.file_keys.len() + section.reg_keys.len() + section.special_keys.len()
                        > 100
                    {
                        warnings.push(format!(
                            "Section '{}' exceeded 100 keys and was skipped.",
                            section.name
                        ));
                        continue;
                    }
                    if section
                        .special_keys
                        .iter()
                        .any(|k| !crate::handlers::is_supported(k))
                    {
                        let unknown: Vec<_> = section
                            .special_keys
                            .iter()
                            .filter(|k| !crate::handlers::is_supported(k))
                            .cloned()
                            .collect();
                        warnings.push(format!(
                            "Section '{}' uses unsupported special key(s): {}",
                            section.name,
                            unknown.join(", ")
                        ));
                        if *custom {
                            // User rules cannot name arbitrary handlers.
                            continue;
                        }
                    }
                    sections_by_name.insert(lname, section);
                }
                Err(e) => warnings.push(format!("Section '{}' was skipped: {e}", raw.name)),
            }
        }
    }

    let mut sections: Vec<Section> = sections_by_name.into_values().collect();
    sections.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| a.name.cmp(&b.name))
    });
    let mut by_category: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for s in &sections {
        by_category
            .entry(s.category.clone())
            .or_default()
            .push(s.key.clone());
    }
    RulePack {
        revision,
        sections,
        by_category,
        warnings,
    }
}

pub fn validate_text(text: &str) -> Vec<String> {
    match parse_ini(text) {
        Ok(_) => Vec::new(),
        Err(e) => vec![e],
    }
}

/// Parses INI text into a rule pack (used for dry-run previews).
pub fn parse_text(text: &str) -> RulePack {
    build_pack(&[(text.to_string(), true)])
}

pub fn load_pack() -> RulePack {
    let mut texts: Vec<(String, bool)> =
        vec![(include_str!("../assets/clovaya.ini").to_string(), false)];
    for path in user_rule_paths() {
        if let Ok(text) = fs::read_to_string(&path) {
            texts.push((text, true));
        }
    }
    build_pack(&texts)
}

fn user_rule_paths() -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("winapp2.ini"));
        }
    }
    out.push(util::rules_dir().join("winapp2.ini"));
    out.push(util::rules_dir().join("clovaya-user.ini"));
    if let Ok(program_files) = std::env::var("ProgramFiles") {
        out.push(
            Path::new(&program_files)
                .join("Clovaya")
                .join("winapp2.ini"),
        );
    }
    out.retain(|p| p.exists());
    out
}

#[cfg(windows)]
fn registry_key_exists(hive: &str, path: &str) -> bool {
    use winreg::RegKey;
    use winreg::enums::*;
    let root = match hive.to_ascii_uppercase().as_str() {
        "HKLM" => HKEY_LOCAL_MACHINE,
        "HKCU" => HKEY_CURRENT_USER,
        "HKCR" => HKEY_CLASSES_ROOT,
        "HKU" => HKEY_USERS,
        "HKCC" => HKEY_CURRENT_CONFIG,
        _ => return false,
    };
    let expanded = paths::expand_env(path).unwrap_or_else(|_| path.to_string());
    RegKey::predef(root)
        .open_subkey_with_flags(&expanded, KEY_READ)
        .is_ok()
}

#[cfg(not(windows))]
fn registry_key_exists(_hive: &str, _path: &str) -> bool {
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OsVersion {
    pub major: u32,
    pub minor: u32,
    pub build: u32,
}

fn parse_bound(s: &str) -> (OsVersion, u8) {
    let parts: Vec<&str> = s.split('.').collect();
    let mut nums = [0u32; 3];
    for (i, part) in parts.iter().take(3).enumerate() {
        nums[i] = part.trim().parse::<u32>().unwrap_or(0);
    }
    let n = parts.len().clamp(1, 3) as u8;
    (
        OsVersion {
            major: nums[0],
            minor: nums[1],
            build: nums[2],
        },
        n,
    )
}

fn cmp_prefix(a: OsVersion, b: OsVersion, n: u8) -> std::cmp::Ordering {
    match n {
        1 => a.major.cmp(&b.major),
        2 => (a.major, a.minor).cmp(&(b.major, b.minor)),
        _ => (a.major, a.minor, a.build).cmp(&(b.major, b.minor, b.build)),
    }
}

pub fn os_matches(range: &str, v: OsVersion) -> bool {
    let (lo, hi) = match range.split_once('|') {
        Some(("", hi)) => (None, Some(parse_bound(hi))),
        Some((lo, "")) => (Some(parse_bound(lo)), None),
        Some((lo, hi)) => (Some(parse_bound(lo)), Some(parse_bound(hi))),
        None => (Some(parse_bound(range)), None),
    };
    let at_least = |(b, n): (OsVersion, u8)| cmp_prefix(v, b, n) != std::cmp::Ordering::Less;
    let at_most = |(b, n): (OsVersion, u8)| cmp_prefix(v, b, n) != std::cmp::Ordering::Greater;
    lo.is_none_or(at_least) && hi.is_none_or(at_most)
}

pub fn current_os_version() -> OsVersion {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct RtlOsVersionInfoW {
            size: u32,
            major: u32,
            minor: u32,
            build: u32,
            platform: u32,
            csd: [u16; 128],
        }
        unsafe extern "system" {
            fn RtlGetVersion(info: *mut RtlOsVersionInfoW) -> i32;
        }
        let mut info = RtlOsVersionInfoW {
            size: std::mem::size_of::<RtlOsVersionInfoW>() as u32,
            major: 0,
            minor: 0,
            build: 0,
            platform: 0,
            csd: [0; 128],
        };
        if unsafe { RtlGetVersion(&mut info) } >= 0 {
            return OsVersion {
                major: info.major,
                minor: info.minor,
                build: info.build,
            };
        }
    }
    OsVersion {
        major: 10,
        minor: 0,
        build: 19045,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> OsVersion {
        let (b, _) = parse_bound(s);
        b
    }

    #[test]
    fn single_value_is_a_lower_bound() {
        assert!(os_matches("10.0", v("10.0.22631")));
        assert!(os_matches("10.0.19045", v("10.0.22631")));
        assert!(!os_matches("10.0.22631", v("10.0.19045")));
    }

    #[test]
    fn leading_pipe_is_an_upper_bound() {
        assert!(os_matches("|10.0", v("6.3.9600")));
        // A two-component bound deliberately ignores the build number.
        assert!(os_matches("|10.0", v("10.0.22631")));
        assert!(!os_matches("|5.2", v("6.3.9600")));
        assert!(os_matches("|5.2.9999", v("5.2.9999")));
    }

    #[test]
    fn exact_range_works() {
        assert!(os_matches("6.3|6.3", v("6.3.9600")));
        assert!(!os_matches("6.3|6.3", v("6.2.9200")));
    }

    #[test]
    fn file_key_parsing_matches_the_corrected_grammar() {
        let fk = parse_file_key(r"%TEMP%|*.tmp;*.log|RECURSE")
            .unwrap()
            .unwrap();
        assert_eq!(fk.patterns, vec!["*.tmp", "*.log"]);
        assert!(fk.recurse);
        assert!(!fk.remove_self);

        let bare = parse_file_key(r"%TEMP%").unwrap().unwrap();
        assert_eq!(bare.patterns, vec!["*"]);
        assert!(!bare.recurse);

        assert!(parse_file_key("a|b|c|d").is_err());
    }

    #[test]
    fn remove_self_implies_recursion() {
        let fk = parse_file_key(r"%TEMP%|*|REMOVESELF").unwrap().unwrap();
        assert!(fk.recurse);
        assert!(fk.remove_self);
    }

    #[test]
    fn duplicate_section_names_are_overridden_by_user_pack() {
        let builtin = "[Thing]\nID=1\nFileKey1=%TEMP%|*.tmp\n";
        let user = "[Thing]\nID=1\nFileKey1=%TEMP%|*.log\nName=My Thing\n";
        let pack = build_pack(&[(builtin.to_string(), false), (user.to_string(), true)]);
        assert_eq!(pack.sections.len(), 1);
        assert_eq!(pack.sections[0].name, "My Thing");
        assert_eq!(pack.sections[0].file_keys[0].patterns, vec!["*.log"]);
    }
}
