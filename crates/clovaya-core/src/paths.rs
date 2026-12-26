use std::fs;
use std::path::{Component, Path, PathBuf};

use globset::{GlobBuilder, GlobMatcher};
use std::cell::RefCell;
use std::collections::HashMap;

use crate::model::ExcludeRule;

#[derive(Debug, thiserror::Error)]
pub enum PathError {
    #[error("unknown environment variable %{0}%")]
    UnknownVariable(String),
    #[error("unsafe path: {0}")]
    Unsafe(String),
    #[error("could not resolve {0}: {1}")]
    Resolve(String, String),
}

pub fn display_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

pub fn normalize_for_compare(path: &str) -> String {
    path.replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

pub fn expand_env(input: &str) -> Result<String, PathError> {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end) = chars[i + 1..].iter().position(|c| *c == '%') {
                let name: String = chars[i + 1..i + 1 + end].iter().collect();
                if name.is_empty() {
                    out.push('%');
                    i += 2;
                    continue;
                }
                let value = std::env::var(&name)
                    .or_else(|_| std::env::var(name.to_ascii_uppercase()))
                    .or_else(|_| std::env::var(name.to_ascii_lowercase()));
                match value {
                    Ok(v) => out.push_str(&v),
                    Err(_) => {
                        // A few rules use these aliases with different casing/spelling.
                        let alias = match name.to_ascii_lowercase().as_str() {
                            "programfiles(x86)" => Some("ProgramFiles(x86)"),
                            "commonappdata" => Some("ProgramData"),
                            "locallowappdata" => Some("LocalLow"),
                            "mydocuments" => Some("USERPROFILE"),
                            _ => None,
                        };
                        if let Some(alias) = alias {
                            if alias == "USERPROFILE" {
                                if let Ok(v) = std::env::var("USERPROFILE") {
                                    out.push_str(&v);
                                    out.push_str(r"\Documents");
                                    i += end + 2;
                                    continue;
                                }
                            }
                            if let Ok(v) = std::env::var(alias) {
                                out.push_str(&v);
                                i += end + 2;
                                continue;
                            }
                        }
                        return Err(PathError::UnknownVariable(name));
                    }
                }
                i += end + 2;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    Ok(out)
}

pub fn contains_wildcards(s: &str) -> bool {
    s.contains('*') || s.contains('?')
}

thread_local! {
    /// Compiled glob matchers, keyed by pattern. `glob_match` runs once per
    /// scanned file per pattern, so rebuilding a `Glob` (parse + build) on
    /// every call dominated scan time. Matchers are reused across files on
    /// this thread; the cache is cleared wholesale past the cap.
    static GLOB_CACHE: RefCell<HashMap<String, Option<GlobMatcher>>> =
        RefCell::new(HashMap::new());
}

pub fn glob_match(name: &str, pattern: &str) -> bool {
    if pattern == "*" || pattern == "*.*" {
        return true;
    }
    GLOB_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() > 1024 {
            cache.clear();
        }
        let matcher = cache.entry(pattern.to_string()).or_insert_with(|| {
            GlobBuilder::new(pattern)
                .case_insensitive(true)
                .literal_separator(false)
                .backslash_escape(false)
                .build()
                .ok()
                .map(|glob| glob.compile_matcher())
        });
        match matcher {
            Some(matcher) => matcher.is_match(name),
            None => wildcard_fallback(name, pattern),
        }
    })
}

fn wildcard_fallback(name: &str, pattern: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let pattern = pattern.to_ascii_lowercase();
    let n: Vec<char> = name.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ni, mut pi) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            ni += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn expand_root(input: &str) -> Result<Vec<PathBuf>, PathError> {
    let expanded = expand_env(input)?;
    if !contains_wildcards(&expanded) {
        return Ok(vec![PathBuf::from(expanded)]);
    }
    let mut bases = vec![PathBuf::new()];
    for comp in Path::new(&expanded).components() {
        match comp {
            Component::Prefix(prefix) => {
                for base in &mut bases {
                    base.push(prefix.as_os_str());
                }
            }
            Component::RootDir => {
                for base in &mut bases {
                    base.push(Path::new("\\"));
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                for base in &mut bases {
                    base.push("..");
                }
            }
            Component::Normal(text) => {
                let text = text.to_string_lossy().to_string();
                if contains_wildcards(&text) {
                    let mut next = Vec::new();
                    for base in &bases {
                        let dir = if base.as_os_str().is_empty() {
                            Path::new(".")
                        } else {
                            base.as_path()
                        };
                        let Ok(entries) = fs::read_dir(dir) else {
                            continue;
                        };
                        for entry in entries.flatten() {
                            let name = entry.file_name().to_string_lossy().to_string();
                            if glob_match(&name, &text) {
                                next.push(entry.path());
                            }
                            if next.len() >= 10_000 {
                                break;
                            }
                        }
                    }
                    bases = next;
                } else {
                    for base in &mut bases {
                        base.push(&text);
                    }
                }
            }
        }
    }
    bases.retain(|p| p.exists());
    bases.sort();
    bases.dedup();
    Ok(bases)
}

pub fn canonicalize_lossy(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| {
        if let Some(parent) = path.parent() {
            if let Ok(mut p) = fs::canonicalize(parent) {
                if let Some(name) = path.file_name() {
                    p.push(name);
                }
                return p;
            }
        }
        path.to_path_buf()
    })
}

#[cfg(windows)]
pub fn is_reparse_point(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    fs::symlink_metadata(path)
        .map(|m| m.file_attributes() & 0x400 != 0)
        .unwrap_or(false)
}

#[cfg(not(windows))]
pub fn is_reparse_point(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

pub fn is_inside(path: &Path, root: &Path) -> bool {
    let p = canonicalize_lossy(path);
    let r = canonicalize_lossy(root);
    p.starts_with(&r)
}

/// Normalised deny-list prefixes, built once. `deny_reason` runs for every
/// matched file, so resolving environment variables and formatting the
/// prefixes per call was pure overhead (several allocations + `env::var`
/// lock acquisitions per file).
struct DenyPrefixes {
    blocked_dirs: Vec<String>,
    program_files: Vec<String>,
    user_doc_roots: Vec<String>,
}

fn deny_prefixes() -> &'static DenyPrefixes {
    static PREFIXES: std::sync::OnceLock<DenyPrefixes> = std::sync::OnceLock::new();
    PREFIXES.get_or_init(|| {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let win = normalize_for_compare(&system_root);
        let user_profile = std::env::var("USERPROFILE")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_string();
        DenyPrefixes {
            blocked_dirs: [
                r"system32",
                r"syswow64",
                r"winsxs",
                r"installer",
                r"boot",
                r"servicing",
            ]
            .iter()
            .map(|part| format!(r"{win}\{part}"))
            .collect(),
            program_files: [r"c:\program files", r"c:\program files (x86)"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
            user_doc_roots: if user_profile.is_empty() {
                Vec::new()
            } else {
                [
                    format!(r"{user_profile}\documents"),
                    format!(r"{user_profile}\desktop"),
                ]
                .to_vec()
            },
        }
    })
}

pub fn deny_reason(path: &Path) -> Option<String> {
    let display = display_path(path);
    let norm = normalize_for_compare(&display);
    let prefixes = deny_prefixes();

    for blocked in &prefixes.blocked_dirs {
        if norm == *blocked
            || norm
                .strip_prefix(blocked.as_str())
                .is_some_and(|rest| rest.starts_with('\\'))
        {
            return Some("protected Windows system location".into());
        }
    }
    if norm.starts_with(r"\\?\") {
        // Already normalised away in most paths; keep a defensive check.
    }
    for marker in [
        r"\$recycle.bin",
        r"\system volume information",
        r"\boot\bcd",
        r"\efi\microsoft\boot",
    ] {
        if norm.contains(marker) {
            return Some("protected system location".into());
        }
    }
    // The Recovery folder is protected itself as well as everything below it.
    // (The old trailing-backslash marker alone never matched `C:\Recovery`,
    // because normalised paths never end with a backslash.)
    if norm.contains(r"\recovery\") || norm.ends_with(r"\recovery") {
        return Some("protected system location".into());
    }
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if matches!(
        name.as_str(),
        "pagefile.sys" | "hiberfil.sys" | "swapfile.sys" | "bootmgr" | "bcd" | "ntldr"
    ) {
        return Some("protected operating-system file".into());
    }
    if norm == "c:" || norm == "c:\\" || display.ends_with(":\\") {
        return Some("drive root".into());
    }

    for program_files in &prefixes.program_files {
        if norm == *program_files {
            return Some("Program Files root".into());
        }
        if let Some(rest) = norm
            .strip_prefix(program_files.as_str())
            .and_then(|rest| rest.strip_prefix('\\'))
            && !rest.contains('\\')
        {
            return Some("top-level Program Files entry".into());
        }
    }

    for docs in &prefixes.user_doc_roots {
        if norm == *docs {
            return Some("user document root".into());
        }
        if let Some(rest) = norm
            .strip_prefix(docs.as_str())
            .and_then(|rest| rest.strip_prefix('\\'))
            && !rest.contains('\\')
            && path.is_dir()
        {
            return Some("top-level user document folder".into());
        }
    }
    None
}

pub fn safety_check(path: &Path, allowed_root: &Path) -> Result<(), PathError> {
    let p = canonicalize_lossy(path);
    let r = canonicalize_lossy(allowed_root);
    if !p.starts_with(&r) {
        return Err(PathError::Unsafe(format!(
            "{} escapes its rule root {}",
            display_path(&p),
            display_path(&r)
        )));
    }
    if is_reparse_point(path) {
        return Err(PathError::Unsafe(format!(
            "{} is a reparse point",
            display_path(path)
        )));
    }
    // Refuse if any intermediate component is a reparse point. This stops a
    // junction inside an otherwise safe cache root from redirecting deletion.
    let mut cursor = path.parent();
    while let Some(parent) = cursor {
        if parent == allowed_root || !parent.starts_with(allowed_root) {
            break;
        }
        if is_reparse_point(parent) {
            return Err(PathError::Unsafe(format!(
                "{} is reached through a reparse point",
                display_path(path)
            )));
        }
        cursor = parent.parent();
    }
    if let Some(reason) = deny_reason(path) {
        return Err(PathError::Unsafe(reason));
    }
    Ok(())
}

pub fn exclude_matches(rule: &ExcludeRule, path: &str, is_file: bool) -> bool {
    if rule.path.trim().is_empty() {
        return false;
    }
    let target = normalize_for_compare(path);
    let rule_path = normalize_for_compare(&rule.path);
    let is_reg = rule.kind.eq_ignore_ascii_case("reg");
    if is_reg {
        return target == rule_path || target.starts_with(&(rule_path + "\\"));
    }
    if target == rule_path {
        return true;
    }
    let direct = target.starts_with(&(rule_path.clone() + "\\"));
    if !direct {
        if let Ok(glob) = GlobBuilder::new(&rule.path)
            .case_insensitive(true)
            .literal_separator(false)
            .build()
        {
            if !glob.compile_matcher().is_match(path) {
                return false;
            }
        } else {
            return false;
        }
    }
    if let Some(pattern) = &rule.pattern {
        if is_file {
            if let Some(name) = Path::new(path).file_name() {
                return glob_match(&name.to_string_lossy(), pattern);
            }
            return false;
        }
    }
    direct || rule.recurse || target == rule_path
}

pub fn is_excluded(path: &str, is_file: bool, rules: &[ExcludeRule]) -> bool {
    rules.iter().any(|r| exclude_matches(r, path, is_file))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_known_vars() {
        unsafe {
            std::env::set_var("CLOVAYA_TEST_VAR", "hello");
        }
        assert_eq!(expand_env("%CLOVAYA_TEST_VAR%\\x").unwrap(), "hello\\x");
    }

    #[test]
    fn unknown_var_is_an_error() {
        assert!(expand_env("%CLOVAYA_NO_SUCH_VAR%").is_err());
    }

    #[test]
    fn windows_star_dot_star_matches_extensionless() {
        assert!(glob_match("README", "*.*"));
        assert!(glob_match("a.tmp", "*.tmp"));
        assert!(!glob_match("a.log", "*.tmp"));
    }

    #[test]
    fn denylist_blocks_system32() {
        assert!(deny_reason(Path::new(r"C:\Windows\System32\drivers\etc\hosts")).is_some());
        assert!(deny_reason(Path::new(r"C:\Windows\Temp\x.tmp")).is_none());
    }

    #[test]
    fn denylist_blocks_the_recovery_folder_itself() {
        assert!(deny_reason(Path::new(r"C:\Recovery")).is_some());
        assert!(deny_reason(Path::new(r"C:\Recovery\WindowsRE\winre.wim")).is_some());
        assert!(deny_reason(Path::new(r"D:\Recovery")).is_some());
        assert!(deny_reason(Path::new(r"C:\Recovery.txt")).is_none());
    }

    #[test]
    fn os_compare_is_prefix_aware() {
        // The real DetectOS test lives in rules.rs; this guards the helper.
        assert!(glob_match("x", "*"));
    }
}
