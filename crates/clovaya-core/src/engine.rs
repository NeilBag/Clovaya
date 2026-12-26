use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::browser;
use crate::handlers;
use crate::model::{
    CleanFailure, CleanItemResult, CleanPhase, CleanProgress, CleanReport, Finding, FindingKind,
    Risk, ScanError, ScanReport, SectionSummary, Settings, SkipReason,
};
use crate::paths;
use crate::registry;
use crate::rules::{self, FileKey, RulePack, Section};
use crate::util;

const MAX_FINDINGS: usize = 40_000;
const MAX_ERRORS: usize = 400;

pub struct ScanRequest<'a> {
    pub pack: &'a RulePack,
    pub settings: &'a Settings,
    /// `None` scans every valid section (Health Check). `Some` scans only the listed keys.
    pub selected_sections: Option<&'a BTreeSet<String>>,
    pub cancel: &'a AtomicBool,
}

pub fn scan(req: ScanRequest<'_>) -> ScanReport {
    let started_at = Instant::now();
    let started = util::now_iso();
    let report_id = uuid::Uuid::new_v4().to_string();
    let os = rules::current_os_version();
    let mut report = ScanReport {
        id: report_id,
        started,
        ..Default::default()
    };

    let sections: Vec<&Section> = match req.selected_sections {
        Some(selected) if !selected.is_empty() => req
            .pack
            .sections
            .iter()
            .filter(|s| selected.contains(&s.key))
            .collect(),
        _ => req.pack.sections.iter().collect(),
    };

    let mut seen: HashSet<String> = HashSet::new();
    for section in sections {
        if req.cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        if section.file_keys.is_empty()
            && section.reg_keys.is_empty()
            && section.special_keys.is_empty()
        {
            continue;
        }
        if let Some(range) = &section.os_gate {
            if !rules::os_matches(range, os) {
                report.skipped.push(SkipReason {
                    section_key: section.key.clone(),
                    section_name: section.name.clone(),
                    reason: format!("Not applicable to this Windows version ({range})."),
                });
                continue;
            }
        }
        if !section.detection.matches() {
            report.skipped.push(SkipReason {
                section_key: section.key.clone(),
                section_name: section.name.clone(),
                reason: "Detection condition was not met on this PC.".into(),
            });
            continue;
        }

        let mut summary = SectionSummary {
            section_key: section.key.clone(),
            section_name: section.name.clone(),
            category: section.category.clone(),
            health_group: section.health_group.clone(),
            risk: section.risk,
            ..Default::default()
        };
        let before = report.findings.len();

        for fk in &section.file_keys {
            if req.cancel.load(Ordering::Relaxed) {
                report.cancelled = true;
                break;
            }
            match scan_file_key(section, fk, req.settings, req.cancel, &mut report.errors) {
                Ok(found) => {
                    for finding in found {
                        if report.findings.len() >= MAX_FINDINGS {
                            break;
                        }
                        if seen.insert(finding.id.clone()) {
                            summary.bytes = summary.bytes.saturating_add(finding.bytes);
                            summary.items = summary.items.saturating_add(finding.items);
                            report.findings.push(finding);
                        }
                    }
                }
                Err(e) => push_error(&mut report.errors, &section.key, &fk.raw, e),
            }
        }

        for rk in &section.reg_keys {
            match registry::scan_rule_key(rk) {
                Ok(hits) => {
                    for hit in hits {
                        let id = util::make_id(&[
                            &section.key,
                            "reg",
                            &hit.key,
                            hit.value.as_deref().unwrap_or(""),
                        ]);
                        if !seen.insert(id.clone()) {
                            continue;
                        }
                        summary.items += 1;
                        report.findings.push(Finding {
                            id,
                            section_key: section.key.clone(),
                            section_name: section.name.clone(),
                            category: section.category.clone(),
                            health_group: section.health_group.clone(),
                            kind: if hit.value.is_some() {
                                FindingKind::RegistryValue
                            } else {
                                FindingKind::RegistryKey
                            },
                            display: hit.display,
                            path: None,
                            root: None,
                            registry: Some(hit.target),
                            bytes: 0,
                            items: 1,
                            risk: section.risk,
                            requires_reboot: false,
                            locked: false,
                            selected: section.default_selected,
                            handler: None,
                            detail: hit.detail.or_else(|| section.description.clone()),
                            safety_note: section.safety_note.clone(),
                        });
                    }
                }
                Err(e) => push_error(&mut report.errors, &section.key, &rk.raw, e),
            }
        }

        for key in &section.special_keys {
            if req.cancel.load(Ordering::Relaxed) {
                report.cancelled = true;
                break;
            }
            if browser::parse_key(key).is_some() {
                match browser::scan_key(key, &req.settings.cookies_to_save) {
                    Ok(items) => {
                        for item in items {
                            let path = item.path.as_ref().map(|p| p.to_string_lossy().to_string());
                            let id = util::make_id(&[
                                &section.key,
                                &item.handler,
                                path.as_deref().unwrap_or(""),
                                &item.display,
                            ]);
                            if !seen.insert(id.clone()) {
                                continue;
                            }
                            let kind = if item.handler.starts_with("browser_cache")
                                || item.handler.starts_with("browser_session")
                            {
                                FindingKind::Special
                            } else {
                                FindingKind::SqliteRows
                            };
                            summary.bytes = summary.bytes.saturating_add(item.bytes);
                            summary.items = summary.items.saturating_add(item.items);
                            report.findings.push(Finding {
                                id,
                                section_key: section.key.clone(),
                                section_name: section.name.clone(),
                                category: section.category.clone(),
                                health_group: section.health_group.clone(),
                                kind,
                                display: item.display,
                                path,
                                root: None,
                                registry: None,
                                bytes: item.bytes,
                                items: item.items,
                                risk: item.risk,
                                requires_reboot: false,
                                locked: item.locked,
                                selected: section.default_selected,
                                handler: Some(item.handler),
                                detail: item.detail.or_else(|| section.description.clone()),
                                safety_note: section.safety_note.clone(),
                            });
                        }
                    }
                    Err(e) => push_error(&mut report.errors, &section.key, key, e),
                }
                continue;
            }
            match handlers::scan(key) {
                Ok(items) => {
                    for item in items {
                        let id =
                            util::make_id(&[&section.key, key, item.path.as_deref().unwrap_or("")]);
                        if !seen.insert(id.clone()) {
                            continue;
                        }
                        summary.bytes = summary.bytes.saturating_add(item.bytes);
                        summary.items = summary.items.saturating_add(item.items);
                        report.findings.push(Finding {
                            id,
                            section_key: section.key.clone(),
                            section_name: section.name.clone(),
                            category: section.category.clone(),
                            health_group: section.health_group.clone(),
                            kind: FindingKind::Special,
                            display: item.display,
                            path: item.path,
                            root: None,
                            registry: None,
                            bytes: item.bytes,
                            items: item.items,
                            risk: item.risk,
                            requires_reboot: false,
                            locked: item.locked,
                            selected: section.default_selected,
                            handler: Some(item.handler),
                            detail: item.detail.or_else(|| section.description.clone()),
                            safety_note: section.safety_note.clone(),
                        });
                    }
                }
                Err(e) => push_error(&mut report.errors, &section.key, key, e),
            }
        }

        if report.findings.len() > before {
            summary.finding_count = (report.findings.len() - before) as u64;
            let section_findings = &report.findings[before..];
            let selected_bytes: u64 = section_findings
                .iter()
                .filter(|f| f.selected)
                .map(|f| f.bytes)
                .sum();
            let selected_items: u64 = section_findings
                .iter()
                .filter(|f| f.selected)
                .map(|f| f.items)
                .sum();
            report.total_bytes = report.total_bytes.saturating_add(summary.bytes);
            report.total_items = report.total_items.saturating_add(summary.items);
            report.selected_bytes = report.selected_bytes.saturating_add(selected_bytes);
            report.selected_items = report.selected_items.saturating_add(selected_items);
            report.sections.push(summary);
        }
    }

    if report.findings.len() >= MAX_FINDINGS {
        report.errors.push(ScanError {
            section_key: "*".into(),
            item: "review limit".into(),
            message: format!(
                "Review stopped at {} findings. Narrow the selected sections or add an exclusion.",
                MAX_FINDINGS
            ),
        });
    }
    report.findings.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| a.display.cmp(&b.display))
    });
    report.finished = util::now_iso();
    report.duration_ms = started_at.elapsed().as_millis() as u64;
    report
}

fn push_error(errors: &mut Vec<ScanError>, section: &str, item: &str, message: String) {
    if errors.len() < MAX_ERRORS {
        errors.push(ScanError {
            section_key: section.into(),
            item: item.into(),
            message,
        });
    }
}

fn scan_file_key(
    section: &Section,
    fk: &FileKey,
    settings: &Settings,
    cancel: &AtomicBool,
    errors: &mut Vec<ScanError>,
) -> Result<Vec<Finding>, String> {
    let roots = paths::expand_root(&fk.root).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for root in roots {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        if !root.exists() {
            continue;
        }
        if paths::is_reparse_point(&root) {
            errors.push(ScanError {
                section_key: section.key.clone(),
                item: fk.raw.clone(),
                message: format!(
                    "{} is a reparse point and was skipped",
                    paths::display_path(&root)
                ),
            });
            continue;
        }
        if root.is_file() {
            if patterns_match(&root, &root, &fk.patterns) {
                if let Some(finding) = make_file_finding(section, fk, &root, &root, settings) {
                    out.push(finding);
                }
            }
            continue;
        }
        let walker = walkdir::WalkDir::new(&root)
            .follow_links(false)
            .max_depth(if fk.recurse { 64 } else { 1 })
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                !paths::is_reparse_point(e.path())
            });
        for entry in walker.flatten() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            if !patterns_match(path, &root, &fk.patterns) {
                continue;
            }
            if let Some(finding) = make_file_finding(section, fk, path, &root, settings) {
                out.push(finding);
            }
            if out.len() >= 8_000 {
                break;
            }
        }
    }
    Ok(out)
}

fn patterns_match(path: &Path, root: &Path, patterns: &[String]) -> bool {
    // Runs for every file the walker visits. Avoid allocating the file name
    // or the relative path when a borrowed `&str` (or the already-normal
    // backslash form) will do.
    let matches_name = |name: &str| patterns.iter().any(|p| paths::glob_match(name, p));
    match path.file_name().and_then(|n| n.to_str()) {
        Some(name) if matches_name(name) => return true,
        Some(_) => {}
        None => {
            let owned = path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if matches_name(&owned) {
                return true;
            }
        }
    }
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rel_cow = rel.to_string_lossy();
    let rel_str = if rel_cow.contains('/') {
        std::borrow::Cow::Owned(rel_cow.replace('/', "\\"))
    } else {
        rel_cow
    };
    patterns.iter().any(|p| paths::glob_match(&rel_str, p))
}

fn make_file_finding(
    section: &Section,
    _fk: &FileKey,
    path: &Path,
    root: &Path,
    settings: &Settings,
) -> Option<Finding> {
    if paths::is_reparse_point(path) {
        return None;
    }
    if let Some(reason) = paths::deny_reason(path) {
        let _ = reason;
        return None;
    }
    let display = paths::display_path(path);
    if paths::is_excluded(&display, true, &settings.excludes) {
        return None;
    }
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    if section
        .excludes
        .iter()
        .any(|e| e.matches_file(&display, &name))
    {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    let bytes = meta.len();
    let id = util::make_id(&[&section.key, "file", &display]);
    Some(Finding {
        id,
        section_key: section.key.clone(),
        section_name: section.name.clone(),
        category: section.category.clone(),
        health_group: section.health_group.clone(),
        kind: FindingKind::File,
        display: display.clone(),
        path: Some(display),
        root: Some(paths::display_path(root)),
        registry: None,
        bytes,
        items: 1,
        risk: section.risk,
        requires_reboot: false,
        locked: false,
        selected: section.default_selected,
        handler: None,
        detail: section
            .description
            .clone()
            .or_else(|| section.warning.clone()),
        safety_note: section.safety_note.clone(),
    })
}

pub fn clean(
    report: &ScanReport,
    selected_ids: &HashSet<String>,
    settings: &Settings,
    cancel: &AtomicBool,
    progress: &dyn Fn(CleanProgress),
    quarantine_dir: Option<PathBuf>,
) -> CleanReport {
    let started_at = Instant::now();
    let mut out = CleanReport {
        id: uuid::Uuid::new_v4().to_string(),
        started: util::now_iso(),
        ..Default::default()
    };
    let log_dir = util::logs_dir();
    let _ = fs::create_dir_all(&log_dir);
    let log_path = log_dir.join(format!("clean_{}.jsonl", util::timestamp_compact()));
    let mut log_lines = Vec::new();
    let passes = settings.secure_delete.passes();
    let secure = settings.secure_delete_files;
    let batch_id = uuid::Uuid::new_v4().to_string();
    let quarantine_root = quarantine_dir.clone().map(|d| d.join(&batch_id));
    if let Some(root) = &quarantine_root {
        let _ = fs::create_dir_all(root);
    }
    let mut quarantine_entries: Vec<(String, String, u64)> = Vec::new();
    let total = report
        .findings
        .iter()
        .filter(|finding| selected_ids.contains(&finding.id))
        .count();
    let mut done = 0usize;

    for finding in &report.findings {
        if !selected_ids.contains(&finding.id) {
            continue;
        }
        if cancel.load(Ordering::Relaxed) {
            out.cancelled = true;
            break;
        }
        progress(CleanProgress {
            phase: CleanPhase::Cleaning,
            done,
            total,
            bytes: out.removed_bytes,
            current: finding.display.clone(),
        });
        let result = clean_finding(
            finding,
            settings,
            secure,
            passes,
            quarantine_root.as_deref(),
            &mut quarantine_entries,
        );
        done += 1;
        match result {
            Ok((bytes, items, message)) => {
                out.removed_bytes = out.removed_bytes.saturating_add(bytes);
                out.removed_items = out.removed_items.saturating_add(items);
                out.results.push(CleanItemResult {
                    finding_id: finding.id.clone(),
                    display: finding.display.clone(),
                    section_name: finding.section_name.clone(),
                    status: "removed".into(),
                    bytes,
                    items,
                    message: Some(message),
                });
                if settings.log_cleaning {
                    log_lines.push(serde_json::json!({
                        "time": util::now_iso(),
                        "status": "removed",
                        "finding": finding.id,
                        "section": finding.section_name,
                        "display": finding.display,
                        "path": finding.path,
                        "bytes": bytes,
                        "items": items
                    }));
                }
            }
            Err(message) => {
                out.failed.push(CleanFailure {
                    finding_id: finding.id.clone(),
                    display: finding.display.clone(),
                    message: message.clone(),
                });
                out.results.push(CleanItemResult {
                    finding_id: finding.id.clone(),
                    display: finding.display.clone(),
                    section_name: finding.section_name.clone(),
                    status: "failed".into(),
                    bytes: 0,
                    items: 0,
                    message: Some(message.clone()),
                });
                if settings.log_cleaning {
                    log_lines.push(serde_json::json!({
                        "time": util::now_iso(),
                        "status": "failed",
                        "finding": finding.id,
                        "section": finding.section_name,
                        "display": finding.display,
                        "path": finding.path,
                        "error": message
                    }));
                }
            }
        }
    }

    progress(CleanProgress {
        phase: CleanPhase::Cleaning,
        done,
        total,
        bytes: out.removed_bytes,
        current: if out.cancelled {
            "Cleaning stopped.".into()
        } else {
            "Finishing the service log.".into()
        },
    });

    if !quarantine_entries.is_empty() {
        if let Some(root) = &quarantine_root {
            let entries: Vec<crate::model::QuarantineEntry> = quarantine_entries
                .iter()
                .map(|(o, q, b)| crate::model::QuarantineEntry {
                    original: o.clone(),
                    quarantined: q.clone(),
                    bytes: *b,
                })
                .collect();
            let batch = crate::model::QuarantineBatch {
                id: batch_id.clone(),
                created: util::now_iso(),
                entries,
            };
            if let Ok(text) = serde_json::to_string_pretty(&batch) {
                let _ = util::atomic_write(&root.join("manifest.json"), text.as_bytes());
            }
            out.quarantine_batch = Some(batch_id);
        }
    }

    if !log_lines.is_empty() {
        let content = log_lines
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        if util::atomic_write(&log_path, content.as_bytes()).is_ok() {
            out.log_path = Some(log_path.to_string_lossy().to_string());
        }
    }
    out.finished = util::now_iso();
    out.duration_ms = started_at.elapsed().as_millis() as u64;
    out
}

fn clean_finding(
    finding: &Finding,
    settings: &Settings,
    secure: bool,
    passes: u32,
    quarantine_dir: Option<&Path>,
    manifest: &mut Vec<(String, String, u64)>,
) -> Result<(u64, u64, String), String> {
    match finding.kind {
        FindingKind::File => {
            let Some(path_str) = finding.path.as_ref() else {
                return Err("File finding has no path".into());
            };
            let path = PathBuf::from(path_str);
            if !path.exists() {
                return Ok((0, 0, "Already absent.".into()));
            }
            let root = finding
                .root
                .as_ref()
                .map(PathBuf::from)
                .or_else(|| path.parent().map(|p| p.to_path_buf()))
                .ok_or_else(|| "File finding has no rule root".to_string())?;
            paths::safety_check(&path, &root).map_err(|e| e.to_string())?;
            let bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            if let Some(qdir) = quarantine_dir {
                // Only a plain relative path below the rule root can be
                // quarantined. Joining an absolute or `..` path onto the batch
                // folder would move the file outside it (or onto itself).
                let rel = path.strip_prefix(&root).ok().filter(|rel| {
                    !rel.as_os_str().is_empty()
                        && rel
                            .components()
                            .all(|part| matches!(part, std::path::Component::Normal(_)))
                });
                if !secure
                    && let Some(rel) = rel
                {
                    let dest = qdir.join(rel);
                    if let Some(parent) = dest.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let moved = fs::rename(&path, &dest).is_ok()
                        || (fs::copy(&path, &dest).is_ok()
                            && fs::remove_file(&path).is_ok());
                    if moved {
                        manifest.push((path_str.clone(), dest.to_string_lossy().to_string(), bytes));
                        prune_empty_parents(path.parent(), &root);
                        return Ok((bytes, 1, "Quarantined.".into()));
                    }
                }
            }
            if path.is_dir() {
                fs::remove_dir(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            } else if secure {
                crate::wipe::secure_delete_file(&path, passes)?;
            } else {
                fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            prune_empty_parents(path.parent(), &root);
            Ok((bytes, 1, "Removed.".into()))
        }
        FindingKind::RegistryKey | FindingKind::RegistryValue => Err(
            "Registry items are cleaned from Registry review so Clovaya can write a .reg backup first."
                .into(),
        ),
        FindingKind::Special | FindingKind::SqliteRows | FindingKind::RecycleBin => {
            let handler = finding
                .handler
                .as_ref()
                .ok_or_else(|| "Special finding has no handler".to_string())?;
            if handler.starts_with("browser_") || handler.starts_with("browser_cache") {
                let path = finding.path.as_ref().map(PathBuf::from);
                let item = browser::BrowserItem {
                    browser: finding.category.clone(),
                    profile: String::new(),
                    display: finding.display.clone(),
                    path,
                    bytes: finding.bytes,
                    items: finding.items,
                    handler: handler.clone(),
                    detail: finding.detail.clone(),
                    risk: finding.risk,
                    locked: finding.locked,
                };
                let r = handlers::clean_browser(&item, &settings.cookies_to_save, secure, passes)?;
                Ok((r.bytes, r.items, r.message))
            } else {
                let item = handlers::SpecialItem {
                    display: finding.display.clone(),
                    path: finding.path.clone(),
                    bytes: finding.bytes,
                    items: finding.items,
                    handler: handler.clone(),
                    detail: finding.detail.clone(),
                    risk: finding.risk,
                    locked: finding.locked,
                };
                let r = handlers::clean(&item, secure, passes)?;
                Ok((r.bytes, r.items, r.message))
            }
        }
        FindingKind::Directory | FindingKind::Service | FindingKind::Log => {
            Err("This finding is report-only in Clovaya 1.0".into())
        }
    }
}

fn prune_empty_parents(mut current: Option<&Path>, root: &Path) {
    while let Some(dir) = current {
        if dir == root || !dir.starts_with(root) {
            break;
        }
        if fs::remove_dir(dir).is_err() {
            break;
        }
        current = dir.parent();
    }
}

// Re-exported for use by the health summary.
pub fn selected_totals(report: &ScanReport) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut items = 0u64;
    for f in &report.findings {
        if f.selected {
            bytes = bytes.saturating_add(f.bytes);
            items = items.saturating_add(f.items);
        }
    }
    (bytes, items)
}

pub fn group_totals(report: &ScanReport) -> HashMap<String, (u64, u64)> {
    let mut map: HashMap<String, (u64, u64)> = HashMap::new();
    for f in &report.findings {
        let entry = map.entry(f.health_group.clone()).or_default();
        entry.0 = entry.0.saturating_add(f.bytes);
        entry.1 = entry.1.saturating_add(f.items);
    }
    map
}

pub fn risk_of(report: &ScanReport) -> Risk {
    if report.findings.iter().any(|f| f.risk == Risk::Warning) {
        Risk::Warning
    } else if report.findings.iter().any(|f| f.risk == Risk::Caution) {
        Risk::Caution
    } else {
        Risk::Safe
    }
}
