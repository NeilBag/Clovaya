use std::collections::BTreeSet;
use std::sync::atomic::AtomicBool;

use crate::engine;
use crate::model::{MonitorSnapshot, ScanReport, Settings};
use crate::rules::RulePack;
use crate::util;

#[derive(Debug, Clone)]
pub struct MonitorCheck {
    pub snapshot: MonitorSnapshot,
    pub report: ScanReport,
}

/// Performs one read-only monitoring pass. Monitoring never deletes files by itself;
/// it reports what a user-initiated clean could reclaim.
pub fn run_check(pack: &RulePack, settings: &Settings) -> MonitorCheck {
    let mut selected = BTreeSet::new();
    for section in &pack.sections {
        let wanted = match section.health_group.as_str() {
            "privacy" => settings.monitoring.browser,
            "space" => settings.monitoring.system,
            _ => false,
        };
        if wanted {
            selected.insert(section.key.clone());
        }
    }
    if selected.is_empty() {
        return MonitorCheck {
            snapshot: MonitorSnapshot {
                running: true,
                last_check: Some(util::now_iso()),
                savings_bytes: 0,
                savings_items: 0,
                note: "Monitoring is on, but no monitoring category is selected.".into(),
            },
            report: ScanReport::default(),
        };
    }
    let cancel = AtomicBool::new(false);
    let mut report = engine::scan(engine::ScanRequest {
        pack,
        settings,
        selected_sections: Some(&selected),
        cancel: &cancel,
    });

    // Watch folders: report (never delete) when a watched folder grows past
    // the configured threshold. Adds to the savings estimate so the monitor
    // surfaces it alongside rule findings.
    let mut watch_note = String::new();
    if !settings.watch_folders.is_empty() {
        let threshold = settings.watch_threshold_mb.saturating_mul(1024 * 1024);
        let mut watched_bytes = 0u64;
        let mut watched_files = 0u64;
        for folder in &settings.watch_folders {
            let (bytes, files) = folder_size(std::path::Path::new(folder));
            watched_bytes = watched_bytes.saturating_add(bytes);
            watched_files = watched_files.saturating_add(files);
        }
        if threshold > 0 && watched_bytes > threshold {
            watch_note = format!(
                " Watched folders hold {} across {} files (over the {} MB watch threshold).",
                util::format_bytes(watched_bytes),
                watched_files,
                settings.watch_threshold_mb
            );
            report.total_bytes = report.total_bytes.saturating_add(watched_bytes);
            report.total_items = report.total_items.saturating_add(watched_files);
        }
    }

    let note = if report.cancelled {
        "The monitoring check was cancelled.".into()
    } else if report.findings.is_empty() && watch_note.is_empty() {
        "Nothing worth reviewing was found.".into()
    } else if report.findings.is_empty() {
        format!(
            "Nothing from rules to review.{watch_note} Monitoring does not clean automatically."
        )
    } else {
        format!(
            "{} items could be reviewed.{watch_note} Monitoring does not clean automatically.",
            report.findings.len()
        )
    };
    MonitorCheck {
        snapshot: MonitorSnapshot {
            running: true,
            last_check: Some(util::now_iso()),
            savings_bytes: report.total_bytes,
            savings_items: report.total_items,
            note,
        },
        report,
    }
}

/// Recursive folder size, capped so a huge tree cannot stall the monitor.
/// Symlinks and reparse points are skipped (never followed).
fn folder_size(root: &std::path::Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .max_depth(32)
        .into_iter()
        .flatten()
    {
        if files >= 50_000 {
            break;
        }
        if entry.file_type().is_file() {
            if let Ok(meta) = entry.metadata() {
                bytes = bytes.saturating_add(meta.len());
                files += 1;
            }
        }
    }
    (bytes, files)
}
