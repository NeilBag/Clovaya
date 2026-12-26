use std::fs::{self, OpenOptions};
use std::io::Write;

use clovaya_core::model::{CleanReport, LogEntry, ScanReport};
use clovaya_core::util;

pub fn log_path() -> std::path::PathBuf {
    util::logs_dir().join("clovaya.log")
}

pub fn write(level: &str, message: impl Into<String>) {
    let _ = util::ensure_app_dirs();
    let path = log_path();
    if fs::metadata(&path).map(|m| m.len()).unwrap_or(0) > 4 * 1024 * 1024 {
        let old = path.with_extension("log.1");
        let _ = fs::rename(&path, old);
    }
    let entry = serde_json::json!({
        "time": util::now_iso(),
        "level": level,
        "message": message.into(),
    });
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(file, "{entry}");
    }
}

pub fn scan(report: &ScanReport) {
    write(
        "info",
        format!(
            "Scan {} finished: {} findings, {} bytes, {} skips, {} errors in {} ms.",
            report.id,
            report.findings.len(),
            report.total_bytes,
            report.skipped.len(),
            report.errors.len(),
            report.duration_ms
        ),
    );
}

pub fn clean(report: &CleanReport) {
    write(
        "info",
        format!(
            "Clean {} finished: {} bytes removed, {} failures, cancelled={}, log={}.",
            report.id,
            report.removed_bytes,
            report.failed.len(),
            report.cancelled,
            report.log_path.as_deref().unwrap_or("none")
        ),
    );
}

pub fn read(limit: usize) -> Vec<LogEntry> {
    let Ok(text) = fs::read_to_string(log_path()) else {
        return Vec::new();
    };
    let mut out: Vec<LogEntry> = text
        .lines()
        .filter_map(|line| serde_json::from_str::<LogEntry>(line).ok())
        .collect();
    if out.len() > limit {
        out = out.split_off(out.len() - limit);
    }
    out
}

pub fn clear() -> Result<(), String> {
    fs::remove_file(log_path()).map_err(|e| format!("Could not clear the log: {e}"))
}
