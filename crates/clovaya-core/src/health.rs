use crate::engine;
use crate::model::{HealthSummary, ScanReport};

pub fn summarize(report: &ScanReport) -> HealthSummary {
    summarize_with_advanced(report, 0)
}

/// Adds non-rule evidence (registry issues, startup items) to the advanced
/// callout and penalty without inventing any bytes.
pub fn summarize_with_advanced(report: &ScanReport, extra_advanced_items: u64) -> HealthSummary {
    let (privacy_bytes, privacy_items) = group_totals(report, "privacy");
    let (space_bytes, space_items) = group_totals(report, "space");
    let (_, rule_advanced_items) = group_totals(report, "advanced");
    let advanced_items = rule_advanced_items.saturating_add(extra_advanced_items);
    let (selected_bytes, selected_items) = engine::selected_totals(report);
    let space_mb = space_bytes as f64 / (1024.0 * 1024.0);
    let penalty_space = (space_mb / 250.0).min(40.0);
    let penalty_privacy = (privacy_items as f64 / 100.0).min(30.0);
    let penalty_advanced = (advanced_items as f64 / 25.0).min(20.0);
    let score = (100.0 - penalty_space - penalty_privacy - penalty_advanced)
        .round()
        .clamp(0.0, 100.0) as u32;
    let state = if score < 40 {
        "Poor"
    } else if score < 65 {
        "Moderate"
    } else if score < 85 {
        "Healthy"
    } else {
        "Good health"
    };
    HealthSummary {
        score,
        state: state.into(),
        privacy_bytes,
        privacy_items,
        space_bytes,
        space_items,
        advanced_items,
        selected_bytes,
        selected_items,
        report: report.clone(),
    }
}

fn group_totals(report: &ScanReport, group: &str) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut items = 0u64;
    for f in &report.findings {
        if f.health_group == group {
            bytes = bytes.saturating_add(f.bytes);
            items = items.saturating_add(f.items);
        }
    }
    (bytes, items)
}
