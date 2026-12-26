//! End-to-end check of the local security review.
//!
//! This runs the real detectors against the current machine, so it is opt-in:
//!
//! ```text
//! cargo test -p clovaya-core --test security_scan -- --ignored --nocapture
//! ```
//!
//! It only reads. No remediation is performed.

use clovaya_core::security;

#[test]
#[ignore = "runs the real detectors against this machine"]
fn security_review_runs_and_is_well_formed() {
    let report = security::scan(&|phase| println!("phase: {phase}"));

    assert!(!report.id.is_empty(), "the review should have an id");
    assert!(!report.started.is_empty());
    assert!(
        !report.checks.is_empty(),
        "the review should record what it checked"
    );
    assert!(
        !report.not_checked.is_empty(),
        "the review must state what it did not check"
    );

    let counted = report.counts.critical
        + report.counts.high
        + report.counts.medium
        + report.counts.low
        + report.counts.info;
    assert_eq!(
        counted as usize,
        report.findings.len(),
        "the counts must match the findings"
    );

    for finding in &report.findings {
        assert!(!finding.id.is_empty());
        assert!(!finding.title.is_empty());
        assert!(
            !finding.detail.is_empty(),
            "every finding needs its evidence"
        );
        assert!(
            finding.removable
                || finding.action == security::SecurityAction::Investigate
                || finding.action == security::SecurityAction::OpenDefender
                || finding.action == security::SecurityAction::RunDefenderScan,
            "a removable action needs a target: {}",
            finding.title
        );
        if finding.removable {
            let target = &finding.target;
            let has_target = target.path.is_some()
                || target.hive.is_some()
                || target.name.is_some()
                || target.pid.is_some();
            assert!(
                has_target,
                "removable finding without a target: {}",
                finding.title
            );
        }
    }

    println!("findings: {}", report.findings.len());
    println!("defender: {:?}", report.defender);
    for check in &report.checks {
        println!("check: {} -> {}", check.name, check.detail);
    }
    for finding in &report.findings {
        println!(
            "[{:?}] {} ({}) — confidence {}",
            finding.severity,
            finding.title,
            finding.action.label(),
            finding.confidence
        );
    }
}
