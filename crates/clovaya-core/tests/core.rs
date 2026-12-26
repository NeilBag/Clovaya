use std::path::Path;

use clovaya_core::browser;
use clovaya_core::engine;
use clovaya_core::handlers;
use clovaya_core::health;
use clovaya_core::model::{
    CookieEntry, ExcludeRule, Finding, FindingKind, HealthSummary, Risk, ScanReport, Settings,
};
use clovaya_core::paths;
use clovaya_core::rules;
use clovaya_core::tools;
use std::collections::HashSet;
use std::sync::atomic::AtomicBool;

fn finding(group: &str, bytes: u64, items: u64, selected: bool) -> Finding {
    Finding {
        id: format!("{group}-{bytes}-{items}"),
        section_key: group.into(),
        section_name: group.into(),
        category: "Test".into(),
        health_group: group.into(),
        kind: FindingKind::File,
        display: "test".into(),
        path: None,
        root: None,
        registry: None,
        bytes,
        items,
        risk: Risk::Safe,
        requires_reboot: false,
        locked: false,
        selected,
        handler: None,
        detail: None,
        safety_note: None,
    }
}

#[test]
fn built_in_pack_is_parseable_and_safe() {
    let pack = rules::load_pack();
    assert!(pack.revision >= 1);
    assert!(pack.sections.len() > 50, "expected a useful built-in pack");
    assert!(pack.warnings.is_empty(), "warnings: {:?}", pack.warnings);
    for section in &pack.sections {
        assert!(!section.key.is_empty());
        assert!(!section.name.is_empty());
        assert!(
            !section.file_keys.is_empty()
                || !section.reg_keys.is_empty()
                || !section.special_keys.is_empty(),
            "{} has no work to do",
            section.name
        );
        for key in &section.special_keys {
            assert!(
                handlers::is_supported(key),
                "{} uses unregistered special key {key}",
                section.name
            );
        }
        for key in &section.file_keys {
            assert!(!key.root.trim().is_empty());
            assert!(!key.patterns.is_empty());
        }
    }
}

#[test]
fn file_key_requires_root_and_limits_parts() {
    let parsed = rules::parse_file_key("%TEMP%|*.tmp;*.log|RECURSE")
        .unwrap()
        .unwrap();
    assert_eq!(parsed.root, "%TEMP%");
    assert_eq!(parsed.patterns, vec!["*.tmp", "*.log"]);
    assert!(parsed.recurse);
    assert!(rules::parse_file_key("|*").unwrap().is_none());
    assert!(rules::parse_file_key("a|b|c|d").is_err());
}

#[test]
fn unknown_special_keys_are_not_supported() {
    assert!(handlers::is_supported("N_RECYCLEBIN"));
    assert!(handlers::is_supported("N_CHROME_CACHE"));
    assert!(!handlers::is_supported("N_DELETE_EVERYTHING"));
    assert!(!handlers::is_supported("N_CHROME_NOT_A_THING"));
}

#[test]
fn os_range_treats_single_value_as_lower_bound() {
    let win10 = rules::OsVersion {
        major: 10,
        minor: 0,
        build: 19045,
    };
    assert!(rules::os_matches("10.0", win10));
    assert!(rules::os_matches("10.0|", win10));
    assert!(rules::os_matches("|10.0", win10));
    assert!(!rules::os_matches("11.0", win10));
}

#[test]
fn hard_denylist_blocks_system_locations() {
    assert!(paths::deny_reason(Path::new(r"C:\Windows\System32\config\SAM")).is_some());
    assert!(paths::deny_reason(Path::new(r"C:\Windows\WinSxS\file.dll")).is_some());
    assert!(paths::deny_reason(Path::new(r"C:\Windows\Installer\cache.msi")).is_some());
    assert!(paths::deny_reason(Path::new(r"C:\Windows\Temp\note.tmp")).is_none());
}

#[test]
fn exclusion_matches_only_its_scope() {
    let rule = ExcludeRule {
        kind: "file".into(),
        path: r"C:\Users\Ada\Documents".into(),
        pattern: Some("*.docx".into()),
        recurse: true,
        enabled: true,
    };
    assert!(paths::exclude_matches(
        &rule,
        r"C:\Users\Ada\Documents\thesis.docx",
        true
    ));
    assert!(!paths::exclude_matches(
        &rule,
        r"C:\Users\Ada\Documents\thesis.pdf",
        true
    ));
    assert!(!paths::exclude_matches(
        &rule,
        r"C:\Users\Ada\Downloads\thesis.docx",
        true
    ));
}

#[test]
fn cookie_allowlist_matches_domain_not_suffix_lookalike() {
    let allow = vec![CookieEntry {
        url: "https://example.com/login".into(),
        ..Default::default()
    }];
    assert!(browser::cookie_allowed("example.com", &allow));
    assert!(browser::cookie_allowed(".example.com", &allow));
    assert!(browser::cookie_allowed("accounts.example.com", &allow));
    assert!(!browser::cookie_allowed("notexample.com", &allow));
    assert!(!browser::cookie_allowed("example.com.evil.test", &allow));
}

#[test]
fn health_score_counts_advanced_evidence_without_inventing_bytes() {
    let space_bytes = 250 * 1024 * 1024;
    let report = ScanReport {
        findings: vec![
            finding("privacy", 5_000_000, 200, true),
            finding("space", space_bytes, 10, true),
        ],
        total_bytes: 5_000_000 + space_bytes,
        total_items: 210,
        selected_bytes: 5_000_000 + space_bytes,
        selected_items: 210,
        ..Default::default()
    };
    let without_registry = health::summarize(&report);
    let with_registry = health::summarize_with_advanced(&report, 75);
    assert_eq!(with_registry.advanced_items, 75);
    assert!(with_registry.score < without_registry.score);
    assert_eq!(with_registry.space_bytes, space_bytes);
    assert_eq!(with_registry.privacy_items, 200);
}

#[test]
fn health_selected_totals_follow_selection() {
    let report = ScanReport {
        findings: vec![
            finding("privacy", 10, 1, true),
            finding("space", 20, 2, false),
        ],
        ..Default::default()
    };
    let summary: HealthSummary = health::summarize(&report);
    assert_eq!(summary.selected_bytes, 10);
    assert_eq!(summary.selected_items, 1);
}

#[test]
fn file_removal_works_and_quarantines() {
    let tmp = std::env::temp_dir().join("clovaya_test_remove");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let file = tmp.join("victim.txt");
    std::fs::write(&file, b"hello").unwrap();
    let root = tmp.clone();

    let mut f = finding("g", 5, 1, true);
    f.path = Some(file.to_string_lossy().to_string());
    f.root = Some(root.to_string_lossy().to_string());
    f.kind = FindingKind::File;

    let mut report = ScanReport::default();
    report.id = "scan1".into();
    report.findings.push(f);

    let qdir = clovaya_core::util::quarantine_dir();
    let cancel = AtomicBool::new(false);
    let settings = Settings::default();
    let progress = |_: clovaya_core::model::CleanProgress| {};
    let result = engine::clean(
        &report,
        &HashSet::from(["g-5-1".to_string()]),
        &settings,
        &cancel,
        &progress,
        Some(qdir.clone()),
    );
    assert!(!result.cancelled);
    assert_eq!(result.removed_items, 1);
    assert!(!file.exists(), "original file should be gone");
    assert!(result.quarantine_batch.is_some(), "should have quarantined");
    let batch_id = result.quarantine_batch.unwrap();
    let qfile = qdir.join(&batch_id).join("victim.txt");
    assert!(qfile.exists(), "quarantined copy should exist");

    let restored = clovaya_core::tools::quarantine_restore(&batch_id).unwrap();
    assert_eq!(restored, 1);
    assert!(file.exists(), "restored file should exist");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn file_removal_without_quarantine_deletes() {
    let tmp = std::env::temp_dir().join("clovaya_test_remove2");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let file = tmp.join("victim2.txt");
    std::fs::write(&file, b"hello").unwrap();
    let root = tmp.clone();

    let mut f = finding("g2", 5, 1, true);
    f.path = Some(file.to_string_lossy().to_string());
    f.root = Some(root.to_string_lossy().to_string());
    f.kind = FindingKind::File;

    let mut report = ScanReport::default();
    report.id = "scan2".into();
    report.findings.push(f);

    let cancel = AtomicBool::new(false);
    let settings = Settings::default();
    let progress = |_: clovaya_core::model::CleanProgress| {};
    let result = engine::clean(
        &report,
        &HashSet::from(["g2-5-1".to_string()]),
        &settings,
        &cancel,
        &progress,
        None,
    );
    assert!(!result.cancelled);
    assert_eq!(result.removed_items, 1);
    assert!(!file.exists(), "file should be deleted");
    assert!(result.quarantine_batch.is_none());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn uninstall_command_parses_ccleaner_icarus_string() {
    // CCleaner 7 registers a quoted path with two switches.
    let (exe, args) = tools::parse_uninstall_command(
        r#""C:\Program Files\Common Files\Piriform\Icarus\piriform-ccl\icarus.exe" /manual_update /uninstall:piriform-ccl"#,
    );
    assert_eq!(
        exe,
        r"C:\Program Files\Common Files\Piriform\Icarus\piriform-ccl\icarus.exe"
    );
    assert_eq!(args, vec!["/manual_update", "/uninstall:piriform-ccl"]);
}

#[test]
fn uninstall_command_parses_msiexec_and_unquoted() {
    let (exe, args) =
        tools::parse_uninstall_command("MsiExec.exe /X{175CB22A-7FBB-34D2-9903-A78E022E787D}");
    assert_eq!(exe, "MsiExec.exe");
    assert_eq!(args, vec!["/X{175CB22A-7FBB-34D2-9903-A78E022E787D}"]);

    let (exe, args) = tools::parse_uninstall_command(r"C:\Program Files\App\uninst.exe /S");
    assert_eq!(exe, r"C:\Program Files\App\uninst.exe");
    assert_eq!(args, vec!["/S"]);
}
