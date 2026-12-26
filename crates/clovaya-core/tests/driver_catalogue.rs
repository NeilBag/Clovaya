//! End-to-end check of the driver catalogue integration.
//!
//! This downloads the published LOLDrivers feed and hashes the driver files on
//! this machine, so it is opt-in:
//!
//! ```text
//! cargo test -p clovaya-core --test driver_catalogue -- --ignored --nocapture
//! ```
//!
//! It only reads. Nothing is installed, removed or modified.

use clovaya_core::drivers;

#[test]
#[ignore = "downloads the driver catalogue and hashes this machine's driver files"]
fn catalogue_downloads_and_matches_installed_drivers() {
    let status = drivers::refresh_catalogue().expect("the catalogue should download");
    assert!(
        status.cached,
        "the catalogue should be cached after a refresh"
    );
    assert!(
        status.entries > 100,
        "the catalogue should hold real entries"
    );
    assert!(
        status.samples >= status.entries,
        "each entry should have samples"
    );
    assert!(
        !status.fetched.is_empty(),
        "the fetch time should be recorded"
    );

    let report = drivers::scan_installed(false, &|phase| println!("phase: {phase}"))
        .expect("the scan should run");

    assert!(
        report.checked > 0,
        "at least one driver file should be hashed"
    );
    assert!(
        report.errors.len() < report.checked as usize,
        "every driver file failing would mean the scan is broken, not that the machine is clean"
    );
    for folder in &report.folders {
        assert!(folder.to_ascii_lowercase().ends_with("drivers"), "{folder}");
    }
    for found in &report.matches {
        assert_eq!(found.sha256.len(), 64);
        assert!(
            found
                .reference
                .starts_with("https://www.loldrivers.io/drivers/")
        );
        assert!(!found.category.is_empty());
        assert!(!found.path.is_empty());
        assert!(found.path.to_ascii_lowercase().ends_with(".sys"));
    }

    println!("catalogue: {}", status.path);
    println!(
        "catalogue: {} entries, {} samples, fetched {}",
        status.entries, status.samples, status.fetched
    );
    println!(
        "checked {} driver file(s) in {} folder(s), {} error(s)",
        report.checked,
        report.folders.len(),
        report.errors.len()
    );
    println!("matches: {}", report.matches.len());
    for found in &report.matches {
        println!(
            "[{}] {} ({}) — {}",
            found.category, found.file_name, found.bytes, found.reference
        );
        println!("    {}", found.path);
        println!("    sha256 {}", found.sha256);
    }
}
