//! Known-vulnerable driver check against a free third-party catalogue.
//!
//! Clovaya cannot ship its own driver catalogue, and there is no free, legally
//! redistributable catalogue of *driver updates*. Every reputable open-source
//! updater ends up querying Microsoft's own catalogue, which is what the
//! Windows Update Agent path in `updaters.rs` already does.
//!
//! There is, however, a genuinely free third-party catalogue that answers a
//! different and more useful question: **is a driver already loaded on this PC
//! one that is publicly documented as vulnerable or malicious?**
//!
//! That catalogue is LOLDrivers (<https://www.loldrivers.io>), published by
//! MagicSword under the Apache-2.0 licence. It is a JSON feed of driver records
//! with the SHA-256 of every known sample. Matching is therefore exact: a
//! finding means the file's hash is in the catalogue, not that Clovaya guessed
//! from a file name.
//!
//! Everything here is read-only. Nothing is downloaded until the user asks for
//! a check, nothing is uploaded, and no driver is ever removed or replaced by
//! this module.

// PnP Utility inventory
//
// `pnputil /enum-drivers` is read-only. Clovaya never uses `pnputil
// /add-driver`, because there is no free third-party source of installable
// driver packages; driver installation goes through the Windows Update Agent.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::util;

/// Where the published feed lives.
pub const CATALOGUE_URL: &str = "https://www.loldrivers.io/api/drivers.json";
/// Human-facing home of the catalogue, for attribution and references.
pub const CATALOGUE_HOME: &str = "https://www.loldrivers.io/";
/// The licence the catalogue is published under.
pub const CATALOGUE_LICENSE: &str = "Apache-2.0";
/// How long a cached copy is treated as current before the interface suggests a refresh.
pub const CATALOGUE_MAX_AGE_HOURS: u64 = 24 * 7;
/// Refuse to parse anything absurd, so a bad download cannot exhaust memory.
const MAX_FEED_BYTES: usize = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Public model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CatalogueStatus {
    /// True when a feed is cached on disk.
    pub cached: bool,
    /// When the cached feed was downloaded, in ISO form.
    pub fetched: String,
    pub age_hours: u64,
    /// True when the cache is older than `CATALOGUE_MAX_AGE_HOURS`.
    pub stale: bool,
    pub entries: u64,
    pub samples: u64,
    /// Local path of the cached feed, shown so the user can remove it.
    pub path: String,
    pub source: String,
    pub license: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverMatch {
    /// Catalogue record id, used to build the reference link.
    pub entry_id: String,
    /// `malicious` or `vulnerable driver`, exactly as the catalogue records it.
    pub category: String,
    pub product: String,
    pub company: String,
    pub file_version: String,
    pub original_filename: String,
    /// The driver file found on this PC.
    pub path: String,
    pub file_name: String,
    pub sha256: String,
    pub bytes: u64,
    /// What the catalogue says about this record.
    pub summary: String,
    pub tags: Vec<String>,
    /// Reference page for the record.
    pub reference: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CatalogueReport {
    pub status: CatalogueStatus,
    /// Driver files on this PC whose contents were hashed.
    pub checked: u64,
    /// Folders that were searched, so the scope is never implied.
    pub folders: Vec<String>,
    pub matches: Vec<DriverMatch>,
    pub errors: Vec<String>,
}

/// Result of the read-only `pnputil` installed-driver inventory.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DriverInventory {
    pub drivers: Vec<InstalledDriver>,
    pub error: Option<String>,
}

/// One installed driver package, as `pnputil /enum-drivers` reports it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InstalledDriver {
    /// Published name in the driver store (e.g. `oem8.inf`).
    pub published_name: String,
    /// Original INF name shipped by the vendor.
    pub original_name: String,
    pub provider: String,
    pub class_name: String,
    /// Raw `Driver Version` value (`mm/dd/yyyy x.y.z` on Windows).
    pub version: String,
    pub signer: String,
}

/// Read-only inventory from the Windows PnP Utility.
///
/// Runs `pnputil /enum-drivers`. On non-Windows or when `pnputil` is missing it
/// returns an empty list rather than inventing entries; `error` then carries
/// what happened so the caller can show it honestly.
pub fn installed_driver_inventory() -> (Vec<InstalledDriver>, Option<String>) {
    let output = match util::run_command("pnputil.exe", &["/enum-drivers"]) {
        Ok(output) => output,
        Err(e) => return (Vec::new(), Some(e)),
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if stderr.is_empty() { stdout } else { stderr };
        return (
            Vec::new(),
            Some(format!("pnputil /enum-drivers failed: {detail}")),
        );
    }
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    (parse_pnputil_drivers(&text), None)
}

fn parse_pnputil_drivers(text: &str) -> Vec<InstalledDriver> {
    let mut out = Vec::new();
    let mut current: Option<InstalledDriver> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            // Blank line ends a block.
            if let Some(driver) = current.take()
                && !driver.published_name.is_empty()
            {
                out.push(driver);
            }
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        let driver = current.get_or_insert_with(InstalledDriver::default);
        match key.as_str() {
            "published name" => driver.published_name = value,
            "original name" => driver.original_name = value,
            "provider name" => driver.provider = value,
            "class name" => driver.class_name = value,
            "driver version" => driver.version = value,
            "signer name" => driver.signer = value,
            _ => {}
        }
    }
    if let Some(driver) = current.take()
        && !driver.published_name.is_empty()
    {
        out.push(driver);
    }
    out
}

// ---------------------------------------------------------------------------
// Catalogue cache
// ---------------------------------------------------------------------------

fn catalogue_dir() -> PathBuf {
    util::app_data_dir().join("Catalogue")
}

fn catalogue_path() -> PathBuf {
    catalogue_dir().join("loldrivers.json")
}

fn catalogue_meta_path() -> PathBuf {
    catalogue_dir().join("loldrivers.meta.json")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CatalogueMeta {
    fetched: String,
    entries: u64,
    samples: u64,
}

/// Reads the cache state without downloading anything.
pub fn catalogue_status() -> CatalogueStatus {
    let path = catalogue_path();
    let mut status = CatalogueStatus {
        cached: false,
        fetched: String::new(),
        age_hours: 0,
        stale: true,
        entries: 0,
        samples: 0,
        path: path.to_string_lossy().to_string(),
        source: CATALOGUE_HOME.to_string(),
        license: CATALOGUE_LICENSE.to_string(),
    };
    if !path.exists() {
        return status;
    }
    status.cached = true;

    let age = fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| SystemTime::now().duration_since(modified).ok());
    if let Some(age) = age {
        status.age_hours = age.as_secs() / 3600;
        status.stale = age > Duration::from_secs(CATALOGUE_MAX_AGE_HOURS * 3600);
        status.fetched = util::system_time_iso(SystemTime::now() - age);
    }

    if let Ok(text) = fs::read_to_string(catalogue_meta_path())
        && let Ok(meta) = serde_json::from_str::<CatalogueMeta>(&text)
    {
        status.entries = meta.entries;
        status.samples = meta.samples;
        if !meta.fetched.is_empty() {
            status.fetched = meta.fetched;
        }
        return status;
    }

    // No sidecar: count once and write it so later status calls stay cheap.
    if let Ok(feed) = load_feed() {
        let meta = CatalogueMeta {
            fetched: status.fetched.clone(),
            entries: feed.len() as u64,
            samples: feed.samples(),
        };
        status.entries = meta.entries;
        status.samples = meta.samples;
        write_meta(&meta);
    }
    status
}

/// Downloads the feed through PowerShell (the same transport every other
/// Windows integration in Clovaya uses), then swaps it into place atomically.
pub fn refresh_catalogue() -> Result<CatalogueStatus, String> {
    let dir = catalogue_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Could not create the catalogue folder: {e}"))?;
    let final_path = catalogue_path();
    let temp_path = dir.join("loldrivers.download.json");
    let _ = fs::remove_file(&temp_path);

    let script = format!(
        "$ProgressPreference = 'SilentlyContinue'\n\
         try {{\n\
         Invoke-WebRequest -UseBasicParsing -Uri {} -OutFile {}\n\
         }} catch {{ Write-Error $_.Exception.Message; exit 1 }}\n",
        util::ps_quote(CATALOGUE_URL),
        util::ps_quote(&temp_path.to_string_lossy()),
    );
    util::run_powershell(&script)
        .map_err(|e| format!("The driver catalogue could not be downloaded: {e}"))?;

    let meta = fs::metadata(&temp_path)
        .map_err(|e| format!("The downloaded catalogue could not be read: {e}"))?;
    if meta.len() == 0 {
        let _ = fs::remove_file(&temp_path);
        return Err("The downloaded driver catalogue was empty.".into());
    }
    if meta.len() as usize > MAX_FEED_BYTES {
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "The downloaded catalogue was unexpectedly large ({} bytes), so it was discarded.",
            meta.len()
        ));
    }

    // Validate before replacing the last known-good copy.
    let text = fs::read_to_string(&temp_path)
        .map_err(|e| format!("The downloaded catalogue could not be decoded: {e}"))?;
    let feed = parse_feed(&text)
        .map_err(|e| format!("The downloaded catalogue was not in the expected format: {e}"))?;
    if feed.is_empty() {
        let _ = fs::remove_file(&temp_path);
        return Err("The downloaded catalogue contained no driver records.".into());
    }
    drop(text);

    // `rename` will not overwrite on Windows, so move the previous copy aside
    // first and put it back if the swap fails.
    let previous = dir.join("loldrivers.previous.json");
    let had_previous = final_path.exists();
    if had_previous {
        let _ = fs::remove_file(&previous);
        fs::rename(&final_path, &previous)
            .map_err(|e| format!("The previous catalogue could not be set aside: {e}"))?;
    }
    if let Err(error) = fs::rename(&temp_path, &final_path) {
        if had_previous {
            let _ = fs::rename(&previous, &final_path);
        }
        let _ = fs::remove_file(&temp_path);
        return Err(format!(
            "The new catalogue could not be put in place: {error}"
        ));
    }
    let _ = fs::remove_file(&previous);

    let now = util::now_iso();
    write_meta(&CatalogueMeta {
        fetched: now,
        entries: feed.len() as u64,
        samples: feed.samples(),
    });

    Ok(catalogue_status())
}

fn write_meta(meta: &CatalogueMeta) {
    if let Ok(bytes) = serde_json::to_vec_pretty(meta) {
        let _ = util::atomic_write(&catalogue_meta_path(), &bytes);
    }
}

// ---------------------------------------------------------------------------
// Feed parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct FeedEntry {
    id: String,
    category: String,
    tags: Vec<String>,
    product: String,
    company: String,
    file_version: String,
    original_filename: String,
    description: String,
}

#[derive(Debug, Default)]
struct Feed {
    entries: Vec<FeedEntry>,
    /// Lower-case SHA-256 → index into `entries`.
    by_sha256: HashMap<String, usize>,
    samples: u64,
}

impl Feed {
    fn len(&self) -> usize {
        self.entries.len()
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn samples(&self) -> u64 {
        self.samples
    }
}

#[derive(Debug, Deserialize, Default)]
struct RawDriver {
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "Category", default)]
    category: String,
    #[serde(rename = "Tags", default)]
    tags: Vec<String>,
    #[serde(rename = "KnownVulnerableSamples", default)]
    samples: Vec<RawSample>,
}

#[derive(Debug, Deserialize, Default)]
struct RawSample {
    #[serde(rename = "SHA256", default)]
    sha256: Option<String>,
    #[serde(rename = "ResearchEvidence", default)]
    evidence: Option<RawEvidence>,
}

#[derive(Debug, Deserialize, Default)]
struct RawEvidence {
    #[serde(rename = "OriginalFilename", default)]
    original_filename: Option<String>,
    #[serde(rename = "Product", default)]
    product: Option<String>,
    #[serde(rename = "Company", default)]
    company: Option<String>,
    #[serde(rename = "Description", default)]
    description: Option<String>,
    #[serde(rename = "FileVersion", default)]
    file_version: Option<String>,
}

fn load_feed() -> Result<Feed, String> {
    let path = catalogue_path();
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("The driver catalogue could not be read: {e}"))?;
    if text.len() > MAX_FEED_BYTES {
        return Err("The cached driver catalogue is larger than expected and was not read.".into());
    }
    parse_feed(&text)
}

fn parse_feed(text: &str) -> Result<Feed, String> {
    let raw: Vec<RawDriver> = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let mut feed = Feed::default();
    for driver in raw {
        if driver.id.trim().is_empty() {
            continue;
        }
        let index = feed.entries.len();
        let mut evidence = RawEvidence::default();
        let mut hashes = Vec::new();
        for sample in &driver.samples {
            if let Some(found) = sample.evidence.as_ref() {
                // Keep the first non-empty field; samples of one record are
                // versions of the same driver and share the metadata.
                if evidence.original_filename.is_none() {
                    evidence.original_filename = found.original_filename.clone();
                }
                if evidence.product.is_none() {
                    evidence.product = found.product.clone();
                }
                if evidence.company.is_none() {
                    evidence.company = found.company.clone();
                }
                if evidence.description.is_none() {
                    evidence.description = found.description.clone();
                }
                if evidence.file_version.is_none() {
                    evidence.file_version = found.file_version.clone();
                }
            }
            if let Some(hash) = sample.sha256.as_ref() {
                let normalised = hash.trim().to_ascii_lowercase();
                if normalised.len() == 64 {
                    hashes.push(normalised);
                }
            }
        }
        feed.entries.push(FeedEntry {
            id: driver.id,
            category: driver.category,
            tags: driver.tags,
            product: evidence.product.unwrap_or_default(),
            company: evidence.company.unwrap_or_default(),
            file_version: evidence.file_version.unwrap_or_default(),
            original_filename: evidence.original_filename.unwrap_or_default(),
            description: evidence.description.unwrap_or_default(),
        });
        for hash in hashes {
            feed.samples += 1;
            feed.by_sha256.entry(hash).or_insert(index);
        }
    }
    Ok(feed)
}

// ---------------------------------------------------------------------------
// Installed driver enumeration
// ---------------------------------------------------------------------------

/// Returns the folders searched for driver files. Kept to the folder Windows
/// loads drivers from, so the scope is exact and the run stays quick.
fn driver_folders() -> Vec<PathBuf> {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let drivers = PathBuf::from(&root).join("System32").join("drivers");
    vec![drivers]
}

fn driver_files() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for folder in driver_folders() {
        let Ok(entries) = fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let extension = path
                .extension()
                .map(|value| value.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if extension == "sys" {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| path.to_string_lossy().to_string())
}

// ---------------------------------------------------------------------------
// Scan
// ---------------------------------------------------------------------------

/// Hashes the installed driver files and compares them with the catalogue.
///
/// `refresh` downloads a new feed even when a cached copy exists. When no feed
/// is cached the download happens regardless, because there is nothing to
/// compare against otherwise.
pub fn scan_installed(refresh: bool, progress: &dyn Fn(&str)) -> Result<CatalogueReport, String> {
    let status = catalogue_status();
    if refresh || !status.cached {
        progress("Downloading the driver catalogue");
        refresh_catalogue()?;
    }

    progress("Reading the driver catalogue");
    let feed = load_feed()?;
    if feed.is_empty() {
        return Err(
            "The cached driver catalogue contains no records. Refresh it and try again.".into(),
        );
    }

    let folders = driver_folders();
    let files = driver_files();
    if files.is_empty() {
        return Err(
            "No driver files were found. Clovaya looks in the Windows drivers folder only.".into(),
        );
    }

    let mut report = CatalogueReport {
        status: catalogue_status(),
        folders: folders
            .iter()
            .map(|f| f.to_string_lossy().to_string())
            .collect(),
        ..Default::default()
    };

    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    progress("Hashing installed driver files");

    for (index, path) in files.iter().enumerate() {
        if index % 40 == 0 {
            progress(&format!(
                "Hashing installed driver files ({}/{})",
                index + 1,
                files.len()
            ));
        }
        let meta = match fs::metadata(path) {
            Ok(meta) => meta,
            Err(e) => {
                report.errors.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        let hash = match sha256_file(path) {
            Ok(hash) => hash,
            Err(e) => {
                report.errors.push(format!("{}: {e}", path.display()));
                continue;
            }
        };
        report.checked += 1;

        let Some(&entry_index) = feed.by_sha256.get(&hash) else {
            continue;
        };
        let entry = &feed.entries[entry_index];
        let display_path = path.to_string_lossy().to_string();
        if !seen.insert((entry.id.clone(), display_path.clone())) {
            continue;
        }
        // The record id comes from a downloaded feed, so keep it to URL-safe
        // characters before it is turned into a reference link.
        let safe_id: String = entry
            .id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        report.matches.push(DriverMatch {
            entry_id: entry.id.clone(),
            category: entry.category.clone(),
            product: entry.product.clone(),
            company: entry.company.clone(),
            file_version: entry.file_version.clone(),
            original_filename: entry.original_filename.clone(),
            path: display_path,
            file_name: file_name(path),
            sha256: hash,
            bytes: meta.len(),
            summary: describe(entry),
            tags: entry.tags.iter().take(6).cloned().collect(),
            reference: format!("{CATALOGUE_HOME}drivers/{safe_id}"),
        });
    }

    report.matches.sort_by(|a, b| {
        b.category
            .cmp(&a.category)
            .then_with(|| a.file_name.cmp(&b.file_name))
    });

    progress("Finished comparing hashes");
    Ok(report)
}

fn describe(entry: &FeedEntry) -> String {
    let mut parts = Vec::new();
    if !entry.description.is_empty() {
        parts.push(entry.description.clone());
    }
    if !entry.product.is_empty() {
        parts.push(format!("Product: {}", entry.product));
    }
    if !entry.company.is_empty() {
        parts.push(format!("Company: {}", entry.company));
    }
    if !entry.file_version.is_empty() {
        parts.push(format!("File version: {}", entry.file_version));
    }
    if parts.is_empty() {
        "The catalogue has no further description for this record.".into()
    } else {
        parts.join("\n")
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pnputil_driver_blocks() {
        let text = "Microsoft PnP Utility\r\n\r\n\
            Published Name:     oem8.inf\r\n\
            Original Name:      amdafd.inf\r\n\
            Provider Name:      AMD\r\n\
            Class Name:         System\r\n\
            Class GUID:         {4d36e97d-e325-11ce-bfc1-08002be10318}\r\n\
            Driver Version:     06/07/2024 24.10.0.1\r\n\
            Signer Name:        Microsoft Windows Hardware Compatibility Publisher\r\n\
            Attributes:         Declarative\r\n\
            WHCP Version:       Unknown\r\n\r\n\
            Published Name:     oem3.inf\r\n\
            Original Name:      amdfendr.inf\r\n\
            Provider Name:      AMD\r\n\
            Class Name:         System\r\n\
            Driver Version:     04/19/2024 23.19.0.2\r\n\
            Signer Name:        Microsoft Windows Hardware Compatibility Publisher\r\n";
        let drivers = parse_pnputil_drivers(text);
        assert_eq!(drivers.len(), 2);
        assert_eq!(drivers[0].published_name, "oem8.inf");
        assert_eq!(drivers[0].original_name, "amdafd.inf");
        assert_eq!(drivers[0].provider, "AMD");
        assert_eq!(drivers[0].class_name, "System");
        assert_eq!(drivers[0].version, "06/07/2024 24.10.0.1");
        assert_eq!(
            drivers[0].signer,
            "Microsoft Windows Hardware Compatibility Publisher"
        );
        assert_eq!(drivers[1].published_name, "oem3.inf");
    }

    #[test]
    fn pnputil_blocks_without_a_published_name_are_skipped() {
        let text = "Microsoft PnP Utility\r\n\r\nOriginal Name: x.inf\r\n\r\n";
        assert!(parse_pnputil_drivers(text).is_empty());
    }

    const SAMPLE_FEED: &str = r#"[
      {
        "Id": "11111111-1111-1111-1111-111111111111",
        "Category": "vulnerable driver",
        "Tags": ["CVE-2020-0001", "BYOVD"],
        "KnownVulnerableSamples": [
          {
            "SHA256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "ResearchEvidence": {
              "OriginalFilename": "driver.sys",
              "Product": "Example Product",
              "Company": "Example Vendor",
              "Description": "Example vulnerable driver",
              "FileVersion": "1.0.0.1"
            }
          }
        ]
      },
      {
        "Id": "22222222-2222-2222-2222-222222222222",
        "Category": "malicious",
        "Tags": [],
        "KnownVulnerableSamples": [
          { "SHA256": "" },
          { "SHA256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
        ]
      }
    ]"#;

    #[test]
    fn feed_indexes_every_valid_hash() {
        let feed = parse_feed(SAMPLE_FEED).expect("feed should parse");
        assert_eq!(feed.len(), 2);
        assert_eq!(feed.samples(), 2, "empty hashes are not counted");
        assert_eq!(
            feed.by_sha256
                .get("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            Some(&0)
        );
        assert!(
            feed.by_sha256
                .get("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
                .is_some()
        );
    }

    #[test]
    fn feed_keeps_metadata_for_display() {
        let feed = parse_feed(SAMPLE_FEED).expect("feed should parse");
        let entry = &feed.entries[0];
        assert_eq!(entry.category, "vulnerable driver");
        assert_eq!(entry.original_filename, "driver.sys");
        assert_eq!(entry.company, "Example Vendor");
        let summary = describe(entry);
        assert!(summary.contains("Example vulnerable driver"));
        assert!(summary.contains("Example Vendor"));
    }

    #[test]
    fn feed_rejects_a_non_array() {
        assert!(parse_feed(r#"{"drivers":[]}"#).is_err());
        assert!(parse_feed("not json").is_err());
    }

    #[test]
    fn feed_skips_records_without_an_id() {
        let feed = parse_feed(
            r#"[{"Id":"","Category":"malicious","KnownVulnerableSamples":[{"SHA256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}]}]"#,
        )
        .expect("feed should parse");
        assert_eq!(feed.len(), 0);
        assert_eq!(feed.samples(), 0);
    }

    #[test]
    fn sha256_of_a_file_matches_the_published_vector() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("sample.sys");
        fs::write(&path, b"abc").expect("write");
        assert_eq!(
            sha256_file(&path).expect("hash"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn driver_folders_are_limited_to_the_drivers_directory() {
        let folders = driver_folders();
        assert_eq!(folders.len(), 1);
        assert!(folders[0].ends_with("drivers"));
    }
}
