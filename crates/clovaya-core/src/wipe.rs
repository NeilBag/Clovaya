use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rand::RngCore;
use serde::Serialize;

#[derive(Debug, Clone, Default, Serialize)]
pub struct WipeProgress {
    pub bytes_written: u64,
    pub target_bytes: u64,
    pub pass: u32,
    pub passes: u32,
    pub done: bool,
    pub cancelled: bool,
}

pub fn secure_delete_file(path: &Path, passes: u32) -> Result<(), String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if passes <= 1 {
        return fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()));
    }
    let len = meta.len();
    {
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let mut buf = vec![0u8; 1024 * 1024];
        for pass in 0..passes {
            file.seek(SeekFrom::Start(0))
                .map_err(|e| format!("{}: {e}", path.display()))?;
            let mut remaining = len;
            while remaining > 0 {
                let chunk = (remaining as usize).min(buf.len());
                if pass == 0 {
                    rand::rng().fill_bytes(&mut buf[..chunk]);
                } else if pass % 2 == 0 {
                    buf[..chunk].fill(0x00);
                } else {
                    buf[..chunk].fill(0xFF);
                }
                file.write_all(&buf[..chunk])
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                remaining -= chunk as u64;
            }
            file.flush()
                .map_err(|e| format!("{}: {e}", path.display()))?;
        }
        file.set_len(0)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn wipe_free_space(
    drive: &str,
    passes: u32,
    cap_bytes: u64,
    cancel: &AtomicBool,
    progress: &dyn Fn(&WipeProgress),
) -> Result<WipeProgress, String> {
    let mut root = PathBuf::from(drive);
    if !root.exists() {
        return Err(format!("Drive {drive} is not available"));
    }
    if !root.is_dir() {
        return Err(format!("{drive} is not a folder"));
    }
    let (total, free, _) = crate::util::drive_space(drive);
    if total == 0 {
        return Err(format!("Could not read free space for {drive}"));
    }
    let target = free
        .saturating_sub(64 * 1024 * 1024)
        .min(cap_bytes.max(16 * 1024 * 1024));
    let path = root.join(format!(".clovaya_wipe_{}.tmp", std::process::id()));
    root.push("");
    let result = (|| -> Result<WipeProgress, String> {
        let mut file = File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut buf = vec![0u8; 4 * 1024 * 1024];
        #[allow(unused_assignments)]
        let mut written = 0u64;
        let mut pass_no = 0u32;
        let mut last_percent = u32::MAX;
        let mut last_pass = 0u32;
        while pass_no < passes.max(1) {
            file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            written = 0;
            while written < target {
                if cancel.load(Ordering::Relaxed) {
                    drop(file);
                    let _ = fs::remove_file(&path);
                    let snapshot = WipeProgress {
                        bytes_written: written,
                        target_bytes: target,
                        pass: pass_no + 1,
                        passes,
                        done: false,
                        cancelled: true,
                    };
                    progress(&snapshot);
                    return Ok(snapshot);
                }
                let chunk = ((target - written) as usize).min(buf.len());
                if pass_no == 0 || pass_no % 2 == 0 {
                    rand::rng().fill_bytes(&mut buf[..chunk]);
                } else {
                    buf[..chunk].fill(0x00);
                }
                file.write_all(&buf[..chunk])
                    .map_err(|e| format!("write failed: {e}"))?;
                written += chunk as u64;
                let percent = if target > 0 {
                    (written.saturating_mul(100) / target) as u32
                } else {
                    100
                };
                if percent != last_percent || pass_no + 1 != last_pass {
                    last_percent = percent;
                    last_pass = pass_no + 1;
                    progress(&WipeProgress {
                        bytes_written: written,
                        target_bytes: target,
                        pass: pass_no + 1,
                        passes,
                        done: false,
                        cancelled: false,
                    });
                }
            }
            file.flush().map_err(|e| e.to_string())?;
            pass_no += 1;
        }
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        secure_delete_file(&path, 1)?;
        let snapshot = WipeProgress {
            bytes_written: target,
            target_bytes: target,
            pass: passes,
            passes,
            done: true,
            cancelled: false,
        };
        progress(&snapshot);
        Ok(snapshot)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&path);
    }
    result
}

pub fn delete_path(path: &Path, secure: bool, passes: u32) -> Result<u64, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.file_type().is_dir() {
        let mut bytes = 0u64;
        let mut errors: Vec<String> = Vec::new();
        for entry in walkdir::WalkDir::new(path)
            .follow_links(false)
            .contents_first(true)
            .into_iter()
        {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    errors.push(error.to_string());
                    continue;
                }
            };
            let p = entry.path();
            if p == path {
                continue;
            }
            if entry.file_type().is_file() {
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                let result = if secure {
                    secure_delete_file(p, passes)
                } else {
                    fs::remove_file(p).map_err(|e| format!("{}: {e}", p.display()))
                };
                match result {
                    Ok(()) => bytes = bytes.saturating_add(size),
                    Err(error) => errors.push(error),
                }
            } else if entry.file_type().is_dir() {
                let _ = fs::remove_dir(p);
            }
            // Symlinks, junctions and other reparse points are never followed or
            // removed here; a folder that still holds one is reported below.
        }
        // Remove the selected folder itself, not only its contents. A locked
        // file (or a link left in place) keeps the folder non-empty, which must
        // be reported as a failure instead of a silent success.
        if let Err(error) = fs::remove_dir(path) {
            errors.push(format!("{}: {error}", path.display()));
        }
        if errors.is_empty() {
            Ok(bytes)
        } else {
            Err(errors.join("; "))
        }
    } else {
        let bytes = meta.len();
        if secure {
            secure_delete_file(path, passes)?;
        } else {
            fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_path_removes_the_folder_itself_and_reports_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        fs::create_dir_all(victim.join("nested")).unwrap();
        fs::write(victim.join("a.txt"), b"hello").unwrap();
        fs::write(victim.join("nested").join("b.txt"), b"world!").unwrap();
        let bytes = delete_path(&victim, false, 1).unwrap();
        assert_eq!(bytes, 11);
        assert!(
            !victim.exists(),
            "the top-level folder must be removed, not only its contents"
        );
        assert!(dir.path().exists(), "the parent folder must be left alone");
    }
}
