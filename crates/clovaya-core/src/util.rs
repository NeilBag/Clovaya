use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Local, Utc};

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes == 0 {
        return "0 B".into();
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

pub fn now_iso() -> String {
    Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn now_utc_iso() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn timestamp_compact() -> String {
    Local::now().format("%Y%m%d_%H%M%S").to_string()
}

pub fn timestamp_from_unix(secs: u64) -> String {
    let dt: DateTime<Local> = DateTime::from_timestamp(secs as i64, 0)
        .map(|d| d.with_timezone(&Local))
        .unwrap_or_else(Local::now);
    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn system_time_iso(t: SystemTime) -> String {
    let dt: DateTime<Local> = t.into();
    dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn make_id(parts: &[&str]) -> String {
    let mut hasher = blake3::Hasher::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update(&[0]);
    }
    hex::encode(&hasher.finalize().as_bytes()[..12])
}

pub fn is_portable() -> bool {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.join("portable.flag").exists();
        }
    }
    false
}

pub fn app_data_dir() -> PathBuf {
    if is_portable() {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                return dir.join("data");
            }
        }
    }
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("Clovaya")
}

pub fn app_config_dir() -> PathBuf {
    if is_portable() {
        return app_data_dir();
    }
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("Clovaya")
}

pub fn logs_dir() -> PathBuf {
    app_data_dir().join("logs")
}

pub fn backup_dir() -> PathBuf {
    app_data_dir().join("Backup")
}

pub fn rules_dir() -> PathBuf {
    app_data_dir().join("Rules")
}

pub fn quarantine_dir() -> PathBuf {
    app_data_dir().join("Quarantine")
}

pub fn ensure_app_dirs() -> io::Result<()> {
    fs::create_dir_all(app_data_dir())?;
    fs::create_dir_all(app_config_dir())?;
    fs::create_dir_all(logs_dir())?;
    fs::create_dir_all(backup_dir())?;
    fs::create_dir_all(rules_dir())?;
    Ok(())
}

pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension().and_then(OsStr::to_str).unwrap_or("dat")
    ));
    fs::write(&tmp, bytes)?;
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(_) => {
            let _ = fs::remove_file(path);
            fs::rename(&tmp, path)
        }
    }
}

pub fn run_command(program: &str, args: &[&str]) -> Result<Output, String> {
    Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("Could not start {program}: {e}"))
}

pub fn run_powershell(script: &str) -> Result<String, String> {
    let output = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .output()
        .map_err(|e| format!("Could not start PowerShell: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if output.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            stdout
        } else {
            format!("{stderr}\n{stdout}")
        })
    }
}

pub fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

pub fn open_in_explorer(path: &Path) -> Result<(), String> {
    Command::new("explorer.exe")
        .arg(path)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Could not open Explorer: {e}"))
}

/// Opens an http(s) or `ms-` URL with the user's default handler.
///
/// Uses `ShellExecuteW` directly rather than `cmd.exe /C start`: going through
/// `cmd` meant a URL containing `"` or `&` (for example an id taken from the
/// downloaded LOLDrivers feed) was parsed as shell syntax.
#[cfg(windows)]
pub fn open_url(url: &str) -> Result<(), String> {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    use windows::core::{HSTRING, PCWSTR};
    let operation = HSTRING::from("open");
    let target = HSTRING::from(url);
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(operation.as_ptr()),
            PCWSTR(target.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecuteW returns a value greater than 32 on success.
    if result.0 as isize > 32 {
        Ok(())
    } else {
        Err(format!(
            "Could not open the link (ShellExecute code {}).",
            result.0 as isize
        ))
    }
}

#[cfg(not(windows))]
pub fn open_url(url: &str) -> Result<(), String> {
    Command::new("xdg-open")
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Could not open browser: {e}"))
}

pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
        unsafe {
            let mut token = windows::Win32::Foundation::HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION::default();
            let mut len = 0u32;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut _),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut len,
            )
            .is_ok();
            let _ = CloseHandle(token);
            ok && elevation.TokenIsElevated != 0
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "This PC".into())
}

pub fn username() -> String {
    std::env::var("USERNAME").unwrap_or_else(|_| "User".into())
}

#[cfg(windows)]
pub fn os_version_string() -> String {
    #[repr(C)]
    struct RtlOsVersionInfoW {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform: u32,
        csd: [u16; 128],
    }
    unsafe extern "system" {
        fn RtlGetVersion(info: *mut RtlOsVersionInfoW) -> i32;
    }
    let mut info = RtlOsVersionInfoW {
        size: std::mem::size_of::<RtlOsVersionInfoW>() as u32,
        major: 0,
        minor: 0,
        build: 0,
        platform: 0,
        csd: [0; 128],
    };
    let status = unsafe { RtlGetVersion(&mut info) };
    if status < 0 {
        return std::env::consts::OS.into();
    }
    let name = if info.major == 10 && info.build >= 22000 {
        "Windows 11"
    } else if info.major == 10 {
        "Windows 10"
    } else if info.major == 6 && info.minor == 3 {
        "Windows 8.1"
    } else if info.major == 6 && info.minor == 2 {
        "Windows 8"
    } else if info.major == 6 && info.minor == 1 {
        "Windows 7"
    } else {
        "Windows"
    };
    format!("{name} {}.{}.{}", info.major, info.minor, info.build)
}

#[cfg(not(windows))]
pub fn os_version_string() -> String {
    std::env::consts::OS.into()
}

#[cfg(windows)]
pub fn logical_drives() -> Vec<String> {
    use windows::Win32::Storage::FileSystem::GetLogicalDrives;
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26 {
        if mask & (1 << i) != 0 {
            out.push(format!("{}:\\", (b'A' + i as u8) as char));
        }
    }
    out
}

#[cfg(not(windows))]
pub fn logical_drives() -> Vec<String> {
    vec!["/".into()]
}

#[cfg(windows)]
pub fn drive_space(root: &str) -> (u64, u64, u32) {
    use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW};
    use windows::core::{HSTRING, PCWSTR};
    let root = if root.ends_with('\\') {
        root.to_string()
    } else {
        format!("{root}\\")
    };
    let wide = HSTRING::from(root);
    let ptr = PCWSTR(wide.as_ptr());
    let mut free = 0u64;
    let mut total = 0u64;
    let mut available = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(ptr, Some(&mut available), Some(&mut total), Some(&mut free))
    };
    let kind = unsafe { GetDriveTypeW(ptr) };
    (
        if ok.is_ok() { total } else { 0 },
        if ok.is_ok() { available } else { 0 },
        kind,
    )
}

#[cfg(not(windows))]
pub fn drive_space(_root: &str) -> (u64, u64, u32) {
    (0, 0, 3)
}

pub fn is_system_drive(root: &str) -> bool {
    let system_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
    root.to_ascii_uppercase()
        .starts_with(&system_drive.to_ascii_uppercase())
}

pub fn parse_size_kb(value: Option<&str>) -> u64 {
    value
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|kb| kb.saturating_mul(1024))
        .unwrap_or(0)
}

pub fn human_date(value: &str) -> String {
    if value.len() == 8 && value.chars().all(|c| c.is_ascii_digit()) {
        format!("{}-{}-{}", &value[0..4], &value[4..6], &value[6..8])
    } else {
        value.to_string()
    }
}

pub fn flatten_output(output: &Output) -> String {
    let mut s = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let e = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !e.is_empty() {
        if !s.is_empty() {
            s.push('\n');
        }
        s.push_str(&e);
    }
    s
}
