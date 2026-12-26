#[cfg(windows)]
pub fn set_enabled(enabled: bool) -> Result<(), String> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (key, _) = hkcu
        .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")
        .map_err(|e| format!("Could not open the startup registry key: {e}"))?;
    if enabled {
        let exe =
            std::env::current_exe().map_err(|e| format!("Could not find Clovaya.exe: {e}"))?;
        let value = format!("\"{}\" --tray", exe.to_string_lossy());
        key.set_value("Clovaya", &value)
            .map_err(|e| format!("Could not enable start with Windows: {e}"))
    } else {
        match key.delete_value("Clovaya") {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Could not disable start with Windows: {e}")),
        }
    }
}

#[cfg(windows)]
pub fn is_enabled() -> bool {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")
        .and_then(|key| key.get_value::<String, _>("Clovaya"))
        .is_ok()
}

#[cfg(not(windows))]
pub fn set_enabled(_enabled: bool) -> Result<(), String> {
    Err("Start with Windows is only available on Windows.".into())
}

#[cfg(not(windows))]
pub fn is_enabled() -> bool {
    false
}
