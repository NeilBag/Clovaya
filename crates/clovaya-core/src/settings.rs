use std::fs;
use std::path::PathBuf;

use crate::model::Settings;
use crate::util;

pub fn settings_path() -> PathBuf {
    util::app_config_dir().join("settings.json")
}

pub fn load() -> Settings {
    let path = settings_path();
    match fs::read_to_string(&path) {
        Ok(text) => match serde_json::from_str::<Settings>(&text) {
            Ok(settings) => settings,
            Err(_) => {
                let broken =
                    path.with_extension(format!("broken_{}.json", util::timestamp_compact()));
                let _ = fs::rename(&path, &broken);
                Settings::default()
            }
        },
        Err(_) => Settings::default(),
    }
}

pub fn save(settings: &Settings) -> Result<(), String> {
    let path = settings_path();
    let text = serde_json::to_vec_pretty(settings).map_err(|e| e.to_string())?;
    util::atomic_write(&path, &text).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn validate(settings: &mut Settings) {
    if settings.language.trim().is_empty() {
        settings.language = "en-US".into();
    }
    if settings.webview_zoom < 0.8 || settings.webview_zoom > 2.0 {
        settings.webview_zoom = 1.0;
    }
    settings.monitoring.interval_minutes = settings.monitoring.interval_minutes.clamp(5, 1440);
    settings
        .scheduler
        .start_time
        .retain(|c| c.is_ascii_digit() || c == ':');
    if settings.scheduler.start_time.is_empty() {
        settings.scheduler.start_time = "12:00".into();
    }
    for rule in &mut settings.excludes {
        rule.path = rule.path.trim().to_string();
    }
    for rule in &mut settings.includes {
        rule.path = rule.path.trim().to_string();
    }
    settings.excludes.retain(|r| !r.path.is_empty());
    settings.includes.retain(|r| !r.path.is_empty());
}
