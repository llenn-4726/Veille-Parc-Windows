//! Planned maintenance: while a device is in maintenance, its outage and performance alerts
//! are suspended (no alert, no notification, no incident in the history). A window either
//! ends at a set time or stays until the administrator ends it. Kept in `maintenance.json`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const MAINTENANCE_FILE: &str = "maintenance.json";
/// Longest planned window: 30 days. Longer work can use "until I end it".
pub const MAX_MINUTES: u64 = 30 * 24 * 60;
const MAX_REASON: usize = 200;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Window {
    pub host_name: String,
    pub started_at: u64,
    /// End of the window; `None` means "until the administrator ends it".
    pub until: Option<u64>,
    pub reason: String,
    pub started_by: String,
}

impl Window {
    pub fn active(&self, now: u64) -> bool { self.until.is_none_or(|until| until > now) }
}

pub type Windows = HashMap<String, Window>;

pub fn load(config_dir: &Path) -> Windows {
    fs::read_to_string(config_dir.join(MAINTENANCE_FILE)).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
}

pub fn save(config_dir: &Path, windows: &Windows, write_private: impl Fn(&Path, &[u8]) -> std::io::Result<()>) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(windows).map_err(|_| "error.settingsSave".to_string())?;
    write_private(&config_dir.join(MAINTENANCE_FILE), &bytes).map_err(|_| "error.settingsSave".to_string())
}

/// Builds a window starting now. `minutes` = 0 means "until ended by hand".
pub fn new_window(host_name: &str, minutes: u64, reason: &str, started_by: &str, now: u64) -> Result<Window, String> {
    if minutes > MAX_MINUTES { return Err("error.maintenanceTooLong".into()); }
    let reason = reason.trim();
    if reason.chars().count() > MAX_REASON { return Err(format!("error.inventoryTooLong|{MAX_REASON}")); }
    if reason.chars().any(char::is_control) { return Err("error.inventoryInvalid".into()); }
    Ok(Window {
        host_name: host_name.chars().take(120).collect(), started_at: now,
        until: (minutes > 0).then(|| now + minutes * 60), reason: reason.to_owned(), started_by: started_by.to_owned(),
    })
}

/// Removes and returns the windows whose end time has passed.
pub fn take_expired(windows: &mut Windows, now: u64) -> Vec<(String, Window)> {
    let ids: Vec<String> = windows.iter().filter(|(_, window)| !window.active(now)).map(|(id, _)| id.clone()).collect();
    ids.into_iter().filter_map(|id| windows.remove(&id).map(|window| (id, window))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_end_on_time_or_by_hand() {
        let timed = new_window("pc", 60, "Windows update", "admin", 1000).unwrap();
        assert_eq!(timed.until, Some(1000 + 3600));
        assert!(timed.active(1000 + 3599) && !timed.active(1000 + 3600));
        let open = new_window("pc", 0, "", "admin", 1000).unwrap();
        assert!(open.until.is_none() && open.active(u64::MAX));
        let mut windows = Windows::from([("a".to_string(), timed), ("b".to_string(), open)]);
        let ended = take_expired(&mut windows, 1000 + 3600);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].0, "a");
        assert!(windows.contains_key("b"));
    }

    #[test]
    fn invalid_windows_are_refused() {
        assert_eq!(new_window("pc", MAX_MINUTES + 1, "", "admin", 0).unwrap_err(), "error.maintenanceTooLong");
        assert!(new_window("pc", 60, &"x".repeat(201), "admin", 0).unwrap_err().starts_with("error.inventoryTooLong"));
        assert_eq!(new_window("pc", 60, "a\nb", "admin", 0).unwrap_err(), "error.inventoryInvalid");
    }
}
