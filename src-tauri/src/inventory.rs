//! Asset record of each device: location (group), owner, inventory number, purchase and
//! warranty dates, notes. Kept in `devices.json`, keyed by device ID ("local" is this computer).
//! The record survives "Remove this computer from the list": it comes back with the device.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub const PROFILES_FILE: &str = "devices.json";
const MAX_GROUP: usize = 60;
const MAX_OWNER: usize = 80;
const MAX_INVENTORY: usize = 40;
const MAX_NOTES: usize = 2000;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceProfile {
    /// Location or group, e.g. "Room 101", "Library", "Office". Empty: no location.
    pub group: String,
    /// Person or department responsible for the device.
    pub owner: String,
    pub inventory_number: String,
    /// ISO dates (YYYY-MM-DD) or empty.
    pub purchase_date: String,
    pub warranty_end: String,
    pub notes: String,
}

pub type Profiles = HashMap<String, DeviceProfile>;

pub fn load(config_dir: &Path) -> Profiles {
    fs::read_to_string(config_dir.join(PROFILES_FILE)).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
}

pub fn save(config_dir: &Path, profiles: &Profiles, write_private: impl Fn(&Path, &[u8]) -> std::io::Result<()>) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(profiles).map_err(|_| "error.settingsSave".to_string())?;
    write_private(&config_dir.join(PROFILES_FILE), &bytes).map_err(|_| "error.settingsSave".to_string())
}

/// `YYYY-MM-DD` with a real calendar date (leap years included).
pub fn valid_date(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 { return false; }
    let (Ok(year), Ok(month), Ok(day)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>(), parts[2].parse::<u32>()) else { return false; };
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month { 1 | 3 | 5 | 7 | 8 | 10 | 12 => 31, 4 | 6 | 9 | 11 => 30, 2 => if leap { 29 } else { 28 }, _ => return false };
    (1900..=2200).contains(&year) && (1..=days).contains(&day)
}

fn clean(value: &str, max: usize) -> Result<String, String> {
    let value = value.trim();
    if value.chars().count() > max { return Err(format!("error.inventoryTooLong|{max}")); }
    if value.chars().any(|c| c.is_control() && c != '\n' && c != '\t') { return Err("error.inventoryInvalid".into()); }
    Ok(value.to_owned())
}

/// Trims every field and checks lengths and dates. Returns the cleaned record.
pub fn validate(profile: DeviceProfile) -> Result<DeviceProfile, String> {
    let single_line = |value: &str, max: usize| -> Result<String, String> {
        let cleaned = clean(value, max)?;
        if cleaned.contains('\n') { return Err("error.inventoryInvalid".into()); }
        Ok(cleaned)
    };
    let cleaned = DeviceProfile {
        group: single_line(&profile.group, MAX_GROUP)?,
        owner: single_line(&profile.owner, MAX_OWNER)?,
        inventory_number: single_line(&profile.inventory_number, MAX_INVENTORY)?,
        purchase_date: profile.purchase_date.trim().to_owned(),
        warranty_end: profile.warranty_end.trim().to_owned(),
        notes: clean(&profile.notes, MAX_NOTES)?,
    };
    for date in [&cleaned.purchase_date, &cleaned.warranty_end] {
        if !date.is_empty() && !valid_date(date) { return Err("error.inventoryDate".into()); }
    }
    // ISO dates compare correctly as text.
    if !cleaned.purchase_date.is_empty() && !cleaned.warranty_end.is_empty() && cleaned.warranty_end < cleaned.purchase_date {
        return Err("error.warrantyBeforePurchase".into());
    }
    Ok(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_checked() {
        assert!(valid_date("2024-02-29"));
        assert!(!valid_date("2023-02-29"));
        assert!(!valid_date("2024-13-01"));
        assert!(!valid_date("24-01-01"));
        assert!(!valid_date("2024-1-01"));
    }

    #[test]
    fn profiles_are_cleaned_and_validated() {
        let profile = validate(DeviceProfile { group: "  Room 101 ".into(), purchase_date: "2022-09-01".into(), warranty_end: "2025-09-01".into(), notes: "Screen replaced\nin 2024".into(), ..Default::default() }).unwrap();
        assert_eq!(profile.group, "Room 101");
        assert_eq!(profile.notes, "Screen replaced\nin 2024");
        assert_eq!(validate(DeviceProfile { warranty_end: "2020-01-01".into(), purchase_date: "2021-01-01".into(), ..Default::default() }), Err("error.warrantyBeforePurchase".into()));
        assert_eq!(validate(DeviceProfile { purchase_date: "01/09/2022".into(), ..Default::default() }), Err("error.inventoryDate".into()));
        assert!(validate(DeviceProfile { group: "x".repeat(61), ..Default::default() }).is_err());
        assert!(validate(DeviceProfile { owner: "two\nlines".into(), ..Default::default() }).is_err());
    }
}
