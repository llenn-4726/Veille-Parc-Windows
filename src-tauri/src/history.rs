//! Long-term incident history: every outage (offline device) and performance incident,
//! with start, end and peak value, kept for a year in `incident-history.json`.
//! Active alerts only show what is wrong now; this keeps what went wrong before, so the
//! console can show durations, how often a device fails and how incidents ended.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const HISTORY_FILE: &str = "incident-history.json";
pub const RETENTION_SECS: u64 = 366 * 24 * 60 * 60;
const MAX_RECORDS: usize = 20_000;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentRecord {
    pub id: String,
    /// Same key as the active incident: "offline:<device>" or "performance:<device>:<metric>".
    pub key: String,
    /// "offline" or "performance".
    pub kind: String,
    pub device_id: String,
    pub host_name: String,
    /// "offline", "cpu", "ram", "disk", "receiverLatency" or "httpErrors".
    pub metric: String,
    /// Worst value seen during the incident (performance only).
    pub peak: f64,
    pub threshold: f64,
    pub unit: String,
    pub started_at: u64,
    /// None while the incident is still open.
    pub ended_at: Option<u64>,
    /// How it ended: "recovered", "reconnected", "forgotten", "consoleRestart"; empty while open.
    pub resolution: String,
}

impl IncidentRecord {
    #[cfg(test)]
    pub fn duration(&self, now: u64) -> u64 { self.ended_at.unwrap_or(now).saturating_sub(self.started_at) }
}

#[derive(Default)]
pub struct History {
    pub records: Vec<IncidentRecord>,
}

impl History {
    /// Loads the file. Performance incidents that were open when the console stopped cannot be
    /// followed any more: they are closed at the time of the last change. Offline incidents stay
    /// open until the device reports again.
    pub fn load(config_dir: &Path, now: u64) -> Self {
        let path = config_dir.join(HISTORY_FILE);
        let mut records: Vec<IncidentRecord> = fs::read_to_string(&path).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
        let saved_at = fs::metadata(&path).and_then(|meta| meta.modified()).ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok()).map(|duration| duration.as_secs()).unwrap_or(now).min(now);
        for record in records.iter_mut().filter(|record| record.ended_at.is_none() && record.kind == "performance") {
            record.ended_at = Some(saved_at.max(record.started_at));
            record.resolution = "consoleRestart".into();
        }
        let mut history = Self { records };
        history.prune(now);
        history
    }

    pub fn save(&self, config_dir: &Path, write_private: impl Fn(&Path, &[u8]) -> std::io::Result<()>) {
        if let Ok(bytes) = serde_json::to_vec(&self.records) {
            if let Err(error) = write_private(&config_dir.join(HISTORY_FILE), &bytes) { eprintln!("Historique des incidents non enregistré : {error}"); }
        }
    }

    pub fn prune(&mut self, now: u64) {
        self.records.retain(|record| record.ended_at.is_none() || record.ended_at.unwrap_or(0).saturating_add(RETENTION_SECS) >= now);
        if self.records.len() > MAX_RECORDS {
            let excess = self.records.len() - MAX_RECORDS;
            self.records.drain(..excess);
        }
    }

    fn open_mut(&mut self, key: &str) -> Option<&mut IncidentRecord> {
        self.records.iter_mut().rev().find(|record| record.key == key && record.ended_at.is_none())
    }

    /// Opens an incident unless one with the same key is already open. Returns true if opened.
    #[allow(clippy::too_many_arguments)]
    pub fn open(&mut self, key: &str, kind: &str, device_id: &str, host_name: &str, metric: &str, value: f64, threshold: f64, unit: &str, started_at: u64) -> bool {
        if self.open_mut(key).is_some() { return false; }
        self.records.push(IncidentRecord {
            id: uuid::Uuid::new_v4().simple().to_string(), key: key.into(), kind: kind.into(), device_id: device_id.into(), host_name: host_name.into(),
            metric: metric.into(), peak: value, threshold, unit: unit.into(), started_at, ended_at: None, resolution: String::new(),
        });
        true
    }

    pub fn update_peak(&mut self, key: &str, value: f64) {
        if let Some(record) = self.open_mut(key) { if value > record.peak { record.peak = value; } }
    }

    /// Closes the open incident with this key. Returns true if one was open.
    pub fn close(&mut self, key: &str, ended_at: u64, resolution: &str) -> bool {
        match self.open_mut(key) {
            Some(record) => { record.ended_at = Some(ended_at.max(record.started_at)); record.resolution = resolution.into(); true }
            None => false,
        }
    }

    /// Closes every open incident of a device (removed from the list).
    pub fn close_device(&mut self, device_id: &str, ended_at: u64, resolution: &str) -> bool {
        let mut changed = false;
        for record in self.records.iter_mut().filter(|record| record.device_id == device_id && record.ended_at.is_none()) {
            record.ended_at = Some(ended_at.max(record.started_at));
            record.resolution = resolution.into();
            changed = true;
        }
        changed
    }

    /// ID of the open incident with this key, or else of the latest one.
    pub fn latest_id(&self, key: &str) -> Option<String> {
        let mut matching = self.records.iter().rev().filter(|record| record.key == key);
        let latest = matching.clone().next().map(|record| record.id.clone());
        matching.find(|record| record.ended_at.is_none()).map(|record| record.id.clone()).or(latest)
    }

    /// Incidents that started or were still open in the last `since` seconds, newest first.
    pub fn recent(&self, now: u64, since: u64) -> Vec<IncidentRecord> {
        let start = now.saturating_sub(since);
        let mut list: Vec<IncidentRecord> = self.records.iter().filter(|record| record.ended_at.is_none_or(|end| end >= start)).cloned().collect();
        list.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        list
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incidents_open_update_and_close_once() {
        let mut history = History::default();
        assert!(history.open("performance:pc:cpu", "performance", "pc", "PC", "cpu", 90.0, 85.0, "%", 100));
        assert!(!history.open("performance:pc:cpu", "performance", "pc", "PC", "cpu", 95.0, 85.0, "%", 110), "already open");
        history.update_peak("performance:pc:cpu", 97.0);
        history.update_peak("performance:pc:cpu", 91.0);
        assert!(history.close("performance:pc:cpu", 400, "recovered"));
        assert!(!history.close("performance:pc:cpu", 500, "recovered"));
        let record = &history.records[0];
        assert_eq!((record.peak, record.duration(9999), record.resolution.as_str()), (97.0, 300, "recovered"));
        assert!(history.open("performance:pc:cpu", "performance", "pc", "PC", "cpu", 88.0, 85.0, "%", 600), "a new incident after the first one ended");
        assert_eq!(history.records.len(), 2);
    }

    #[test]
    fn restart_closes_performance_but_keeps_outages_open() {
        let dir = std::env::temp_dir().join(format!("vp-history-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let mut history = History::default();
        let started = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() - 600;
        history.open("offline:pc", "offline", "pc", "PC", "offline", 0.0, 0.0, "", started);
        history.open("performance:pc:ram", "performance", "pc", "PC", "ram", 95.0, 90.0, "%", started);
        history.save(&dir, |path, bytes| fs::write(path, bytes));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let loaded = History::load(&dir, now);
        let outage = loaded.records.iter().find(|record| record.kind == "offline").unwrap();
        let performance = loaded.records.iter().find(|record| record.kind == "performance").unwrap();
        assert!(outage.ended_at.is_none());
        assert_eq!(performance.resolution, "consoleRestart");
        assert!(performance.ended_at.is_some());
    }

    #[test]
    fn old_records_are_pruned_but_open_ones_kept() {
        let mut history = History::default();
        history.open("offline:a", "offline", "a", "A", "offline", 0.0, 0.0, "", 10);
        history.close("offline:a", 20, "reconnected");
        history.open("offline:b", "offline", "b", "B", "offline", 0.0, 0.0, "", 10);
        history.prune(20 + RETENTION_SECS + 1);
        assert_eq!(history.records.len(), 1);
        assert_eq!(history.records[0].device_id, "b");
        assert_eq!(history.recent(20 + RETENTION_SECS + 1, 3600).len(), 1, "an open incident is always recent");
    }
}
