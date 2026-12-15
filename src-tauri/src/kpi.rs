//! Key performance indicators of the fleet, computed from the incident history and the
//! tickets: availability, MTTR, MTBF, incident rate and ticket resolution time, for a period
//! and the period just before it. Also the service levels (SLA) set per location: an
//! availability target and a deadline to restore an outage, kept in `sla.json`.
//!
//! Only outages ("offline" incidents) count as downtime. Time in planned maintenance raises no
//! incident, so it counts as available, as in most service level agreements.

use crate::history::IncidentRecord;
use crate::tickets::Ticket;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

pub const SLA_FILE: &str = "sla.json";
/// Name used in the results for devices without a location.
pub const NO_LOCATION: &str = "";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlaTarget {
    /// Minimum availability, in percent (for example 99.5).
    pub availability: f64,
    /// An outage must be over within this many hours.
    pub restore_hours: f64,
}

/// Targets by location name ("" is "no location").
pub type SlaTargets = HashMap<String, SlaTarget>;

pub fn load_sla(config_dir: &Path) -> SlaTargets {
    let targets: SlaTargets = fs::read_to_string(config_dir.join(SLA_FILE)).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
    targets.into_iter().filter(|(location, target)| location.chars().count() <= 60 && validate(target).is_ok()).collect()
}

pub fn save_sla(config_dir: &Path, targets: &SlaTargets, write_private: impl Fn(&Path, &[u8]) -> std::io::Result<()>) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(targets).map_err(|_| "error.settingsSave".to_string())?;
    write_private(&config_dir.join(SLA_FILE), &bytes).map_err(|_| "error.settingsSave".to_string())
}

pub fn validate(target: &SlaTarget) -> Result<(), String> {
    if !target.availability.is_finite() || !(50.0..=100.0).contains(&target.availability) { return Err("error.slaAvailability".into()); }
    if !target.restore_hours.is_finite() || !(0.25..=720.0).contains(&target.restore_hours) { return Err("error.slaRestore".into()); }
    Ok(())
}

/// Indicators for one period.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Period {
    pub start: u64,
    pub end: u64,
    pub devices: usize,
    /// Share of device time without an outage, in percent; None without devices.
    pub availability: Option<f64>,
    pub downtime_secs: u64,
    /// Outages that started in the period.
    pub outages: usize,
    /// Mean duration of the outages that ended in the period (mean time to restore).
    pub mttr_secs: Option<u64>,
    /// Device time without outage divided by the number of outages (mean time between failures).
    pub mtbf_secs: Option<u64>,
    pub performance_incidents: usize,
    /// Outages and performance incidents that started in the period, per 7 days.
    pub incidents_per_week: f64,
    pub tickets_opened: usize,
    pub tickets_closed: usize,
    /// Tickets still open at the end of the period.
    pub tickets_open: usize,
    /// Mean time from opening to closing, for tickets closed in the period.
    pub ticket_resolution_secs: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocationKpi {
    pub location: String,
    pub devices: usize,
    pub availability: Option<f64>,
    pub outages: usize,
    pub mttr_secs: Option<u64>,
    pub target: Option<SlaTarget>,
    /// Outages that lasted, or have lasted so far, longer than the restore deadline.
    pub late_restores: usize,
    /// None without a target; true when availability and every restore met it.
    pub sla_met: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Kpis {
    pub current: Period,
    pub previous: Period,
    pub locations: Vec<LocationKpi>,
}

fn overlap(start: u64, end: u64, from: u64, to: u64) -> u64 {
    end.min(to).saturating_sub(start.max(from))
}

fn mean(values: &[u64]) -> Option<u64> {
    if values.is_empty() { None } else { Some(values.iter().sum::<u64>() / values.len() as u64) }
}

/// Indicators for `devices` over [from, to]. `now` closes the incidents and tickets still open.
pub fn period(records: &[IncidentRecord], tickets: &[Ticket], devices: &[&str], from: u64, to: u64, now: u64) -> Period {
    let span = to.saturating_sub(from);
    let in_fleet = |id: &str| devices.contains(&id);
    let outages: Vec<&IncidentRecord> = records.iter().filter(|record| record.kind == "offline" && in_fleet(&record.device_id)).collect();
    let downtime: u64 = outages.iter().map(|record| overlap(record.started_at, record.ended_at.unwrap_or(now), from, to)).sum();
    let started = outages.iter().filter(|record| (from..to).contains(&record.started_at)).count();
    let restored: Vec<u64> = outages.iter()
        .filter_map(|record| record.ended_at.filter(|end| (from..to).contains(end)).map(|end| end.saturating_sub(record.started_at)))
        .collect();
    let performance = records.iter().filter(|record| record.kind == "performance" && (from..to).contains(&record.started_at)).count();
    let total = span.saturating_mul(devices.len() as u64);
    let up = total.saturating_sub(downtime);
    let closed: Vec<u64> = tickets.iter()
        .filter_map(|ticket| ticket.closed_at.filter(|at| (from..to).contains(at)).map(|at| at.saturating_sub(ticket.created_at)))
        .collect();
    let weeks = span as f64 / (7.0 * 86_400.0);
    Period {
        start: from,
        end: to,
        devices: devices.len(),
        availability: (total > 0).then(|| up as f64 * 100.0 / total as f64),
        downtime_secs: downtime,
        outages: started,
        mttr_secs: mean(&restored),
        mtbf_secs: (started > 0).then(|| up / started as u64),
        performance_incidents: performance,
        incidents_per_week: if weeks > 0.0 { (started + performance) as f64 / weeks } else { 0.0 },
        tickets_opened: tickets.iter().filter(|ticket| (from..to).contains(&ticket.created_at)).count(),
        tickets_closed: closed.len(),
        tickets_open: tickets.iter().filter(|ticket| ticket.created_at < to && ticket.closed_at.is_none_or(|at| at >= to)).count(),
        ticket_resolution_secs: mean(&closed),
    }
}

/// Current period [now - span, now], the period before it, and one line per location.
/// `devices` maps each known device ID to its location ("" without one).
pub fn compute(records: &[IncidentRecord], tickets: &[Ticket], devices: &HashMap<String, String>, targets: &SlaTargets, span: u64, now: u64) -> Kpis {
    let from = now.saturating_sub(span);
    let ids: Vec<&str> = devices.keys().map(String::as_str).collect();
    let current = period(records, tickets, &ids, from, now, now);
    let previous = period(records, tickets, &ids, from.saturating_sub(span), from, now);

    let mut by_location: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (id, location) in devices { by_location.entry(location.as_str()).or_default().push(id.as_str()); }
    let locations = by_location.into_iter().map(|(location, ids)| {
        let numbers = period(records, &[], &ids, from, now, now);
        let target = targets.get(location).cloned();
        let late_restores = target.as_ref().map(|target| {
            let deadline = (target.restore_hours * 3600.0) as u64;
            records.iter()
                .filter(|record| record.kind == "offline" && ids.contains(&record.device_id.as_str()))
                .filter(|record| record.ended_at.unwrap_or(now) >= from)
                .filter(|record| record.ended_at.unwrap_or(now).saturating_sub(record.started_at) > deadline)
                .count()
        }).unwrap_or(0);
        let sla_met = target.as_ref().map(|target| late_restores == 0 && numbers.availability.is_none_or(|value| value + 1e-9 >= target.availability));
        LocationKpi {
            location: location.to_owned(),
            devices: ids.len(),
            availability: numbers.availability,
            outages: numbers.outages,
            mttr_secs: numbers.mttr_secs,
            target,
            late_restores,
            sla_met,
        }
    }).collect();
    Kpis { current, previous, locations }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;

    fn outage(device: &str, start: u64, end: Option<u64>) -> IncidentRecord {
        IncidentRecord {
            id: format!("{device}-{start}"), key: format!("offline:{device}"), kind: "offline".into(), device_id: device.into(),
            host_name: device.into(), metric: "offline".into(), peak: 0.0, threshold: 0.0, unit: String::new(),
            started_at: start, ended_at: end, resolution: if end.is_some() { "reconnected".into() } else { String::new() },
        }
    }

    fn ticket(created: u64, closed: Option<u64>) -> Ticket {
        Ticket {
            id: created, device_id: "a".into(), host_name: "A".into(), problem: "p".into(), action: String::new(),
            status: if closed.is_some() { "closed".into() } else { "open".into() }, created_at: created, created_by: "admin".into(),
            updated_at: created, closed_at: closed, closed_by: String::new(), incident_key: String::new(), incident_id: String::new(),
        }
    }

    #[test]
    fn availability_mttr_and_mtbf_follow_the_outages() {
        let now = 100 * DAY;
        let from = now - 10 * DAY;
        // Two devices for ten days; "a" is down 2 h then 4 h, "b" never.
        let records = vec![outage("a", from + DAY, Some(from + DAY + 7_200)), outage("a", from + 3 * DAY, Some(from + 3 * DAY + 14_400))];
        let numbers = period(&records, &[], &["a", "b"], from, now, now);
        assert_eq!(numbers.downtime_secs, 21_600);
        let expected = (20.0 * DAY as f64 - 21_600.0) * 100.0 / (20.0 * DAY as f64);
        assert!((numbers.availability.unwrap() - expected).abs() < 1e-9);
        assert_eq!(numbers.outages, 2);
        assert_eq!(numbers.mttr_secs, Some(10_800));
        assert_eq!(numbers.mtbf_secs, Some((20 * DAY - 21_600) / 2));
        assert!((numbers.incidents_per_week - 2.0 / (10.0 / 7.0)).abs() < 1e-9);
    }

    #[test]
    fn outages_are_cut_at_the_period_edges_and_open_ones_count_until_now() {
        let now = 50 * DAY;
        let from = now - DAY;
        let records = vec![outage("a", from - 3_600, Some(from + 3_600)), outage("a", now - 1_800, None)];
        let numbers = period(&records, &[], &["a"], from, now, now);
        assert_eq!(numbers.downtime_secs, 3_600 + 1_800);
        assert_eq!(numbers.outages, 1, "only the outage that started in the period is counted");
        assert_eq!(numbers.mttr_secs, Some(7_200), "the first outage ended in the period");
        assert_eq!(period(&records, &[], &[], from, now, now).availability, None);
    }

    #[test]
    fn tickets_give_their_resolution_time() {
        let now = 30 * DAY;
        let from = now - 7 * DAY;
        let tickets = vec![ticket(from + 10, Some(from + 3_610)), ticket(from + 20, Some(from + 7_220)), ticket(from - 50, None), ticket(from + 30, None)];
        let numbers = period(&[], &tickets, &["a"], from, now, now);
        assert_eq!((numbers.tickets_opened, numbers.tickets_closed, numbers.tickets_open), (3, 2, 2));
        assert_eq!(numbers.ticket_resolution_secs, Some(5_400));
    }

    #[test]
    fn locations_are_checked_against_their_targets() {
        let now = 40 * DAY;
        let span = 30 * DAY;
        let devices: HashMap<String, String> = [("a", "Room 101"), ("b", "Room 101"), ("c", "Library"), ("d", "")]
            .into_iter().map(|(id, location)| (id.to_string(), location.to_string())).collect();
        let records = vec![outage("a", now - 5 * DAY, Some(now - 5 * DAY + 3 * 3_600)), outage("c", now - DAY, Some(now - DAY + 600))];
        let targets: SlaTargets = [
            ("Room 101".to_string(), SlaTarget { availability: 99.0, restore_hours: 2.0 }),
            ("Library".to_string(), SlaTarget { availability: 99.0, restore_hours: 1.0 }),
        ].into_iter().collect();
        let kpis = compute(&records, &[], &devices, &targets, span, now);
        let room = kpis.locations.iter().find(|line| line.location == "Room 101").unwrap();
        assert_eq!((room.devices, room.outages, room.late_restores, room.sla_met), (2, 1, 1, Some(false)), "3 h outage over a 2 h deadline");
        let library = kpis.locations.iter().find(|line| line.location == "Library").unwrap();
        assert_eq!((library.late_restores, library.sla_met), (0, Some(true)));
        let none = kpis.locations.iter().find(|line| line.location == NO_LOCATION).unwrap();
        assert_eq!((none.devices, none.sla_met), (1, None));
        assert_eq!(kpis.current.devices, 4);
        assert_eq!(kpis.previous.end, kpis.current.start);
    }

    #[test]
    fn targets_are_validated() {
        assert!(validate(&SlaTarget { availability: 99.5, restore_hours: 4.0 }).is_ok());
        assert!(validate(&SlaTarget { availability: 101.0, restore_hours: 4.0 }).is_err());
        assert!(validate(&SlaTarget { availability: 99.0, restore_hours: 0.0 }).is_err());
        assert!(validate(&SlaTarget { availability: f64::NAN, restore_hours: 4.0 }).is_err());
    }
}
