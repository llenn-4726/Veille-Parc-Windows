//! Intervention tickets: a problem on a device, what was done about it, when it was opened
//! and closed, and optionally the alert it comes from. Kept in `tickets.json`.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const TICKETS_FILE: &str = "tickets.json";
const MAX_TICKETS: usize = 10_000;
const MAX_PROBLEM: usize = 200;
const MAX_ACTION: usize = 4000;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Ticket {
    /// Sequential number shown as "#12".
    pub id: u64,
    pub device_id: String,
    pub host_name: String,
    pub problem: String,
    /// What was done; required to close the ticket.
    pub action: String,
    /// "open" or "closed".
    pub status: String,
    pub created_at: u64,
    pub created_by: String,
    pub updated_at: u64,
    pub closed_at: Option<u64>,
    pub closed_by: String,
    /// Alert the ticket was opened from ("offline:<id>", "performance:<id>:cpu"…), and the
    /// matching record of the incident history. Empty for a ticket opened by hand.
    pub incident_key: String,
    pub incident_id: String,
}

#[derive(Default)]
pub struct Tickets { pub list: Vec<Ticket> }

fn clean(value: &str, max: usize, multiline: bool) -> Result<String, String> {
    let value = value.trim();
    if value.chars().count() > max { return Err(format!("error.inventoryTooLong|{max}")); }
    if value.chars().any(|c| c.is_control() && !(multiline && (c == '\n' || c == '\t'))) { return Err("error.inventoryInvalid".into()); }
    Ok(value.to_owned())
}

impl Tickets {
    pub fn load(config_dir: &Path) -> Self {
        let list = fs::read_to_string(config_dir.join(TICKETS_FILE)).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
        Self { list }
    }

    pub fn save(&self, config_dir: &Path, write_private: impl Fn(&Path, &[u8]) -> std::io::Result<()>) -> Result<(), String> {
        let bytes = serde_json::to_vec(&self.list).map_err(|_| "error.settingsSave".to_string())?;
        write_private(&config_dir.join(TICKETS_FILE), &bytes).map_err(|_| "error.settingsSave".to_string())
    }

    fn find(&mut self, id: u64) -> Result<&mut Ticket, String> {
        self.list.iter_mut().find(|ticket| ticket.id == id).ok_or_else(|| "error.ticketNotFound".to_string())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create(&mut self, device_id: &str, host_name: &str, problem: &str, action: &str, incident_key: &str, incident_id: &str, by: &str, now: u64) -> Result<Ticket, String> {
        if device_id.trim().is_empty() || device_id.len() > 128 { return Err("error.ticketDevice".into()); }
        let problem = clean(problem, MAX_PROBLEM, false)?;
        if problem.is_empty() { return Err("error.ticketProblem".into()); }
        let ticket = Ticket {
            id: self.list.iter().map(|ticket| ticket.id).max().unwrap_or(0) + 1,
            device_id: device_id.into(), host_name: host_name.chars().take(120).collect(), problem, action: clean(action, MAX_ACTION, true)?,
            status: "open".into(), created_at: now, created_by: by.into(), updated_at: now, closed_at: None, closed_by: String::new(),
            incident_key: incident_key.chars().take(200).collect(), incident_id: incident_id.into(),
        };
        self.list.push(ticket.clone());
        self.prune();
        Ok(ticket)
    }

    pub fn update(&mut self, id: u64, problem: &str, action: &str, now: u64) -> Result<Ticket, String> {
        let problem = clean(problem, MAX_PROBLEM, false)?;
        if problem.is_empty() { return Err("error.ticketProblem".into()); }
        let action = clean(action, MAX_ACTION, true)?;
        let ticket = self.find(id)?;
        if ticket.status == "closed" && action.is_empty() { return Err("error.ticketAction".into()); }
        ticket.problem = problem; ticket.action = action; ticket.updated_at = now;
        Ok(ticket.clone())
    }

    pub fn close(&mut self, id: u64, action: &str, by: &str, now: u64) -> Result<Ticket, String> {
        let action = clean(action, MAX_ACTION, true)?;
        if action.is_empty() { return Err("error.ticketAction".into()); }
        let ticket = self.find(id)?;
        if ticket.status == "closed" { return Err("error.ticketClosed".into()); }
        ticket.action = action; ticket.status = "closed".into(); ticket.closed_at = Some(now); ticket.closed_by = by.into(); ticket.updated_at = now;
        Ok(ticket.clone())
    }

    pub fn reopen(&mut self, id: u64, now: u64) -> Result<Ticket, String> {
        let ticket = self.find(id)?;
        if ticket.status == "open" { return Err("error.ticketOpen".into()); }
        ticket.status = "open".into(); ticket.closed_at = None; ticket.closed_by.clear(); ticket.updated_at = now;
        Ok(ticket.clone())
    }

    /// Keeps at most MAX_TICKETS: the oldest closed tickets go first, open ones are kept.
    fn prune(&mut self) {
        while self.list.len() > MAX_TICKETS {
            let Some(index) = self.list.iter().position(|ticket| ticket.status == "closed") else { break; };
            self.list.remove(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_is_opened_closed_and_reopened() {
        let mut tickets = Tickets::default();
        let first = tickets.create("pc-1", "salle-101-01", "  Screen flickers ", "", "offline:pc-1", "rec1", "admin", 100).unwrap();
        assert_eq!((first.id, first.problem.as_str(), first.status.as_str()), (1, "Screen flickers", "open"));
        assert_eq!(tickets.create("pc-2", "b", "Other", "", "", "", "admin", 101).unwrap().id, 2);
        assert_eq!(tickets.close(1, "  ", "admin", 200).unwrap_err(), "error.ticketAction");
        let closed = tickets.close(1, "Cable replaced\nTested for 10 min", "admin", 200).unwrap();
        assert_eq!((closed.status.as_str(), closed.closed_at), ("closed", Some(200)));
        assert_eq!(tickets.close(1, "again", "admin", 201).unwrap_err(), "error.ticketClosed");
        assert_eq!(tickets.update(1, "Screen flickers", "", 202).unwrap_err(), "error.ticketAction");
        let reopened = tickets.reopen(1, 300).unwrap();
        assert_eq!((reopened.status.as_str(), reopened.closed_at), ("open", None));
        assert_eq!(tickets.reopen(9, 300).unwrap_err(), "error.ticketNotFound");
    }

    #[test]
    fn invalid_tickets_are_refused() {
        let mut tickets = Tickets::default();
        assert_eq!(tickets.create("pc", "pc", "   ", "", "", "", "admin", 0).unwrap_err(), "error.ticketProblem");
        assert_eq!(tickets.create("", "pc", "x", "", "", "", "admin", 0).unwrap_err(), "error.ticketDevice");
        assert_eq!(tickets.create("pc", "pc", "two\nlines", "", "", "", "admin", 0).unwrap_err(), "error.inventoryInvalid");
        assert!(tickets.create("pc", "pc", &"x".repeat(201), "", "", "", "admin", 0).unwrap_err().starts_with("error.inventoryTooLong"));
        assert!(tickets.list.is_empty());
    }
}
