#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod account;
mod backup;
mod channels;
mod history;
mod inventory;
mod kpi;
mod maintenance;
mod mobile_tls;
mod phones;
mod tickets;
mod totp;

use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{Disks, System};
use account::Role;
use tauri::Manager;

const OFFLINE_AFTER_SECS: u64 = 15;
const RAW_RETENTION_SECS: u64 = 24 * 60 * 60;
const AGGREGATE_RETENTION_SECS: u64 = 30 * 24 * 60 * 60;
/// Default number of days the activity log is kept (30 to 730, set in Settings).
const DEFAULT_AUDIT_RETENTION_DAYS: u64 = 90;
const DAY_SECS: u64 = 24 * 60 * 60;
/// Most events returned by one activity log query (display or CSV export).
const MAX_AUDIT_QUERY: usize = 100_000;
const MAX_MEMORY_SAMPLES: usize = 100_000;
const MAX_AUDIT_EVENTS: usize = 10_000;
const BUCKET_SECS: u64 = 15 * 60;
const MAX_REPORT_BYTES: u64 = 256 * 1024;
const MAX_IN_FLIGHT_REQUESTS: usize = 64;
const HISTORY_MAX_POINTS: usize = 360;
const REPORT_INTERVAL_SECS: u64 = 5;
const RECEIVER_PORT: u16 = 38741;
/// HTTPS endpoint for the phone app (read-only fleet view), with the console's own certificate.
const MOBILE_TLS_PORT: u16 = 38742;
/// Newest client version known to this console, by kind. A device that reports an older
/// version, or none, is flagged as running an outdated agent.
const AGENT_BASELINE: [(&str, &str); 3] = [("linux", "0.4.0"), ("windows", "0.5.0"), ("android", "1.2.0")];
// Tolérance sur la durée couverte par la fenêtre d'alerte : les rapports arrivent toutes les ~5 s,
// donc le premier échantillon tombe rarement pile au début de la fenêtre.
const SUSTAIN_TOLERANCE_SECS: u64 = 2 * REPORT_INTERVAL_SECS;

static SYSTEM: OnceLock<Mutex<System>> = OnceLock::new();

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiskInfo { name: String, mount_point: String, total_bytes: u64, used_bytes: u64, percent: u8 }

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetworkInfo { connected: bool, interfaces: Vec<NetworkAddress> }

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NetworkAddress { name: String, ip: String, netmask: String, mac: String }

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LocalMetrics {
    host_name: String, os_name: String, cpu_percent: u8, cpu_count: usize,
    ram_total_bytes: u64, ram_used_bytes: u64, ram_percent: u8,
    uptime_seconds: u64, disks: Vec<DiskInfo>, network: NetworkInfo,
    /// Sent by the Android app ("phone"); absent for computers. Phones cannot read CPU usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    battery_percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    battery_charging: Option<bool>,
    /// Client that sent the report ("linux", "windows", "android") and its version.
    /// Absent in reports from clients older than 0.3.0 / 1.1.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientReport { device_id: String, metrics: LocalMetrics }

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClientSnapshot { device_id: String, metrics: LocalMetrics, last_seen: u64, online: bool, source_ip: String, secure: bool }

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ClientRecord {
    metrics: LocalMetrics, last_seen: u64, online: bool, source_ip: String,
    /// The last report came through the HTTPS endpoint.
    #[serde(default)]
    secure: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditEvent {
    id: String,
    timestamp: u64,
    event_type: String,
    device_id: String,
    device_name: String,
    source_ip: String,
    details: String,
    /// Account that made the change, for actions taken in the console.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    user: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PerformanceSample {
    timestamp: u64,
    trace_id: String,
    route: String,
    app_version: String,
    device_id: String,
    host_name: String,
    cpu_percent: u8,
    ram_percent: u8,
    disk_percent: u8,
    ingest_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PerformanceAggregate {
    bucket_start: u64,
    device_id: String,
    host_name: String,
    sample_count: usize,
    cpu_p95: u8,
    cpu_p99: u8,
    ram_p95: u8,
    ram_p99: u8,
    disk_p95: u8,
    disk_p99: u8,
    ingest_ms_p95: u64,
    ingest_ms_p99: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DevicePerformance {
    device_id: String,
    host_name: String,
    app_version: String,
    sample_count: usize,
    cpu_p95: u8,
    cpu_p99: u8,
    ram_p95: u8,
    ram_p99: u8,
    disk_p95: u8,
    disk_p99: u8,
    ingest_ms_p95: u64,
    ingest_ms_p99: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ServerPerformance {
    window_seconds: u64,
    requests_per_second: f64,
    error_rate_percent: f64,
    http_4xx: u64,
    http_5xx: u64,
    latency_p95_ms: u64,
    latency_p99_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestMetric { timestamp: u64, trace_id: String, route: String, status: u16, latency_ms: u64 }

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerAggregate {
    bucket_start: u64,
    route: String,
    request_count: usize,
    http_4xx: usize,
    http_5xx: usize,
    error_rate_percent: f64,
    latency_p95_ms: u64,
    latency_p99_ms: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct NotificationSettings {
    channels: Vec<channels::NotificationChannel>,
    // Webhook URLs of earlier versions: read once, converted into channels, never written again.
    #[serde(skip_serializing)]
    security_webhook: String,
    #[serde(skip_serializing)]
    offline_webhook: String,
    #[serde(skip_serializing)]
    performance_webhook: String,
    cooldown_seconds: u64,
    sustain_minutes: u64,
    error_rate_sustain_minutes: u64,
    api_latency_threshold_ms: u64,
    error_rate_threshold_percent: f64,
    cpu_threshold: u8,
    ram_threshold: u8,
    disk_threshold: u8,
}

impl Default for NotificationSettings {
    fn default() -> Self {
        Self {
            channels: Vec::new(), security_webhook: String::new(), offline_webhook: String::new(), performance_webhook: String::new(),
            cooldown_seconds: 300, sustain_minutes: 3, error_rate_sustain_minutes: 5, api_latency_threshold_ms: 800, error_rate_threshold_percent: 2.0,
            cpu_threshold: 85, ram_threshold: 90, disk_threshold: 95,
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ActiveIncident {
    key: String,
    kind: String,
    device_id: String,
    host_name: String,
    metric: String,
    value: f64,
    threshold: f64,
    unit: String,
    started_at: u64,
}

struct BucketAccumulator {
    bucket_start: u64,
    device_id: String,
    host_name: String,
    cpu: Vec<u8>, ram: Vec<u8>, disk: Vec<u8>, ingest_ms: Vec<u64>,
}

struct RuntimeData {
    audit: VecDeque<AuditEvent>,
    samples: VecDeque<PerformanceSample>,
    aggregates: VecDeque<PerformanceAggregate>,
    server_aggregates: VecDeque<ServerAggregate>,
    requests: VecDeque<RequestMetric>,
    request_buckets: HashMap<(u64, String), Vec<RequestMetric>>,
    buckets: HashMap<String, BucketAccumulator>,
    settings: NotificationSettings,
    incidents: HashMap<String, ActiveIncident>,
    notification_times: HashMap<String, u64>,
    auth_failures: HashMap<String, (u64, u32)>,
    last_maintenance: u64,
    started_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct Preferences {
    /// "en" (default) or "fr": interface language and webhook messages.
    language: String,
    /// Console locks after this many idle minutes; 0 disables auto-lock.
    auto_lock_minutes: u64,
    /// "system" (follows the desktop), "light" or "dark".
    theme: String,
    /// Accent colour of the interface, one of ACCENTS.
    accent: String,
    /// Days the activity log is kept (30 to 730).
    audit_retention_days: u64,
    /// Reports over plain HTTP are refused: computers must use the HTTPS endpoint.
    require_https_reports: bool,
}

impl Default for Preferences {
    fn default() -> Self { Self { language: "en".into(), auto_lock_minutes: 15, theme: "system".into(), accent: "green".into(), audit_retention_days: DEFAULT_AUDIT_RETENTION_DAYS, require_https_reports: false } }
}

const THEMES: [&str; 3] = ["system", "light", "dark"];
const ACCENTS: [&str; 6] = ["green", "blue", "violet", "orange", "rose", "teal"];

const PREFERENCES_FILE: &str = "preferences.json";

fn load_preferences(config_dir: &Path) -> Preferences {
    let mut prefs: Preferences = fs::read_to_string(config_dir.join(PREFERENCES_FILE)).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
    if prefs.language != "fr" { prefs.language = "en".into(); }
    if !THEMES.contains(&prefs.theme.as_str()) { prefs.theme = "system".into(); }
    if !ACCENTS.contains(&prefs.accent.as_str()) { prefs.accent = "green".into(); }
    prefs.audit_retention_days = prefs.audit_retention_days.clamp(30, 730);
    prefs
}

/// Picks the English or French version of a message according to the saved language.
fn tr(lang: &str, en: String, fr: String) -> String { if lang == "fr" { fr } else { en } }

fn metric_label(lang: &str, metric: &str) -> String {
    let (en, fr) = match metric {
        "cpu" => ("CPU", "CPU"), "ram" => ("RAM", "RAM"), "disk" => ("Disk", "Disque"),
        "receiverLatency" => ("HTTP receiver P95", "Récepteur HTTP P95"), "httpErrors" => ("HTTP errors", "Erreurs HTTP"),
        other => (other, other),
    };
    tr(lang, en.into(), fr.into())
}

#[derive(Clone)]
struct AdminState {
    token: String,
    clients: Arc<Mutex<HashMap<String, ClientRecord>>>,
    data: Arc<Mutex<RuntimeData>>,
    config_dir: PathBuf,
    clients_dirty: Arc<AtomicBool>,
    prefs: Arc<Mutex<Preferences>>,
    auth: Arc<Mutex<account::AuthState>>,
    accounts: Arc<Mutex<account::Accounts>>,
    mobile: Arc<Mutex<MobileAccess>>,
    profiles: Arc<Mutex<inventory::Profiles>>,
    history: Arc<Mutex<history::History>>,
    maintenance: Arc<Mutex<maintenance::Windows>>,
    tickets: Arc<Mutex<tickets::Tickets>>,
    /// SHA-256 fingerprint of the HTTPS certificate, set once the HTTPS endpoint is listening.
    mobile_tls: Arc<Mutex<Option<String>>>,
    /// Service level targets by location.
    sla: Arc<Mutex<kpi::SlaTargets>>,
}

impl AdminState {
    /// True while the device is in planned maintenance: its outage and performance alerts are suspended.
    fn in_maintenance(&self, device_id: &str, now: u64) -> bool {
        self.maintenance.lock().is_ok_and(|windows| windows.get(device_id).is_some_and(|window| window.active(now)))
    }

    /// Runs a change on the incident history and saves it if the change reports `true`.
    fn with_history(&self, change: impl FnOnce(&mut history::History) -> bool) {
        if let Ok(mut history) = self.history.lock() {
            if change(&mut history) { history.save(&self.config_dir, |path, bytes| write_private(path, bytes)); }
        }
    }
}

// ---------- Read-only access for the phone app ----------

const MOBILE_ACCESS_FILE: &str = "mobile-access.json";
/// A phone that has not polled for this long is logged again as a new connection.
const MOBILE_SESSION_GAP_SECS: u64 = 10 * 60;

/// Read-only access to the fleet for the Android app. Off by default, with one code per phone:
/// the pairing code lets a computer send reports, it must not also reveal the whole fleet.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct MobileAccess {
    enabled: bool,
    /// Shared code of consoles before 0.4. Turned into a phone entry when loaded.
    #[serde(skip_serializing_if = "String::is_empty")]
    token: String,
    /// Off: only phones on the local network (or a VPN) are answered. On: phones from other
    /// networks are answered too, but only over HTTPS.
    allow_remote: bool,
    phones: Vec<phones::Phone>,
}

fn load_mobile_access(config_dir: &Path, now: u64) -> MobileAccess {
    let path = config_dir.join(MOBILE_ACCESS_FILE);
    let Some(mut access) = fs::read_to_string(&path).ok().and_then(|text| serde_json::from_str::<MobileAccess>(&text).ok()) else {
        let access = MobileAccess::default();
        let _ = save_mobile_access(config_dir, &access);
        return access;
    };
    // Phones paired with the shared code keep working until an administrator revokes it.
    if !access.token.is_empty() {
        let token_hash = phones::hash(&access.token);
        access.phones.push(phones::Phone { id: uuid::Uuid::new_v4().simple().to_string(), name: phones::SHARED_CODE_NAME.into(), token_hash, created_at: now, created_by: String::new(), expires_at: 0, last_used: 0, last_ip: String::new() });
        access.token.clear();
        let _ = save_mobile_access(config_dir, &access);
    }
    access
}

fn save_mobile_access(config_dir: &Path, access: &MobileAccess) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(access).map_err(|_| "error.settingsSave".to_string())?;
    write_private(&config_dir.join(MOBILE_ACCESS_FILE), &bytes).map_err(|_| "error.settingsSave".to_string())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PhoneInfo { id: String, name: String, shared: bool, created_at: u64, created_by: String, expires_at: u64, expired: bool, last_used: u64, last_ip: String }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MobileAccessInfo { enabled: bool, port: u16, tls_port: Option<u16>, fingerprint: Option<String>, allow_remote: bool, phones: Vec<PhoneInfo> }

/// Addresses that cannot come straight from the Internet: private ranges, loopback, link-local,
/// and 100.64.0.0/10 (carrier-grade NAT, also used by Tailscale and other VPNs). IPv6: loopback,
/// unique local (fc00::/7), link-local (fe80::/10) and IPv4-mapped private addresses.
fn is_private_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || (a == 100 && (b & 0xc0) == 64)
        }
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_private_ip(std::net::IpAddr::V4(v4)),
            None => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
        },
    }
}

/// Why a phone at `source_ip` is refused before its code is even checked, if it is.
/// `secure` is true for requests that came through the HTTPS endpoint.
fn remote_refusal(access: &MobileAccess, source_ip: &str, secure: bool) -> Option<&'static str> {
    if source_ip.parse().is_ok_and(is_private_ip) { return None; }
    if !access.allow_remote { return Some("lan-only"); }
    if !secure { return Some("https-required"); }
    None
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MobileOverview {
    generated_at: u64,
    app_version: String,
    offline_after_secs: u64,
    admin: LocalMetrics,
    clients: Vec<ClientSnapshot>,
    incidents: Vec<ActiveIncident>,
    /// Location, owner and inventory details by device ID ("local" is the admin computer).
    profiles: inventory::Profiles,
    /// Devices in planned maintenance, by device ID.
    maintenance: maintenance::Windows,
    /// Newest known client version by kind ("linux", "windows", "android").
    agent_baseline: HashMap<String, String>,
}

impl AdminState {
    fn lang(&self) -> String { self.prefs.lock().map(|prefs| prefs.language.clone()).unwrap_or_else(|_| "en".into()) }
}

/// Every console command except sign-in and language selection requires an open session, and
/// each needs a minimum role. The session expires after the configured idle time (activity is
/// reported by `touch_session`) and ends at once if the account is disabled or deleted.
/// Returns the name of the signed-in user.
fn require_role(state: &AdminState, minimum: Role) -> Result<String, String> {
    let (username, role) = check_session(state)?;
    if let Some(step) = pending_step_for(state, &username) { return Err(step.into()); }
    if role < minimum { return Err("error.forbidden".into()); }
    Ok(username)
}

fn require_auth(state: &AdminState) -> Result<(), String> { require_role(state, Role::Viewer).map(|_| ()) }

/// Open session, even if the user must first change the password or set up two-factor
/// authentication: only for the commands that do exactly that.
fn check_session(state: &AdminState) -> Result<(String, Role), String> {
    let auto_lock = state.prefs.lock().map(|prefs| prefs.auto_lock_minutes).unwrap_or(15);
    let now = now_secs();
    let mut auth = state.auth.lock().map_err(|_| "auth.required".to_string())?;
    let (username, expired) = match &auth.session {
        None => return Err("auth.required".into()),
        Some(session) => (session.username.clone(), auto_lock > 0 && now.saturating_sub(session.last_activity) > auto_lock * 60),
    };
    if expired {
        auth.session = None;
        drop(auth);
        if let Ok(mut data) = state.data.lock() { push_audit_by(&state.config_dir, &mut data, &username, "admin_auto_locked", "", "", "", "detail.autoLocked", now); }
        return Err("auth.required".into());
    }
    drop(auth);
    let role = state.accounts.lock().ok().and_then(|accounts| accounts.find(&username).filter(|user| !user.disabled).map(|user| user.role));
    match role {
        Some(role) => Ok((username, role)),
        None => {
            if let Ok(mut auth) = state.auth.lock() { auth.session = None; }
            Err("auth.required".into())
        }
    }
}

fn pending_step_for(state: &AdminState, username: &str) -> Option<&'static str> {
    let accounts = state.accounts.lock().ok()?;
    account::pending_step(accounts.find(username)?, &accounts.policy)
}

fn now_secs() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() }
fn percent(used: u64, total: u64) -> u8 { if total == 0 { 0 } else { ((used as f64 / total as f64) * 100.0).round().clamp(0.0, 100.0) as u8 } }

fn collect_metrics() -> LocalMetrics {
    let system = SYSTEM.get_or_init(|| {
        let system = System::new_all();
        thread::sleep(Duration::from_millis(250));
        Mutex::new(system)
    });
    let mut system = system.lock().expect("Verrou système indisponible");
    system.refresh_cpu_usage(); system.refresh_memory();
    let ram_total_bytes = system.total_memory();
    let ram_used_bytes = system.used_memory();
    let cpu_percent = system.global_cpu_usage().round().clamp(0.0, 100.0) as u8;
    let disks = Disks::new_with_refreshed_list().iter().map(|disk| {
        let total_bytes = disk.total_space();
        let used_bytes = total_bytes.saturating_sub(disk.available_space());
        DiskInfo { name: disk.name().to_string_lossy().into_owned(), mount_point: disk.mount_point().to_string_lossy().into_owned(), total_bytes, used_bytes, percent: percent(used_bytes, total_bytes) }
    }).collect();
    let interfaces = NetworkInterface::show().unwrap_or_default().into_iter().filter(|interface| !interface.internal)
        .flat_map(|interface| {
            let mac = interface.mac_addr.unwrap_or_else(|| "Indisponible".into());
            interface.addr.into_iter().filter_map(move |addr| {
                let ip = addr.ip();
                if ip.is_loopback() || ip.is_unspecified() { return None; }
                Some(NetworkAddress { name: interface.name.clone(), ip: ip.to_string(), netmask: addr.netmask().map(|mask| mask.to_string()).unwrap_or_else(|| "Indisponible".into()), mac: mac.clone() })
            })
        }).collect::<Vec<_>>();
    let connected = default_net::get_default_interface().map(|interface| interface.is_up() && interface.gateway.is_some()).unwrap_or(false);
    LocalMetrics {
        host_name: System::host_name().unwrap_or_else(|| "Mon ordinateur".into()),
        os_name: System::long_os_version().or_else(System::name).unwrap_or_else(|| "Unknown system".into()),
        cpu_percent, cpu_count: system.cpus().len(), ram_total_bytes, ram_used_bytes,
        ram_percent: percent(ram_used_bytes, ram_total_bytes), uptime_seconds: System::uptime(), disks,
        network: NetworkInfo { connected, interfaces },
        device_kind: None, battery_percent: None, battery_charging: None, agent_kind: None, agent_version: None,
    }
}

/// Postes connus, rechargés au démarrage (hors ligne) pour ne pas « perdre » les PC éteints
/// quand l'application admin redémarre.
fn load_clients(config_dir: &Path) -> HashMap<String, ClientRecord> {
    fs::read_to_string(config_dir.join("clients.json")).ok()
        .and_then(|text| serde_json::from_str::<HashMap<String, ClientRecord>>(&text).ok())
        .unwrap_or_default().into_iter()
        .map(|(id, mut client)| { client.online = false; (id, client) })
        .collect()
}

fn save_clients_if_dirty(state: &AdminState) {
    if !state.clients_dirty.swap(false, Ordering::SeqCst) { return; }
    let bytes = match state.clients.lock() { Ok(clients) => serde_json::to_vec(&*clients), Err(_) => return };
    let saved = bytes.map_err(|error| error.to_string()).and_then(|bytes| {
        let temp = state.config_dir.join("clients.json.tmp");
        write_private(&temp, &bytes).and_then(|_| fs::rename(&temp, state.config_dir.join("clients.json"))).map_err(|error| error.to_string())
    });
    if let Err(error) = saved { eprintln!("Enregistrement des postes impossible : {error}"); state.clients_dirty.store(true, Ordering::SeqCst); }
}

/// Keeps the agent kind and version only when they look like what our clients send.
fn clean_agent_fields(metrics: &mut LocalMetrics) {
    if metrics.agent_kind.as_deref().is_some_and(|kind| !AGENT_BASELINE.iter().any(|(known, _)| *known == kind)) { metrics.agent_kind = None; }
    if metrics.agent_version.as_deref().is_some_and(|version| version.is_empty() || version.len() > 32 || !version.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))) {
        metrics.agent_version = None;
    }
}

fn agent_baseline() -> HashMap<String, String> { AGENT_BASELINE.iter().map(|(kind, version)| (kind.to_string(), version.to_string())).collect() }

fn latest_disk_percent(metrics: &LocalMetrics) -> u8 {
    metrics.disks.iter().find(|disk| disk.mount_point == "/").or_else(|| metrics.disks.first()).map(|disk| disk.percent).unwrap_or(0)
}

fn append_jsonl<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    serde_json::to_writer(&mut file, value)?;
    file.write_all(b"\n")
}

fn read_jsonl<T: for<'de> Deserialize<'de>>(path: &Path) -> Vec<T> {
    fs::read_to_string(path).ok().into_iter().flat_map(|text| text.lines().filter_map(|line| serde_json::from_str(line).ok()).collect::<Vec<T>>()).collect()
}

fn utc_day(timestamp: u64) -> u64 { timestamp / 86_400 }

/// Écrit un fichier lisible uniquement par l'utilisateur courant sous Unix (code d'association, réglages).
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new(); options.create(true).truncate(true).write(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
    let mut file = options.open(path)?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; file.set_permissions(fs::Permissions::from_mode(0o600))?; }
    file.write_all(bytes)
}

/// Comparaison en temps constant pour ne pas révéler le code d'association par mesure de durée.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn covers_window(first: u64, last: u64, window_secs: u64) -> bool {
    last.saturating_sub(first).saturating_add(SUSTAIN_TOLERANCE_SECS) >= window_secs
}
fn performance_file(config_dir: &Path, prefix: &str, timestamp: u64) -> PathBuf { config_dir.join(format!("{prefix}-{}.jsonl", utc_day(timestamp))) }

fn quantile<T: Ord + Copy>(values: &[T], percentile: usize) -> Option<T> {
    if values.is_empty() { return None; }
    let mut sorted = values.to_vec(); sorted.sort_unstable();
    let rank = ((sorted.len() * percentile + 99) / 100).max(1) - 1;
    sorted.get(rank.min(sorted.len() - 1)).copied()
}

fn push_audit(config_dir: &Path, data: &mut RuntimeData, event_type: &str, device_id: &str, device_name: &str, source_ip: &str, details: &str, timestamp: u64) {
    push_audit_by(config_dir, data, "", event_type, device_id, device_name, source_ip, details, timestamp);
}

/// Logs an action with the account that made it.
fn push_audit_by(config_dir: &Path, data: &mut RuntimeData, user: &str, event_type: &str, device_id: &str, device_name: &str, source_ip: &str, details: &str, timestamp: u64) {
    let event = AuditEvent {
        id: uuid::Uuid::new_v4().simple().to_string(), timestamp, event_type: event_type.into(),
        device_id: device_id.into(), device_name: device_name.into(), source_ip: source_ip.into(), details: details.into(), user: user.into(),
    };
    data.audit.push_back(event.clone());
    while data.audit.len() > MAX_AUDIT_EVENTS { data.audit.pop_front(); }
    if let Err(error) = append_jsonl(&performance_file(config_dir, "audit", timestamp), &event) { eprintln!("Écriture du journal impossible : {error}"); }
}

fn append_sample(config_dir: &Path, data: &mut RuntimeData, sample: PerformanceSample) {
    if let Err(error) = append_jsonl(&performance_file(config_dir, "performance", sample.timestamp), &sample) { eprintln!("Écriture de métrique impossible : {error}"); }
    data.samples.push_back(sample.clone());
    while data.samples.front().is_some_and(|item| item.timestamp.saturating_add(RAW_RETENTION_SECS) < sample.timestamp) || data.samples.len() > MAX_MEMORY_SAMPLES { data.samples.pop_front(); }

    let bucket_start = sample.timestamp / BUCKET_SECS * BUCKET_SECS;
    let entry = data.buckets.entry(sample.device_id.clone()).or_insert_with(|| BucketAccumulator {
        bucket_start, device_id: sample.device_id.clone(), host_name: sample.host_name.clone(), cpu: Vec::new(), ram: Vec::new(), disk: Vec::new(), ingest_ms: Vec::new(),
    });
    if entry.bucket_start != bucket_start {
        if let Some(old) = data.buckets.remove(&sample.device_id) { finalize_bucket(config_dir, data, old); }
        data.buckets.insert(sample.device_id.clone(), BucketAccumulator { bucket_start, device_id: sample.device_id.clone(), host_name: sample.host_name.clone(), cpu: Vec::new(), ram: Vec::new(), disk: Vec::new(), ingest_ms: Vec::new() });
    }
    if let Some(entry) = data.buckets.get_mut(&sample.device_id) {
        entry.host_name = sample.host_name.clone(); entry.cpu.push(sample.cpu_percent); entry.ram.push(sample.ram_percent); entry.disk.push(sample.disk_percent); entry.ingest_ms.push(sample.ingest_ms);
    }
}

fn finalize_bucket(config_dir: &Path, data: &mut RuntimeData, bucket: BucketAccumulator) {
    let Some(sample_count) = Some(bucket.cpu.len()) else { return; };
    if sample_count == 0 { return; }
    let aggregate = PerformanceAggregate {
        bucket_start: bucket.bucket_start, device_id: bucket.device_id, host_name: bucket.host_name, sample_count,
        cpu_p95: quantile(&bucket.cpu, 95).unwrap_or(0), cpu_p99: quantile(&bucket.cpu, 99).unwrap_or(0),
        ram_p95: quantile(&bucket.ram, 95).unwrap_or(0), ram_p99: quantile(&bucket.ram, 99).unwrap_or(0),
        disk_p95: quantile(&bucket.disk, 95).unwrap_or(0), disk_p99: quantile(&bucket.disk, 99).unwrap_or(0),
        ingest_ms_p95: quantile(&bucket.ingest_ms, 95).unwrap_or(0), ingest_ms_p99: quantile(&bucket.ingest_ms, 99).unwrap_or(0),
    };
    if let Err(error) = append_jsonl(&performance_file(config_dir, "performance-aggregate", aggregate.bucket_start), &aggregate) { eprintln!("Écriture d'agrégat impossible : {error}"); }
    data.aggregates.push_back(aggregate);
}

fn finalize_server_bucket(config_dir: &Path, data: &mut RuntimeData, bucket_start: u64, route: String, requests: Vec<RequestMetric>) {
    if requests.is_empty() { return; }
    let http_4xx = requests.iter().filter(|item| (400..500).contains(&item.status)).count();
    let http_5xx = requests.iter().filter(|item| item.status >= 500).count();
    let errors = http_4xx + http_5xx;
    let aggregate = ServerAggregate {
        bucket_start, route, request_count: requests.len(), http_4xx, http_5xx,
        error_rate_percent: errors as f64 * 100.0 / requests.len() as f64,
        latency_p95_ms: quantile(&requests.iter().map(|item| item.latency_ms).collect::<Vec<_>>(), 95).unwrap_or(0),
        latency_p99_ms: quantile(&requests.iter().map(|item| item.latency_ms).collect::<Vec<_>>(), 99).unwrap_or(0),
    };
    if let Err(error) = append_jsonl(&performance_file(config_dir, "request-aggregate", aggregate.bucket_start), &aggregate) { eprintln!("Écriture d'agrégat HTTP impossible : {error}"); }
    data.server_aggregates.push_back(aggregate);
}

fn add_request_metric(config_dir: &Path, data: &mut RuntimeData, timestamp: u64, trace_id: &str, route: &str, status: u16, latency_ms: u64) {
    let metric = RequestMetric { timestamp, trace_id: trace_id.into(), route: route.into(), status, latency_ms };
    if let Err(error) = append_jsonl(&performance_file(config_dir, "request-performance", timestamp), &metric) { eprintln!("Écriture de requête impossible : {error}"); }
    data.requests.push_back(metric.clone());
    let bucket_start = timestamp / BUCKET_SECS * BUCKET_SECS;
    data.request_buckets.entry((bucket_start, route.into())).or_default().push(metric);
    while data.requests.front().is_some_and(|item| item.timestamp + 300 < timestamp) { data.requests.pop_front(); }
}

fn load_runtime(config_dir: &Path, now: u64, audit_retention_days: u64) -> RuntimeData {
    let mut audit = VecDeque::new();
    let retention = audit_retention_days * DAY_SECS;
    // Only the most recent events are kept in memory; queries read the daily files.
    for day in (utc_day(now.saturating_sub(retention))..=utc_day(now)).rev() {
        let mut events = read_jsonl::<AuditEvent>(&config_dir.join(format!("audit-{day}.jsonl")));
        events.retain(|event| event.timestamp.saturating_add(retention) >= now);
        for event in events.into_iter().rev() { audit.push_front(event); }
        if audit.len() >= MAX_AUDIT_EVENTS { break; }
    }
    while audit.len() > MAX_AUDIT_EVENTS { audit.pop_front(); }
    let mut samples = VecDeque::new();
    let mut aggregates = VecDeque::new();
    let mut requests = VecDeque::new();
    let mut server_aggregates = VecDeque::new();
    for day in [utc_day(now), utc_day(now).saturating_sub(1)] {
        for item in read_jsonl::<PerformanceSample>(&config_dir.join(format!("performance-{day}.jsonl"))) {
            if item.timestamp.saturating_add(RAW_RETENTION_SECS) >= now { samples.push_back(item); }
        }
        for item in read_jsonl::<RequestMetric>(&config_dir.join(format!("request-performance-{day}.jsonl"))) {
            if item.timestamp.saturating_add(RAW_RETENTION_SECS) >= now { requests.push_back(item); }
        }
    }
    let first_day = utc_day(now.saturating_sub(AGGREGATE_RETENTION_SECS));
    for day in first_day..=utc_day(now) {
        aggregates.extend(read_jsonl::<PerformanceAggregate>(&config_dir.join(format!("performance-aggregate-{day}.jsonl"))).into_iter().filter(|item| item.bucket_start.saturating_add(AGGREGATE_RETENTION_SECS) >= now));
        server_aggregates.extend(read_jsonl::<ServerAggregate>(&config_dir.join(format!("request-aggregate-{day}.jsonl"))).into_iter().filter(|item| item.bucket_start.saturating_add(AGGREGATE_RETENTION_SECS) >= now));
    }
    samples.make_contiguous().sort_by_key(|item| item.timestamp);
    aggregates.make_contiguous().sort_by_key(|item| item.bucket_start);
    requests.make_contiguous().sort_by_key(|item| item.timestamp);
    server_aggregates.make_contiguous().sort_by_key(|item| item.bucket_start);
    let mut settings: NotificationSettings = fs::read_to_string(config_dir.join("notifications.json")).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default();
    let legacy = channels::migrate_legacy(&settings.security_webhook, &settings.offline_webhook, &settings.performance_webhook, || uuid::Uuid::new_v4().simple().to_string());
    if !legacy.is_empty() {
        settings.channels.extend(legacy);
        settings.security_webhook.clear(); settings.offline_webhook.clear(); settings.performance_webhook.clear();
        if let Err(error) = write_notification_settings(config_dir, &settings) { eprintln!("Migration des webhooks impossible : {error}"); }
    }
    let notification_times = fs::read_to_string(config_dir.join("notification-times.json")).ok().and_then(|text| serde_json::from_str::<HashMap<String,u64>>(&text).ok()).unwrap_or_default()
        .into_iter().filter(|(_, timestamp)| timestamp.saturating_add(86_400) >= now).collect();
    let mut data = RuntimeData {
        audit, samples, aggregates, server_aggregates, requests, request_buckets: HashMap::new(), buckets: HashMap::new(), settings,
        incidents: HashMap::new(), notification_times, auth_failures: HashMap::new(), last_maintenance: now,
        started_at: now,
    };
    let recent = data.samples.iter().filter(|sample| sample.timestamp / BUCKET_SECS == now / BUCKET_SECS).cloned().collect::<Vec<_>>();
    for sample in recent { append_sample_to_bucket(&mut data, sample); }
    let recent_requests = data.requests.iter().filter(|item| item.timestamp / BUCKET_SECS == now / BUCKET_SECS).cloned().collect::<Vec<_>>();
    for metric in recent_requests { data.request_buckets.entry((metric.timestamp / BUCKET_SECS * BUCKET_SECS, metric.route.clone())).or_default().push(metric); }
    data
}

fn append_sample_to_bucket(data: &mut RuntimeData, sample: PerformanceSample) {
    let bucket_start = sample.timestamp / BUCKET_SECS * BUCKET_SECS;
    let entry = data.buckets.entry(sample.device_id.clone()).or_insert_with(|| BucketAccumulator {
        bucket_start, device_id: sample.device_id.clone(), host_name: sample.host_name.clone(), cpu: Vec::new(), ram: Vec::new(), disk: Vec::new(), ingest_ms: Vec::new(),
    });
    entry.host_name = sample.host_name; entry.cpu.push(sample.cpu_percent); entry.ram.push(sample.ram_percent); entry.disk.push(sample.disk_percent); entry.ingest_ms.push(sample.ingest_ms);
}

fn write_notification_settings(config_dir: &Path, settings: &NotificationSettings) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(settings).map_err(|_| "error.settingsSave".to_string())?;
    write_private(&config_dir.join("notifications.json"), &bytes).map_err(|_| "error.settingsSave".to_string())
}

fn notify(state: &AdminState, kind: &str, key: &str, message: String, force: bool) {
    let now = now_secs();
    let targets = {
        let Ok(mut data) = state.data.lock() else { return; };
        let targets: Vec<channels::NotificationChannel> = data.settings.channels.iter().filter(|channel| channel.wants(kind)).cloned().collect();
        if targets.is_empty() { return; }
        let last = data.notification_times.get(key).copied().unwrap_or(0);
        if !force && last > 0 && now.saturating_sub(last) < data.settings.cooldown_seconds { return; }
        if !force {
            data.notification_times.insert(key.to_string(), now);
            data.notification_times.retain(|_, timestamp| timestamp.saturating_add(86_400) >= now);
            if let Ok(bytes) = serde_json::to_vec(&data.notification_times) { let _ = fs::write(state.config_dir.join("notification-times.json"), bytes); }
        }
        targets
    };
    let kind = kind.to_owned();
    let config_dir = state.config_dir.clone();
    let data_arc = state.data.clone();
    thread::spawn(move || {
        for channel in targets {
            let result = channels::send(&channel, &kind, &message);
            let Ok(mut data) = data_arc.lock() else { return; };
            // A failure keeps its cause ("notifyError:<code>") so the log explains what went wrong.
            let (event_type, detail) = match &result { Ok(()) => ("notification_sent", "detail.notificationSent".to_string()), Err(error) => ("notification_failed", format!("notifyError:{error}")) };
            push_audit(&config_dir, &mut data, event_type, "", &channel.label(), "", &detail, now_secs());
            if let Err(error) = result { eprintln!("Notification {} : {error}", channel.provider); }
        }
    });
}

fn add_incident_event(state: &AdminState, event_type: &str, incident: &ActiveIncident, timestamp: u64) {
    let Ok(mut data) = state.data.lock() else { return; };
    // Language-neutral details, formatted by the interface in the chosen language.
    let details = format!("metric={};value={};threshold={};unit={}", incident.metric, incident.value, incident.threshold, incident.unit);
    push_audit(&state.config_dir, &mut data, event_type, &incident.device_id, &incident.host_name, "", &details, timestamp);
}

fn update_performance_incident(state: &AdminState, key: String, device_id: &str, host_name: &str, metric: &str, value: f64, threshold: f64, unit: &str, sustain_minutes: u64, timestamp: u64) {
    let (started, resolved, incident) = {
        let Ok(mut data) = state.data.lock() else { return; };
        if value > threshold {
            if let Some(incident) = data.incidents.get_mut(&key) { incident.value = value; incident.threshold = threshold; (false, false, incident.clone()) }
            else {
                let incident = ActiveIncident { key: key.clone(), kind: "performance".into(), device_id: device_id.into(), host_name: host_name.into(), metric: metric.into(), value, threshold, unit: unit.into(), started_at: timestamp };
                data.incidents.insert(key.clone(), incident.clone()); (true, false, incident)
            }
        } else if let Some(mut incident) = data.incidents.remove(&key) {
            incident.value = value; (false, true, incident)
        } else { (false, false, ActiveIncident { key: key.clone(), kind: "performance".into(), device_id: device_id.into(), host_name: host_name.into(), metric: metric.into(), value, threshold, unit: unit.into(), started_at: timestamp }) }
    };
    if started {
        state.with_history(|history| history.open(&key, "performance", device_id, host_name, metric, value, threshold, unit, incident.started_at));
    } else if resolved {
        state.with_history(|history| { history.update_peak(&key, value); history.close(&key, timestamp, "recovered") });
    } else if value > threshold {
        if let Ok(mut history) = state.history.lock() { history.update_peak(&key, value); }
    }
    if started {
        add_incident_event(state, "performance_alert", &incident, timestamp);
        let lang = state.lang(); let label = metric_label(&lang, metric);
        notify(state, "performance", &key, tr(&lang,
            format!("🔴 Veille-Parc · {host_name} — {label} at P95: {value} {unit} (threshold {threshold} {unit}) for {sustain_minutes} min."),
            format!("🔴 Veille-Parc · {host_name} — {label} au P95 : {value} {unit} (seuil {threshold} {unit}) pendant {sustain_minutes} min.")), false);
    } else if resolved {
        add_incident_event(state, "performance_resolved", &incident, timestamp);
        let duration = timestamp.saturating_sub(incident.started_at);
        let lang = state.lang(); let label = metric_label(&lang, metric); let minutes = duration / 60;
        notify(state, "performance", &key, tr(&lang,
            format!("🟢 Veille-Parc · Incident resolved on {host_name} — {label} is back to {value} {unit} after {minutes} min."),
            format!("🟢 Veille-Parc · Incident résolu sur {host_name} — {label} est revenu à {value} {unit} après {minutes} min.")), true);
    }
}

fn evaluate_performance(state: &AdminState, device_id: &str, host_name: &str, timestamp: u64) {
    if state.in_maintenance(device_id, timestamp) { return; }
    let (settings, values) = {
        let Ok(data) = state.data.lock() else { return; };
        let settings = data.settings.clone();
        let start = timestamp.saturating_sub(settings.sustain_minutes * 60);
        let samples = data.samples.iter().filter(|sample| sample.device_id == device_id && sample.timestamp >= start && sample.timestamp <= timestamp).collect::<Vec<_>>();
        let min_count = ((settings.sustain_minutes * 60 / REPORT_INTERVAL_SECS) as usize * 7 / 10).max(1);
        if samples.len() < min_count || samples.last().zip(samples.first()).is_none_or(|(last, first)| !covers_window(first.timestamp, last.timestamp, settings.sustain_minutes * 60)) { return; }
        let cpu = samples.iter().map(|item| item.cpu_percent).collect::<Vec<_>>();
        let ram = samples.iter().map(|item| item.ram_percent).collect::<Vec<_>>();
        let disk = samples.iter().map(|item| item.disk_percent).collect::<Vec<_>>();
        let values = vec![
            ("cpu", quantile(&cpu, 95).unwrap_or(0) as f64, settings.cpu_threshold as f64),
            ("ram", quantile(&ram, 95).unwrap_or(0) as f64, settings.ram_threshold as f64),
            ("disk", quantile(&disk, 95).unwrap_or(0) as f64, settings.disk_threshold as f64),
        ];
        (settings, values)
    };
    for (metric, value, threshold) in values {
        update_performance_incident(state, format!("performance:{device_id}:{metric}"), device_id, host_name, metric, value, threshold, "%", settings.sustain_minutes, timestamp);
    }
}

fn evaluate_receiver_performance(state: &AdminState, timestamp: u64) {
    let (settings, latency_p95, error_rate) = {
        let Ok(data) = state.data.lock() else { return; };
        let settings = data.settings.clone();
        let latency_start = timestamp.saturating_sub(settings.sustain_minutes * 60);
        let latency_requests = data.requests.iter().filter(|item| item.route == "/api/report" && item.timestamp >= latency_start && item.timestamp <= timestamp).collect::<Vec<_>>();
        if latency_requests.len() < 10 || latency_requests.last().zip(latency_requests.first()).is_none_or(|(last, first)| !covers_window(first.timestamp, last.timestamp, settings.sustain_minutes * 60)) { return; }
        let error_start = timestamp.saturating_sub(settings.error_rate_sustain_minutes * 60);
        let error_requests = data.requests.iter().filter(|item| item.route == "/api/report" && item.timestamp >= error_start && item.timestamp <= timestamp).collect::<Vec<_>>();
        let http_errors = error_requests.iter().filter(|item| item.status >= 400).count();
        let error_rate = if error_requests.len() >= 10 && error_requests.last().zip(error_requests.first()).is_some_and(|(last, first)| covers_window(first.timestamp, last.timestamp, settings.error_rate_sustain_minutes * 60)) {
            Some(http_errors as f64 * 100.0 / error_requests.len() as f64)
        } else { None };
        let latency = quantile(&latency_requests.iter().map(|item| item.latency_ms).collect::<Vec<_>>(), 95).unwrap_or(0);
        (settings, latency, error_rate)
    };
    update_performance_incident(state, "performance:receiver:latency".into(), "", "Veille-Parc", "receiverLatency", latency_p95 as f64, settings.api_latency_threshold_ms as f64, "ms", settings.sustain_minutes, timestamp);
    if let Some(error_rate) = error_rate {
        update_performance_incident(state, "performance:receiver:errors".into(), "", "Veille-Parc", "httpErrors", error_rate, settings.error_rate_threshold_percent, "%", settings.error_rate_sustain_minutes, timestamp);
    }
}

fn maintenance(state: &AdminState, now: u64) {
    let audit_retention_days = state.prefs.lock().map(|prefs| prefs.audit_retention_days).unwrap_or(DEFAULT_AUDIT_RETENTION_DAYS);
    let mut disconnected = Vec::new();
    let mut completed_requests = Vec::new();
    if let Ok(mut clients) = state.clients.lock() {
        for (id, client) in clients.iter_mut() {
            if client.online && now.saturating_sub(client.last_seen) > OFFLINE_AFTER_SECS {
                client.online = false;
                state.clients_dirty.store(true, Ordering::SeqCst);
                disconnected.push((id.clone(), client.metrics.host_name.clone(), client.source_ip.clone(), client.last_seen));
            }
        }
    }
    for (id, host, ip, last_seen) in disconnected {
        if state.in_maintenance(&id, now) {
            // Planned maintenance: logged, but no alert, no notification and no incident.
            if let Ok(mut data) = state.data.lock() { push_audit(&state.config_dir, &mut data, "client_disconnected", &id, &host, &ip, "detail.offlineMaintenance", now); }
            continue;
        }
        // The outage starts at the last report, not when the timeout is noticed.
        state.with_history(|history| history.open(&format!("offline:{id}"), "offline", &id, &host, "offline", 0.0, 0.0, "", last_seen));
        if let Ok(mut data) = state.data.lock() { push_audit(&state.config_dir, &mut data, "client_disconnected", &id, &host, &ip, "detail.offlineTimeout", now); }
        let message = tr(&state.lang(), format!("⚠️ Veille-Parc · {host} is offline: no report received for more than 15 seconds."), format!("⚠️ Veille-Parc · {host} est hors ligne : aucun rapport reçu depuis plus de 15 secondes."));
        notify(state, "offline", &format!("offline:{id}"), message, false);
    }

    let expired = state.maintenance.lock().map(|mut windows| {
        let expired = maintenance::take_expired(&mut windows, now);
        if !expired.is_empty() { let _ = maintenance::save(&state.config_dir, &windows, |path, bytes| write_private(path, bytes)); }
        expired
    }).unwrap_or_default();
    for (id, window) in expired { maintenance_ended(state, "", &id, &window.host_name, "detail.maintenanceExpired", now); }

    let mut completed = Vec::new();
    if let Ok(mut data) = state.data.lock() {
        let due = data.buckets.iter().filter(|(_, bucket)| bucket.bucket_start + BUCKET_SECS <= now).map(|(key, _)| key.clone()).collect::<Vec<_>>();
        for key in due { if let Some(bucket) = data.buckets.remove(&key) { completed.push(bucket); } }
        let due_requests = data.request_buckets.keys().filter(|(start, _)| *start + BUCKET_SECS <= now).cloned().collect::<Vec<_>>();
        for key in due_requests { if let Some(requests) = data.request_buckets.remove(&key) { completed_requests.push((key.0, key.1, requests)); } }
        data.samples.retain(|sample| sample.timestamp.saturating_add(RAW_RETENTION_SECS) >= now);
        data.aggregates.retain(|item| item.bucket_start.saturating_add(AGGREGATE_RETENTION_SECS) >= now);
        data.requests.retain(|item| item.timestamp.saturating_add(RAW_RETENTION_SECS) >= now);
        data.server_aggregates.retain(|item| item.bucket_start.saturating_add(AGGREGATE_RETENTION_SECS) >= now);
        data.audit.retain(|event| event.timestamp.saturating_add(audit_retention_days * DAY_SECS) >= now);
        data.auth_failures.retain(|_, (window_start, _)| now.saturating_sub(*window_start) <= 60);
        data.last_maintenance = now;
    }
    if let Ok(mut data) = state.data.lock() {
        for bucket in completed { finalize_bucket(&state.config_dir, &mut data, bucket); }
        for (start, route, requests) in completed_requests { finalize_server_bucket(&state.config_dir, &mut data, start, route, requests); }
    }
    if let Ok(entries) = fs::read_dir(&state.config_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let keep_days = if name.starts_with("performance-aggregate-") || name.starts_with("request-aggregate-") { 31 }
                else if name.starts_with("performance-") || name.starts_with("request-performance-") { 2 }
                else if name.starts_with("audit-") { audit_retention_days + 1 }
                else { continue; };
            let day = name.strip_suffix(".jsonl").and_then(|stem| stem.rsplit('-').next()).and_then(|value| value.parse::<u64>().ok());
            if let Some(day) = day {
                if day.saturating_add(keep_days) < utc_day(now) { let _ = fs::remove_file(entry.path()); }
            }
        }
    }
}

// Les commandes synchrones s'exécutent sur le thread principal et figent la fenêtre :
// la collecte système et les webhooks passent donc sur un thread bloquant dédié.
#[tauri::command]
async fn get_local_metrics(state: tauri::State<'_, AdminState>) -> Result<LocalMetrics, String> {
    require_auth(&state)?;
    tauri::async_runtime::spawn_blocking(collect_metrics).await.map_err(|_| "error.metricsUnavailable".to_string())
}

#[tauri::command]
fn get_clients(state: tauri::State<'_, AdminState>) -> Result<Vec<ClientSnapshot>, String> {
    require_auth(&state)?;
    Ok(client_snapshots(&state))
}

fn client_snapshots(state: &AdminState) -> Vec<ClientSnapshot> {
    let mut list: Vec<ClientSnapshot> = state.clients.lock().map(|clients| clients.iter().map(|(id, client)| ClientSnapshot {
        device_id: id.clone(), metrics: client.metrics.clone(), last_seen: client.last_seen, online: client.online, source_ip: client.source_ip.clone(), secure: client.secure,
    }).collect()).unwrap_or_default();
    // Ordre stable (l'ordre d'un HashMap change au gré des insertions et faisait sauter les cartes).
    list.sort_by(|a, b| a.metrics.host_name.to_lowercase().cmp(&b.metrics.host_name.to_lowercase()).then_with(|| a.device_id.cmp(&b.device_id)));
    list
}

// ---------- Inventory and incident history ----------

#[tauri::command]
fn get_device_profiles(state: tauri::State<'_, AdminState>) -> Result<inventory::Profiles, String> {
    require_auth(&state)?;
    Ok(state.profiles.lock().map(|profiles| profiles.clone()).unwrap_or_default())
}

#[tauri::command]
fn save_device_profile(state: tauri::State<'_, AdminState>, device_id: String, host_name: String, profile: inventory::DeviceProfile) -> Result<inventory::DeviceProfile, String> {
    require_role(&state, Role::Technician)?;
    if device_id.trim().is_empty() || device_id.len() > 128 { return Err("error.clientGone".into()); }
    let profile = inventory::validate(profile)?;
    {
        let mut profiles = state.profiles.lock().map_err(|_| "error.settingsSave".to_string())?;
        if profile == inventory::DeviceProfile::default() { profiles.remove(&device_id); } else { profiles.insert(device_id.clone(), profile.clone()); }
        inventory::save(&state.config_dir, &profiles, |path, bytes| write_private(path, bytes))?;
    }
    let host: String = host_name.chars().take(100).collect();
    let user = admin_name(&state);
    if let Ok(mut data) = state.data.lock() { push_audit_by(&state.config_dir, &mut data, &user, "inventory_updated", &device_id, &host, "", "detail.inventoryUpdated", now_secs()); }
    Ok(profile)
}

/// Incidents of the last `days` days (1–366), still-open ones included, newest first.
#[tauri::command]
fn get_kpis(state: tauri::State<'_, AdminState>, days: Option<u64>) -> Result<kpi::Kpis, String> {
    require_auth(&state)?;
    Ok(kpis_for(&state, days.unwrap_or(30).clamp(1, 180), now_secs()))
}

/// Indicators over the last `days` days for the devices the console knows now, by location.
fn kpis_for(state: &AdminState, days: u64, now: u64) -> kpi::Kpis {
    let profiles = state.profiles.lock().map(|profiles| profiles.clone()).unwrap_or_default();
    let devices: HashMap<String, String> = state.clients.lock().map(|clients| clients.keys()
        .map(|id| (id.clone(), profiles.get(id).map(|profile| profile.group.trim().to_owned()).unwrap_or_else(|| kpi::NO_LOCATION.to_owned())))
        .collect()).unwrap_or_default();
    let targets = state.sla.lock().map(|targets| targets.clone()).unwrap_or_default();
    let tickets = state.tickets.lock().map(|tickets| tickets.list.clone()).unwrap_or_default();
    let history = state.history.lock();
    let records = history.as_ref().map(|history| history.records.as_slice()).unwrap_or(&[]);
    kpi::compute(records, &tickets, &devices, &targets, days * 86_400, now)
}

#[tauri::command]
fn get_sla(state: tauri::State<'_, AdminState>) -> Result<kpi::SlaTargets, String> {
    require_auth(&state)?;
    Ok(state.sla.lock().map(|targets| targets.clone()).unwrap_or_default())
}

/// Sets the targets of a location, or removes them with `target: None`.
#[tauri::command]
fn save_sla_target(state: tauri::State<'_, AdminState>, location: String, target: Option<kpi::SlaTarget>) -> Result<(), String> {
    require_role(&state, Role::Admin)?;
    let location = location.trim().to_owned();
    if location.chars().count() > 60 || location.chars().any(char::is_control) { return Err("error.inventoryInvalid".into()); }
    if let Some(target) = &target { kpi::validate(target)?; }
    {
        let mut targets = state.sla.lock().map_err(|_| "error.settingsSave".to_string())?;
        match &target { Some(target) => { targets.insert(location.clone(), target.clone()); } None => { targets.remove(&location); } }
        kpi::save_sla(&state.config_dir, &targets, |path, bytes| write_private(path, bytes))?;
    }
    let username = admin_name(&state);
    let name = if location.is_empty() { "—".to_string() } else { location };
    let details = match target {
        Some(target) => format!("detail.slaSet|{name} · {} % · {} h", target.availability, target.restore_hours),
        None => format!("detail.slaRemoved|{name}"),
    };
    audit(&state, "sla_changed", &username, &details);
    Ok(())
}

#[tauri::command]
fn get_incident_history(state: tauri::State<'_, AdminState>, days: Option<u64>) -> Result<Vec<history::IncidentRecord>, String> {
    require_auth(&state)?;
    let days = days.unwrap_or(30).clamp(1, 366);
    Ok(state.history.lock().map(|history| history.recent(now_secs(), days * 86_400)).unwrap_or_default())
}

// ---------- Planned maintenance ----------

/// Starts maintenance on a device: open incidents of the device are closed ("maintenance")
/// and no new outage or performance alert is raised until the window ends.
fn start_maintenance_for(state: &AdminState, device_id: &str, host_name: &str, minutes: u64, reason: &str, now: u64) -> Result<maintenance::Window, String> {
    if device_id.trim().is_empty() || device_id.len() > 128 { return Err("error.clientGone".into()); }
    let user = admin_name(state);
    let window = maintenance::new_window(host_name, minutes, reason, &user, now)?;
    {
        let mut windows = state.maintenance.lock().map_err(|_| "error.settingsSave".to_string())?;
        windows.insert(device_id.to_owned(), window.clone());
        maintenance::save(&state.config_dir, &windows, |path, bytes| write_private(path, bytes))?;
    }
    state.with_history(|history| history.close_device(device_id, now, "maintenance"));
    if let Ok(mut data) = state.data.lock() {
        data.incidents.retain(|_, incident| incident.device_id != device_id);
        let detail = if minutes == 0 { "detail.maintenanceOpenEnded".to_string() } else { format!("detail.maintenanceMinutes|{minutes}") };
        push_audit_by(&state.config_dir, &mut data, &user, "maintenance_started", device_id, &window.host_name, "", &detail, now);
    }
    Ok(window)
}

/// After maintenance, a device that is still offline is an outage again, starting now.
/// `user` is empty when the planned end time is reached.
fn maintenance_ended(state: &AdminState, user: &str, device_id: &str, host_name: &str, detail: &str, now: u64) {
    if let Ok(mut data) = state.data.lock() { push_audit_by(&state.config_dir, &mut data, user, "maintenance_ended", device_id, host_name, "", detail, now); }
    let offline = state.clients.lock().ok().and_then(|clients| clients.get(device_id).map(|client| (!client.online, client.metrics.host_name.clone())));
    if let Some((true, host)) = offline {
        state.with_history(|history| history.open(&format!("offline:{device_id}"), "offline", device_id, &host, "offline", 0.0, 0.0, "", now));
        let message = tr(&state.lang(), format!("⚠️ Veille-Parc · {host} is still offline after its maintenance."), format!("⚠️ Veille-Parc · {host} est toujours hors ligne après sa maintenance."));
        notify(state, "offline", &format!("offline:{device_id}"), message, false);
    }
}

fn end_maintenance_for(state: &AdminState, device_id: &str, now: u64) -> Result<(), String> {
    let window = {
        let mut windows = state.maintenance.lock().map_err(|_| "error.settingsSave".to_string())?;
        let window = windows.remove(device_id).ok_or_else(|| "error.maintenanceNone".to_string())?;
        maintenance::save(&state.config_dir, &windows, |path, bytes| write_private(path, bytes))?;
        window
    };
    maintenance_ended(state, &admin_name(state), device_id, &window.host_name, "detail.maintenanceEndedByAdmin", now);
    Ok(())
}

#[tauri::command]
fn get_maintenance(state: tauri::State<'_, AdminState>) -> Result<maintenance::Windows, String> {
    require_auth(&state)?;
    let now = now_secs();
    Ok(state.maintenance.lock().map(|windows| windows.iter().filter(|(_, window)| window.active(now)).map(|(id, window)| (id.clone(), window.clone())).collect()).unwrap_or_default())
}

/// `minutes` = 0: until the administrator ends it.
#[tauri::command]
fn start_maintenance(state: tauri::State<'_, AdminState>, device_id: String, host_name: String, minutes: u64, reason: String) -> Result<maintenance::Window, String> {
    require_role(&state, Role::Technician)?;
    start_maintenance_for(&state, &device_id, &host_name, minutes, &reason, now_secs())
}

#[tauri::command]
fn end_maintenance(state: tauri::State<'_, AdminState>, device_id: String) -> Result<(), String> {
    require_role(&state, Role::Technician)?;
    end_maintenance_for(&state, &device_id, now_secs())
}

// ---------- Intervention tickets ----------

fn save_tickets(state: &AdminState, tickets: &tickets::Tickets) -> Result<(), String> {
    tickets.save(&state.config_dir, |path, bytes| write_private(path, bytes))
}

fn ticket_audit(state: &AdminState, event_type: &str, ticket: &tickets::Ticket) {
    let user = admin_name(state);
    if let Ok(mut data) = state.data.lock() {
        push_audit_by(&state.config_dir, &mut data, &user, event_type, &ticket.device_id, &ticket.host_name, "", &format!("detail.ticket|{}", ticket.id), now_secs());
    }
}

/// Opens a ticket. With an alert key, the ticket is linked to that incident of the history.
fn create_ticket_for(state: &AdminState, device_id: &str, host_name: &str, problem: &str, action: &str, incident_key: &str, now: u64) -> Result<tickets::Ticket, String> {
    let incident_id = if incident_key.is_empty() { String::new() } else { state.history.lock().ok().and_then(|history| history.latest_id(incident_key)).unwrap_or_default() };
    let ticket = {
        let mut list = state.tickets.lock().map_err(|_| "error.settingsSave".to_string())?;
        let ticket = list.create(device_id, host_name, problem, action, incident_key, &incident_id, &admin_name(state), now)?;
        save_tickets(state, &list)?;
        ticket
    };
    ticket_audit(state, "ticket_opened", &ticket);
    Ok(ticket)
}

/// Newest first.
#[tauri::command]
fn get_tickets(state: tauri::State<'_, AdminState>) -> Result<Vec<tickets::Ticket>, String> {
    require_auth(&state)?;
    Ok(state.tickets.lock().map(|list| list.list.iter().rev().cloned().collect()).unwrap_or_default())
}

#[tauri::command]
fn create_ticket(state: tauri::State<'_, AdminState>, device_id: String, host_name: String, problem: String, action: String, incident_key: Option<String>) -> Result<tickets::Ticket, String> {
    require_role(&state, Role::Technician)?;
    create_ticket_for(&state, &device_id, &host_name, &problem, &action, incident_key.as_deref().unwrap_or(""), now_secs())
}

#[tauri::command]
fn update_ticket(state: tauri::State<'_, AdminState>, id: u64, problem: String, action: String) -> Result<tickets::Ticket, String> {
    require_role(&state, Role::Technician)?;
    let mut list = state.tickets.lock().map_err(|_| "error.settingsSave".to_string())?;
    let ticket = list.update(id, &problem, &action, now_secs())?;
    save_tickets(&state, &list)?;
    Ok(ticket)
}

#[tauri::command]
fn close_ticket(state: tauri::State<'_, AdminState>, id: u64, action: String) -> Result<tickets::Ticket, String> {
    require_role(&state, Role::Technician)?;
    let ticket = {
        let mut list = state.tickets.lock().map_err(|_| "error.settingsSave".to_string())?;
        let ticket = list.close(id, &action, &admin_name(&state), now_secs())?;
        save_tickets(&state, &list)?;
        ticket
    };
    ticket_audit(&state, "ticket_closed", &ticket);
    Ok(ticket)
}

#[tauri::command]
fn reopen_ticket(state: tauri::State<'_, AdminState>, id: u64) -> Result<tickets::Ticket, String> {
    require_role(&state, Role::Technician)?;
    let ticket = {
        let mut list = state.tickets.lock().map_err(|_| "error.settingsSave".to_string())?;
        let ticket = list.reopen(id, now_secs())?;
        save_tickets(&state, &list)?;
        ticket
    };
    ticket_audit(&state, "ticket_reopened", &ticket);
    Ok(ticket)
}

// ---------- CSV export ----------

const MAX_EXPORT_BYTES: usize = 64 * 1024 * 1024;

/// Export names come from the interface: letters, digits, dot, dash and underscore, ending in ".csv".
fn valid_file_name(name: &str, extension: &str) -> bool {
    let stem = name.strip_suffix(extension).and_then(|rest| rest.strip_suffix('.')).unwrap_or("");
    !stem.is_empty() && stem.len() <= 80 && !stem.starts_with('.') && stem.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn valid_export_name(name: &str) -> bool { valid_file_name(name, "csv") }

/// Writes the file in `dir` without replacing an existing one: "name (2).ext", "name (3).ext"…
fn write_new_file(dir: &Path, name: &str, extension: &str, parts: &[&[u8]]) -> Result<PathBuf, String> {
    if !valid_file_name(name, extension) { return Err("error.exportName".into()); }
    fs::create_dir_all(dir).map_err(|_| "error.exportWrite".to_string())?;
    let stem = &name[..name.len() - extension.len() - 1];
    for attempt in 1..1000 {
        let path = if attempt == 1 { dir.join(name) } else { dir.join(format!("{stem} ({attempt}).{extension}")) };
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                parts.iter().try_for_each(|part| file.write_all(part)).map_err(|_| "error.exportWrite".to_string())?;
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("error.exportWrite".into()),
        }
    }
    Err("error.exportWrite".into())
}

fn write_export(dir: &Path, name: &str, content: &str) -> Result<PathBuf, String> {
    if !valid_export_name(name) { return Err("error.exportName".into()); }
    if content.len() > MAX_EXPORT_BYTES { return Err("error.exportTooLarge".into()); }
    // UTF-8 byte order mark: spreadsheet programs then read accents correctly.
    write_new_file(dir, name, "csv", &[b"\xEF\xBB\xBF", content.as_bytes()])
}

/// Saves a CSV built by the interface in the Downloads folder and returns its full path.
#[tauri::command]
fn save_export(app: tauri::AppHandle, state: tauri::State<'_, AdminState>, file_name: String, content: String) -> Result<String, String> {
    require_auth(&state)?;
    let dir = app.path().download_dir().or_else(|_| app.path().home_dir()).map_err(|_| "error.exportWrite".to_string())?;
    let path = write_export(&dir, &file_name, &content)?;
    let shown = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let user = admin_name(&state);
    if let Ok(mut data) = state.data.lock() { push_audit_by(&state.config_dir, &mut data, &user, "export_saved", "", "", "", &format!("detail.export|{shown}"), now_secs()); }
    Ok(path.to_string_lossy().into_owned())
}

/// 15-minute aggregates of the last `days` days (1–30), oldest first, for the CSV export.
#[tauri::command]
fn get_metric_aggregates(state: tauri::State<'_, AdminState>, days: Option<u64>) -> Result<Vec<PerformanceAggregate>, String> {
    require_auth(&state)?;
    let since = now_secs().saturating_sub(days.unwrap_or(7).clamp(1, 30) * 86_400);
    Ok(state.data.lock().map(|data| data.aggregates.iter().filter(|item| item.bucket_start >= since).cloned().collect()).unwrap_or_default())
}

/// Newest known client version by kind, to flag outdated agents.
#[tauri::command]
fn get_agent_baseline(state: tauri::State<'_, AdminState>) -> Result<HashMap<String, String>, String> {
    require_auth(&state)?;
    Ok(agent_baseline())
}

#[tauri::command]
fn get_mobile_access(state: tauri::State<'_, AdminState>) -> Result<MobileAccessInfo, String> {
    require_role(&state, Role::Admin)?;
    let access = state.mobile.lock().map_err(|_| "error.settingsSave".to_string())?;
    let fingerprint = state.mobile_tls.lock().ok().and_then(|tls| tls.clone());
    let now = now_secs();
    let mut phones: Vec<PhoneInfo> = access.phones.iter().map(|phone| PhoneInfo {
        id: phone.id.clone(), name: phone.name.clone(), shared: phone.name == phones::SHARED_CODE_NAME, created_at: phone.created_at, created_by: phone.created_by.clone(),
        expires_at: phone.expires_at, expired: phone.expired(now), last_used: phone.last_used, last_ip: phone.last_ip.clone(),
    }).collect();
    phones.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(MobileAccessInfo {
        enabled: access.enabled, port: RECEIVER_PORT,
        tls_port: fingerprint.as_ref().map(|_| MOBILE_TLS_PORT), fingerprint, allow_remote: access.allow_remote, phones,
    })
}

/// Lets phones outside the local network use the HTTPS endpoint. Off by default.
#[tauri::command]
fn set_mobile_remote(state: tauri::State<'_, AdminState>, allowed: bool) -> Result<(), String> {
    require_role(&state, Role::Admin)?;
    {
        let mut access = state.mobile.lock().map_err(|_| "error.settingsSave".to_string())?;
        if access.allow_remote == allowed { return Ok(()); }
        access.allow_remote = allowed;
        save_mobile_access(&state.config_dir, &access)?;
    }
    let username = admin_name(&state);
    audit(&state, if allowed { "mobile_remote_enabled" } else { "mobile_remote_disabled" }, &username, if allowed { "detail.mobileRemoteOn" } else { "detail.mobileRemoteOff" });
    Ok(())
}

#[tauri::command]
fn set_mobile_access(state: tauri::State<'_, AdminState>, enabled: bool) -> Result<(), String> {
    require_role(&state, Role::Admin)?;
    {
        let mut access = state.mobile.lock().map_err(|_| "error.settingsSave".to_string())?;
        if access.enabled == enabled { return Ok(()); }
        access.enabled = enabled;
        save_mobile_access(&state.config_dir, &access)?;
    }
    let username = admin_name(&state);
    audit(&state, if enabled { "mobile_access_enabled" } else { "mobile_access_disabled" }, &username, if enabled { "detail.mobileEnabled" } else { "detail.mobileDisabled" });
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PhonePairing { id: String, name: String, code: String, link: String, qr_svg: String }

/// Adds a phone with its own code, valid for `days` days (0: no expiry). The code is shown once,
/// as text and as a QR code of the pairing link for `host` (an address of this computer).
#[tauri::command]
fn add_phone(state: tauri::State<'_, AdminState>, name: String, days: u64, host: String) -> Result<PhonePairing, String> {
    let admin = require_role(&state, Role::Admin)?;
    let name = phones::validate_name(&name)?;
    if days > 730 { return Err("error.phoneExpiry".into()); }
    let host: std::net::IpAddr = host.trim().parse().map_err(|_| "error.phoneHost".to_string())?;
    let code = phones::new_code()?;
    let now = now_secs();
    let id = uuid::Uuid::new_v4().simple().to_string();
    {
        let mut access = state.mobile.lock().map_err(|_| "error.settingsSave".to_string())?;
        if access.phones.len() >= phones::MAX_PHONES { return Err(format!("error.tooManyPhones|{}", phones::MAX_PHONES)); }
        if access.phones.iter().any(|phone| phone.name.eq_ignore_ascii_case(&name)) { return Err("error.phoneExists".into()); }
        access.phones.push(phones::Phone {
            id: id.clone(), name: name.clone(), token_hash: phones::hash(&code), created_at: now, created_by: admin.clone(),
            expires_at: if days == 0 { 0 } else { now + days * DAY_SECS }, last_used: 0, last_ip: String::new(),
        });
        save_mobile_access(&state.config_dir, &access)?;
    }
    let fingerprint = state.mobile_tls.lock().ok().and_then(|tls| tls.clone());
    let link = phones::pairing_link(&host.to_string(), RECEIVER_PORT, fingerprint.as_ref().map(|_| MOBILE_TLS_PORT), fingerprint.as_deref(), &code, &name);
    let qr_svg = totp::qr_svg(&link)?;
    let detail = if days == 0 { format!("detail.phoneAdded|{name}") } else { format!("detail.phoneAddedFor|{name} · {days}") };
    audit(&state, "phone_added", &admin, &detail);
    Ok(PhonePairing { id, name, code, link, qr_svg })
}

/// Revokes one phone: its code stops working at once, the other phones are not affected.
#[tauri::command]
fn revoke_phone(state: tauri::State<'_, AdminState>, id: String) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    let removed = {
        let mut access = state.mobile.lock().map_err(|_| "error.settingsSave".to_string())?;
        let index = access.phones.iter().position(|phone| phone.id == id).ok_or_else(|| "error.phoneUnknown".to_string())?;
        let removed = access.phones.remove(index);
        save_mobile_access(&state.config_dir, &access)?;
        removed
    };
    let name = if removed.name == phones::SHARED_CODE_NAME { "detail.phoneShared".to_string() } else { format!("detail.phone|{}", removed.name) };
    audit(&state, "phone_revoked", &admin, &name);
    Ok(())
}

fn admin_name(state: &AdminState) -> String {
    state.auth.lock().ok().and_then(|auth| auth.session.as_ref().map(|session| session.username.clone())).unwrap_or_default()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HistoryPoint { timestamp: u64, cpu_percent: u8, ram_percent: u8 }

/// Historique CPU/RAM récent d'un poste pour le mini-graphique, sous-échantillonné à HISTORY_MAX_POINTS.
fn device_history(data: &RuntimeData, device_id: &str, since: u64) -> Vec<HistoryPoint> {
    let points: Vec<&PerformanceSample> = data.samples.iter().filter(|sample| sample.device_id == device_id && sample.timestamp >= since).collect();
    let step = points.len().div_ceil(HISTORY_MAX_POINTS).max(1);
    points.chunks(step).map(|chunk| HistoryPoint {
        timestamp: chunk[chunk.len() - 1].timestamp,
        cpu_percent: chunk.iter().map(|item| item.cpu_percent).max().unwrap_or(0),
        ram_percent: chunk.iter().map(|item| item.ram_percent).max().unwrap_or(0),
    }).collect()
}

#[tauri::command]
fn get_device_history(state: tauri::State<'_, AdminState>, device_id: String, minutes: Option<u64>) -> Result<Vec<HistoryPoint>, String> {
    require_auth(&state)?;
    Ok({
    let since = now_secs().saturating_sub(minutes.unwrap_or(30).clamp(1, 24 * 60) * 60);
    state.data.lock().map(|data| device_history(&data, &device_id, since)).unwrap_or_default()
    })
}

#[tauri::command]
fn forget_client(state: tauri::State<'_, AdminState>, device_id: String) -> Result<(), String> {
    let username = require_role(&state, Role::Admin)?;
    let removed = state.clients.lock().map_err(|_| "error.clientGone".to_string())?.remove(&device_id);
    let Some(client) = removed else { return Err("error.clientGone".into()); };
    state.clients_dirty.store(true, Ordering::SeqCst);
    save_clients_if_dirty(&state);
    let now = now_secs();
    state.with_history(|history| history.close_device(&device_id, now, "forgotten"));
    if let Ok(mut windows) = state.maintenance.lock() {
        if windows.remove(&device_id).is_some() { let _ = maintenance::save(&state.config_dir, &windows, |path, bytes| write_private(path, bytes)); }
    }
    if let Ok(mut data) = state.data.lock() {
        data.incidents.retain(|_, incident| incident.device_id != device_id);
        data.buckets.remove(&device_id);
        push_audit_by(&state.config_dir, &mut data, &username, "client_forgotten", &device_id, &client.metrics.host_name, &client.source_ip, "detail.forgotten", now_secs());
    }
    Ok(())
}

#[tauri::command]
fn get_pairing_token(state: tauri::State<'_, AdminState>) -> Result<String, String> {
    require_role(&state, Role::Technician)?;
    Ok(state.token.clone())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReportSecurity {
    /// HTTPS port, once the endpoint is listening.
    tls_port: Option<u16>,
    fingerprint: Option<String>,
    /// First 8 bytes of the fingerprint, typed into a client to pin the certificate.
    check_code: Option<String>,
    require_https: bool,
    /// Paired computers whose last report came over plain HTTP.
    plain_http_clients: usize,
}

/// First 16 hex digits of a certificate fingerprint, in groups of four: "3A9F C271 0B5E D418".
fn check_code(fingerprint: &str) -> String {
    let hex: String = fingerprint.chars().filter(char::is_ascii_hexdigit).take(16).collect();
    hex.as_bytes().chunks(4).map(|chunk| String::from_utf8_lossy(chunk).into_owned()).collect::<Vec<_>>().join(" ")
}

/// What a computer needs to send its reports over HTTPS.
#[tauri::command]
fn get_report_security(state: tauri::State<'_, AdminState>) -> Result<ReportSecurity, String> {
    require_role(&state, Role::Technician)?;
    let fingerprint = state.mobile_tls.lock().ok().and_then(|tls| tls.clone());
    let plain_http_clients = state.clients.lock().map(|clients| clients.values().filter(|client| !client.secure).count()).unwrap_or(0);
    Ok(ReportSecurity {
        tls_port: fingerprint.as_ref().map(|_| MOBILE_TLS_PORT), check_code: fingerprint.as_deref().map(check_code), fingerprint,
        require_https: https_reports_required(&state), plain_http_clients,
    })
}

// ---------- Admin account and preferences ----------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthStatus {
    account_exists: bool, authenticated: bool, username: Option<String>, language: String, auto_lock_minutes: u64, lockout_seconds: u64,
    /// The signed-in user has two-factor authentication.
    two_factor: bool,
    /// Unused recovery codes; only given to a signed-in user.
    recovery_codes_left: usize,
    theme: String,
    accent: String,
    /// "viewer", "technician" or "admin" once signed in.
    role: Option<String>,
    /// What the user must do before anything else: "auth.mustChangePassword" or "auth.twoFactorRequired".
    pending: Option<String>,
    min_password_length: usize,
    require_two_factor: bool,
}

fn audit(state: &AdminState, event_type: &str, username: &str, details: &str) {
    if let Ok(mut data) = state.data.lock() { push_audit_by(&state.config_dir, &mut data, username, event_type, "", "", "", details, now_secs()); }
}

/// Saves the accounts after a change; nothing is kept in memory if the file cannot be written.
fn with_accounts<T>(state: &AdminState, change: impl FnOnce(&mut account::Accounts) -> Result<T, String>) -> Result<T, String> {
    let mut accounts = state.accounts.lock().map_err(|_| "error.accountSave".to_string())?;
    let mut copy = accounts.clone();
    let result = change(&mut copy)?;
    copy.save(&state.config_dir, write_private)?;
    *accounts = copy;
    Ok(result)
}

/// Available before sign-in: tells the interface which screen to show and in which language.
#[tauri::command]
fn get_auth_status(state: tauri::State<'_, AdminState>) -> AuthStatus {
    let session = check_session(&state).ok();
    let prefs = state.prefs.lock().map(|prefs| prefs.clone()).unwrap_or_default();
    let lockout_seconds = state.auth.lock().map(|auth| auth.lockout_remaining(now_secs())).unwrap_or(0);
    let accounts = state.accounts.lock().map(|accounts| accounts.clone()).unwrap_or_default();
    let user = session.as_ref().and_then(|(username, _)| accounts.find(username));
    let totp = user.and_then(|user| user.totp.as_ref());
    AuthStatus {
        account_exists: !accounts.users.is_empty(), authenticated: user.is_some(), username: user.map(|user| user.username.clone()),
        language: prefs.language, auto_lock_minutes: prefs.auto_lock_minutes, lockout_seconds,
        two_factor: totp.is_some(), recovery_codes_left: totp.map(|totp| totp.recovery_hashes.len()).unwrap_or(0),
        theme: prefs.theme, accent: prefs.accent,
        role: user.map(|user| user.role.name().to_owned()),
        pending: user.and_then(|user| account::pending_step(user, &accounts.policy)).map(str::to_owned),
        min_password_length: accounts.policy.min_password_length, require_two_factor: accounts.policy.require_two_factor,
    }
}

/// First start: the first account is an administrator.
#[tauri::command]
async fn create_admin_account(state: tauri::State<'_, AdminState>, username: String, password: String) -> Result<(), String> {
    let username = username.trim().to_owned();
    account::validate_username(&username)?;
    let policy = state.accounts.lock().map(|accounts| accounts.policy.clone()).unwrap_or_default();
    account::validate_password(&password, &policy, &username)?;
    if state.accounts.lock().map(|accounts| !accounts.users.is_empty()).unwrap_or(true) { return Err("error.accountExists".into()); }
    let hash = tauri::async_runtime::spawn_blocking(move || account::hash_password(&password)).await.map_err(|_| "error.accountSave".to_string())??;
    with_accounts(&state, |accounts| {
        if !accounts.users.is_empty() { return Err("error.accountExists".into()); }
        accounts.users.push(account::UserAccount::new(&username, hash, Role::Admin, now_secs()));
        Ok(())
    })?;
    state.auth.lock().map_err(|_| "error.accountSave".to_string())?.record_success(&username, now_secs());
    audit(&state, "admin_account_created", &username, "detail.accountCreated");
    Ok(())
}

#[tauri::command]
async fn login(state: tauri::State<'_, AdminState>, username: String, password: String, code: Option<String>) -> Result<(), String> {
    let now = now_secs();
    let remaining = state.auth.lock().map(|auth| auth.lockout_remaining(now)).unwrap_or(0);
    if remaining > 0 { return Err(format!("error.lockedOut|{remaining}")); }
    let username = username.trim().chars().take(32).collect::<String>();
    let user = state.accounts.lock().ok().and_then(|accounts| accounts.find(&username).cloned());
    if state.accounts.lock().is_ok_and(|accounts| accounts.users.is_empty()) { return Err("error.noAccount".into()); }
    if let Some(locked) = user.as_ref().map(|user| user.locked_for(now)).filter(|locked| *locked > 0) {
        audit(&state, "admin_login_failed", &username, "detail.accountLockedTry");
        return Err(format!("error.accountLocked|{}", locked.div_ceil(60)));
    }
    // The password is always checked, even for an unknown name, so timing reveals nothing.
    let hash = user.as_ref().map(|user| user.password_hash.clone()).unwrap_or_else(|| account::dummy_hash().to_owned());
    let password_ok = tauri::async_runtime::spawn_blocking(move || account::verify_password(&password, &hash)).await.unwrap_or(false);
    let code = code.unwrap_or_default();
    let mut outcome: Result<bool, &str> = Err("error.invalidCredentials");
    if let Some(user) = user.as_ref().filter(|_| password_ok) {
        if user.disabled { outcome = Err("error.accountDisabled"); }
        else if user.totp.is_none() { outcome = Ok(false); }
        // Asked once the password is right; a missing code is not a failed attempt.
        else if code.trim().is_empty() { return Err("error.totpRequired".into()); }
        else { outcome = Err("error.invalidCredentialsCode"); }
    }
    let name = user.as_ref().map(|user| user.username.clone()).unwrap_or(username);
    let checked = with_accounts(&state, |accounts| {
        let Some(record) = accounts.find_mut(&name) else { return Ok((outcome, false)); };
        if outcome == Err("error.invalidCredentialsCode") {
            if let Some(recovery) = record.totp.as_mut().and_then(|config| totp::check(config, &code, now_secs())) { outcome = Ok(recovery); }
        }
        let was_locked = record.locked_for(now) > 0;
        match outcome { Ok(_) => record.record_login(now), Err(_) => record.record_failure(now) }
        Ok((outcome, !was_locked && record.locked_for(now) > 0))
    });
    let (outcome, just_locked) = checked.unwrap_or((outcome, false));
    let mut auth = state.auth.lock().map_err(|_| "error.loginFailed".to_string())?;
    match outcome {
        Ok(recovery_used) => {
            auth.record_success(&name, now_secs());
            drop(auth);
            audit(&state, "admin_login", &name, "detail.adminLogin");
            if recovery_used {
                let left = state.accounts.lock().ok().and_then(|accounts| accounts.find(&name).and_then(|user| user.totp.as_ref().map(|totp| totp.recovery_hashes.len()))).unwrap_or(0);
                audit(&state, "admin_recovery_code_used", &name, &format!("detail.recoveryLeft|{left}"));
            }
            Ok(())
        }
        Err(error) => {
            auth.record_failure(now_secs());
            let remaining = auth.lockout_remaining(now_secs());
            drop(auth);
            audit(&state, "admin_login_failed", &name, "detail.adminLoginFailed");
            if just_locked { audit(&state, "account_locked", &name, "detail.accountLocked"); }
            Err(if remaining > 0 { format!("error.lockedOut|{remaining}") } else { error.into() })
        }
    }
}

#[tauri::command]
fn logout(state: tauri::State<'_, AdminState>) {
    let session = state.auth.lock().ok().and_then(|mut auth| { auth.pending_totp = None; auth.session.take() });
    if let Some(session) = session { audit(&state, "admin_logout", &session.username, "detail.adminLogout"); }
}

/// Called by the interface on keyboard/mouse activity (throttled) to postpone auto-lock.
#[tauri::command]
fn touch_session(state: tauri::State<'_, AdminState>) -> Result<(), String> {
    check_session(&state)?;
    if let Ok(mut auth) = state.auth.lock() { if let Some(session) = auth.session.as_mut() { session.last_activity = now_secs(); } }
    Ok(())
}

fn current_user(state: &AdminState, username: &str) -> Result<account::UserAccount, String> {
    state.accounts.lock().ok().and_then(|accounts| accounts.find(username).cloned()).ok_or_else(|| "error.noAccount".to_string())
}

/// Also allowed while a new password is required: that is how the user gets past it.
#[tauri::command]
async fn change_password(state: tauri::State<'_, AdminState>, current_password: String, new_password: String) -> Result<(), String> {
    let (username, _) = check_session(&state)?;
    let policy = state.accounts.lock().map(|accounts| accounts.policy.clone()).unwrap_or_default();
    account::validate_password(&new_password, &policy, &username)?;
    let hash = current_user(&state, &username)?.password_hash;
    let result = tauri::async_runtime::spawn_blocking(move || {
        if !account::verify_password(&current_password, &hash) { return Err("error.wrongPassword".to_string()); }
        if account::verify_password(&new_password, &hash) { return Err("error.passwordReused".to_string()); }
        account::hash_password(&new_password)
    }).await.map_err(|_| "error.accountSave".to_string())?;
    match result {
        Ok(new_hash) => {
            with_accounts(&state, |accounts| {
                let user = accounts.find_mut(&username).ok_or_else(|| "error.noAccount".to_string())?;
                user.password_hash = new_hash;
                user.must_change_password = false;
                user.password_changed_at = now_secs();
                Ok(())
            })?;
            audit(&state, "admin_password_changed", &username, "detail.passwordChanged");
            Ok(())
        }
        Err(error) => {
            if error == "error.wrongPassword" { audit(&state, "admin_login_failed", &username, "detail.passwordChangeRejected"); }
            Err(error)
        }
    }
}

// ---------- Two-factor authentication ----------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TotpSetup { secret: String, uri: String, qr_svg: String }

/// Starts the setup: a new secret, shown as a QR code until a first code confirms it.
/// Allowed while two-factor authentication is required but not set up yet.
#[tauri::command]
fn begin_totp_setup(state: tauri::State<'_, AdminState>) -> Result<TotpSetup, String> {
    let (username, _) = check_session(&state)?;
    if pending_step_for(&state, &username) == Some("auth.mustChangePassword") { return Err("auth.mustChangePassword".into()); }
    let user = current_user(&state, &username)?;
    if user.totp.is_some() { return Err("error.totpAlreadyOn".into()); }
    let secret = totp::new_secret()?;
    let uri = totp::uri(&secret, &user.username);
    let qr_svg = totp::qr_svg(&uri)?;
    state.auth.lock().map_err(|_| "error.totpSetup".to_string())?.pending_totp = Some(secret.clone());
    Ok(TotpSetup { secret, uri, qr_svg })
}

/// Turns 2FA on once the app shows a valid code. Returns the recovery codes, shown only once.
fn confirm_totp_for(state: &AdminState, username: &str, code: &str, now: u64) -> Result<Vec<String>, String> {
    let secret = state.auth.lock().ok().and_then(|auth| auth.pending_totp.clone()).ok_or_else(|| "error.totpSetup".to_string())?;
    let step = totp::verify(&secret, code, now, 0).ok_or_else(|| "error.totpInvalid".to_string())?;
    let (codes, hashes) = totp::new_recovery_codes()?;
    with_accounts(state, |accounts| {
        let user = accounts.find_mut(username).ok_or_else(|| "error.noAccount".to_string())?;
        user.totp = Some(totp::TotpConfig { secret, enabled_at: now, last_step: step, recovery_hashes: hashes });
        Ok(())
    })?;
    if let Ok(mut auth) = state.auth.lock() { auth.pending_totp = None; }
    audit(state, "admin_2fa_enabled", username, "detail.twoFactorEnabled");
    Ok(codes)
}

#[tauri::command]
fn confirm_totp_setup(state: tauri::State<'_, AdminState>, code: String) -> Result<Vec<String>, String> {
    let (username, _) = check_session(&state)?;
    if pending_step_for(&state, &username) == Some("auth.mustChangePassword") { return Err("auth.mustChangePassword".into()); }
    confirm_totp_for(&state, &username, &code, now_secs())
}

/// Turns 2FA off: needs the password and a code (or a recovery code). Refused when the
/// security policy makes it mandatory.
#[tauri::command]
async fn disable_totp(state: tauri::State<'_, AdminState>, password: String, code: String) -> Result<(), String> {
    let username = require_role(&state, Role::Viewer)?;
    if state.accounts.lock().is_ok_and(|accounts| accounts.policy.require_two_factor) { return Err("error.twoFactorMandatory".into()); }
    let hash = current_user(&state, &username)?.password_hash;
    let password_ok = tauri::async_runtime::spawn_blocking(move || account::verify_password(&password, &hash)).await.unwrap_or(false);
    if !password_ok { audit(&state, "admin_login_failed", &username, "detail.twoFactorChangeRejected"); return Err("error.wrongPassword".into()); }
    let result = with_accounts(&state, |accounts| {
        let user = accounts.find_mut(&username).ok_or_else(|| "error.noAccount".to_string())?;
        let config = user.totp.as_mut().ok_or_else(|| "error.totpOff".to_string())?;
        if totp::check(config, &code, now_secs()).is_none() { return Err("error.totpInvalid".to_string()); }
        user.totp = None;
        Ok(())
    });
    match result {
        Ok(()) => { audit(&state, "admin_2fa_disabled", &username, "detail.twoFactorDisabled"); Ok(()) }
        Err(error) => {
            if error == "error.totpInvalid" { audit(&state, "admin_login_failed", &username, "detail.twoFactorChangeRejected"); }
            Err(error)
        }
    }
}

/// Replaces the recovery codes (the old ones stop working). Needs a current code.
#[tauri::command]
fn regenerate_recovery_codes(state: tauri::State<'_, AdminState>, code: String) -> Result<Vec<String>, String> {
    let username = require_role(&state, Role::Viewer)?;
    let (codes, hashes) = totp::new_recovery_codes()?;
    with_accounts(&state, |accounts| {
        let user = accounts.find_mut(&username).ok_or_else(|| "error.noAccount".to_string())?;
        let config = user.totp.as_mut().ok_or_else(|| "error.totpOff".to_string())?;
        let step = totp::verify(&config.secret, &code, now_secs(), config.last_step).ok_or_else(|| "error.totpInvalid".to_string())?;
        config.last_step = step;
        config.recovery_hashes = hashes;
        Ok(())
    })?;
    audit(&state, "admin_recovery_codes_renewed", &username, "detail.recoveryRenewed");
    Ok(codes)
}

// ---------- Accounts managed by administrators ----------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UserInfo {
    username: String, role: Role, created_at: u64, last_login: u64, password_changed_at: u64,
    disabled: bool, must_change_password: bool, two_factor: bool, locked_minutes: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UsersOverview { users: Vec<UserInfo>, policy: account::SecurityPolicy }

#[tauri::command]
fn list_users(state: tauri::State<'_, AdminState>) -> Result<UsersOverview, String> {
    require_role(&state, Role::Admin)?;
    let accounts = state.accounts.lock().map_err(|_| "error.accountSave".to_string())?;
    let now = now_secs();
    let mut users: Vec<UserInfo> = accounts.users.iter().map(|user| UserInfo {
        username: user.username.clone(), role: user.role, created_at: user.created_at, last_login: user.last_login,
        password_changed_at: user.password_changed_at, disabled: user.disabled, must_change_password: user.must_change_password,
        two_factor: user.totp.is_some(), locked_minutes: user.locked_for(now).div_ceil(60),
    }).collect();
    users.sort_by_key(|user| user.username.to_lowercase());
    Ok(UsersOverview { users, policy: accounts.policy.clone() })
}

/// Hashes a password chosen by an administrator after checking it against the policy.
async fn temporary_hash(state: &AdminState, username: &str, password: String) -> Result<String, String> {
    let policy = state.accounts.lock().map(|accounts| accounts.policy.clone()).unwrap_or_default();
    account::validate_password(&password, &policy, username)?;
    tauri::async_runtime::spawn_blocking(move || account::hash_password(&password)).await.map_err(|_| "error.accountSave".to_string())?
}

/// The new user signs in with a temporary password and must replace it.
#[tauri::command]
async fn create_user(state: tauri::State<'_, AdminState>, username: String, role: String, password: String) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    let username = username.trim().to_owned();
    account::validate_username(&username)?;
    let role = Role::parse(&role)?;
    let hash = temporary_hash(&state, &username, password).await?;
    with_accounts(&state, |accounts| {
        if accounts.find(&username).is_some() { return Err("error.userExists".into()); }
        if accounts.users.len() >= account::MAX_USERS { return Err(format!("error.tooManyUsers|{}", account::MAX_USERS)); }
        let mut user = account::UserAccount::new(&username, hash, role, now_secs());
        user.must_change_password = true;
        accounts.users.push(user);
        Ok(())
    })?;
    audit(&state, "user_created", &admin, &format!("detail.userCreated|{username} · {}", role.name()));
    Ok(())
}

/// Applies a change to another account. Refuses changes that would leave no active administrator.
fn change_user(state: &AdminState, username: &str, change: impl FnOnce(&mut account::UserAccount) -> Result<(), String>) -> Result<(), String> {
    with_accounts(state, |accounts| {
        let user = accounts.find_mut(username).ok_or_else(|| "error.userUnknown".to_string())?;
        change(user)?;
        if accounts.active_admins() == 0 { return Err("error.lastAdmin".into()); }
        Ok(())
    })
}

#[tauri::command]
fn set_user_role(state: tauri::State<'_, AdminState>, username: String, role: String) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    let role = Role::parse(&role)?;
    change_user(&state, &username, |user| { user.role = role; Ok(()) })?;
    audit(&state, "user_role_changed", &admin, &format!("detail.userRole|{username} · {}", role.name()));
    Ok(())
}

#[tauri::command]
fn set_user_disabled(state: tauri::State<'_, AdminState>, username: String, disabled: bool) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    if disabled && username.eq_ignore_ascii_case(&admin) { return Err("error.notYourself".into()); }
    change_user(&state, &username, |user| { user.disabled = disabled; Ok(()) })?;
    audit(&state, if disabled { "user_disabled" } else { "user_enabled" }, &admin, &format!("detail.user|{username}"));
    Ok(())
}

/// Sets a temporary password, which the user must replace, and lifts a lock.
#[tauri::command]
async fn reset_user_password(state: tauri::State<'_, AdminState>, username: String, password: String) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    if username.eq_ignore_ascii_case(&admin) { return Err("error.notYourself".into()); }
    let hash = temporary_hash(&state, &username, password).await?;
    change_user(&state, &username, |user| {
        user.password_hash = hash;
        user.must_change_password = true;
        user.password_changed_at = now_secs();
        user.failed_attempts = 0;
        user.locked_until = 0;
        Ok(())
    })?;
    audit(&state, "user_password_reset", &admin, &format!("detail.user|{username}"));
    Ok(())
}

#[tauri::command]
fn unlock_user(state: tauri::State<'_, AdminState>, username: String) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    change_user(&state, &username, |user| { user.failed_attempts = 0; user.locked_until = 0; Ok(()) })?;
    audit(&state, "user_unlocked", &admin, &format!("detail.user|{username}"));
    Ok(())
}

/// For a lost phone: the user signs in with the password and links an app again.
#[tauri::command]
fn reset_user_2fa(state: tauri::State<'_, AdminState>, username: String) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    if username.eq_ignore_ascii_case(&admin) { return Err("error.notYourself".into()); }
    change_user(&state, &username, |user| { user.totp = None; Ok(()) })?;
    audit(&state, "user_2fa_reset", &admin, &format!("detail.user|{username}"));
    Ok(())
}

#[tauri::command]
fn delete_user(state: tauri::State<'_, AdminState>, username: String) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    if username.eq_ignore_ascii_case(&admin) { return Err("error.notYourself".into()); }
    with_accounts(&state, |accounts| {
        let before = accounts.users.len();
        accounts.users.retain(|user| !user.username.eq_ignore_ascii_case(&username));
        if accounts.users.len() == before { return Err("error.userUnknown".into()); }
        if accounts.active_admins() == 0 { return Err("error.lastAdmin".into()); }
        Ok(())
    })?;
    audit(&state, "user_deleted", &admin, &format!("detail.user|{username}"));
    Ok(())
}

/// Minimum password length (applies to new passwords) and mandatory two-factor authentication
/// (users without it must link an app at their next command). The administrator turning it on
/// must already use it, so the console can never lock everyone out.
#[tauri::command]
fn set_security_policy(state: tauri::State<'_, AdminState>, min_password_length: usize, require_two_factor: bool) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    if !(10..=64).contains(&min_password_length) { return Err("error.passwordLengthRange".into()); }
    with_accounts(&state, |accounts| {
        if require_two_factor && accounts.find(&admin).is_some_and(|user| user.totp.is_none()) { return Err("error.enableOwnTwoFactorFirst".into()); }
        accounts.policy = account::SecurityPolicy { min_password_length, require_two_factor };
        Ok(())
    })?;
    let detail = if require_two_factor { "detail.securityPolicyStrict" } else { "detail.securityPolicy" };
    audit(&state, "security_policy_changed", &admin, &format!("{detail}|{min_password_length}"));
    Ok(())
}

fn save_preferences(state: &AdminState, update: impl FnOnce(&mut Preferences)) -> Result<(), String> {
    let mut prefs = state.prefs.lock().map_err(|_| "error.settingsSave".to_string())?;
    update(&mut prefs);
    let bytes = serde_json::to_vec_pretty(&*prefs).map_err(|_| "error.settingsSave".to_string())?;
    write_private(&state.config_dir.join(PREFERENCES_FILE), &bytes).map_err(|_| "error.settingsSave".to_string())
}

/// Language can be changed from the sign-in screen, so it does not require a session.
#[tauri::command]
fn set_language(state: tauri::State<'_, AdminState>, language: String) -> Result<(), String> {
    let language = if language == "fr" { "fr" } else { "en" };
    save_preferences(&state, |prefs| prefs.language = language.into())
}

/// Theme ("system", "light", "dark") and accent colour of the interface.
#[tauri::command]
fn set_appearance(state: tauri::State<'_, AdminState>, theme: String, accent: String) -> Result<(), String> {
    require_auth(&state)?;
    if !THEMES.contains(&theme.as_str()) || !ACCENTS.contains(&accent.as_str()) { return Err("error.settingsSave".into()); }
    save_preferences(&state, |prefs| { prefs.theme = theme; prefs.accent = accent; })
}

#[tauri::command]
fn set_auto_lock(state: tauri::State<'_, AdminState>, minutes: u64) -> Result<(), String> {
    require_role(&state, Role::Admin)?;
    if minutes > 240 { return Err("error.autoLockRange".into()); }
    save_preferences(&state, |prefs| prefs.auto_lock_minutes = minutes)
}

#[tauri::command]
fn get_audit_events(state: tauri::State<'_, AdminState>, limit: Option<usize>) -> Result<Vec<AuditEvent>, String> {
    require_role(&state, Role::Admin)?;
    Ok({
    state.data.lock().map(|data| data.audit.iter().rev().take(limit.unwrap_or(200).min(1000)).cloned().collect()).unwrap_or_default()
    })
}

// ---------- Activity log queries and retention ----------

/// Group of an event type, for the activity log filter.
fn audit_category(event_type: &str) -> &'static str {
    let starts = |prefixes: &[&str]| prefixes.iter().any(|prefix| event_type.starts_with(prefix));
    if starts(&["ticket_", "sla_"]) { "tickets" }
    else if starts(&["client_", "inventory_", "maintenance_"]) || event_type == "mobile_connected" { "devices" }
    else if starts(&["performance_", "notification_"]) { "alerts" }
    else if starts(&["admin_", "user_", "account", "security_", "pairing_", "mobile_"]) { "security" }
    else { "system" }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct AuditQuery { from: Option<u64>, to: Option<u64>, category: Option<String> }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuditPage { events: Vec<AuditEvent>, truncated: bool, retention_days: u64 }

/// Reads the daily activity log files between two times, newest first.
fn read_audit(config_dir: &Path, from: u64, to: u64, category: Option<&str>, limit: usize) -> (Vec<AuditEvent>, bool) {
    let mut events = Vec::new();
    if from > to { return (events, false); }
    for day in (utc_day(from)..=utc_day(to)).rev() {
        let mut day_events = read_jsonl::<AuditEvent>(&config_dir.join(format!("audit-{day}.jsonl")));
        day_events.retain(|event| event.timestamp >= from && event.timestamp <= to && category.is_none_or(|wanted| audit_category(&event.event_type) == wanted));
        day_events.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        events.extend(day_events);
        if events.len() > limit { events.truncate(limit); return (events, true); }
    }
    (events, false)
}

/// Events of a period and category, for the activity log view and its CSV export.
#[tauri::command]
async fn get_audit_log(state: tauri::State<'_, AdminState>, query: AuditQuery) -> Result<AuditPage, String> {
    require_role(&state, Role::Admin)?;
    let now = now_secs();
    let retention_days = state.prefs.lock().map(|prefs| prefs.audit_retention_days).unwrap_or(DEFAULT_AUDIT_RETENTION_DAYS);
    let from = query.from.unwrap_or(0).max(now.saturating_sub(retention_days * DAY_SECS));
    let to = query.to.unwrap_or(now).min(now);
    let category = query.category.filter(|value| !value.is_empty() && value != "all");
    let dir = state.config_dir.clone();
    let (events, truncated) = tauri::async_runtime::spawn_blocking(move || read_audit(&dir, from, to, category.as_deref(), MAX_AUDIT_QUERY)).await.map_err(|_| "error.auditRead".to_string())?;
    Ok(AuditPage { events, truncated, retention_days })
}

/// Days the activity log is kept (30 to 730). Older daily files are deleted by the next cleanup.
#[tauri::command]
fn set_audit_retention(state: tauri::State<'_, AdminState>, days: u64) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    if !(30..=730).contains(&days) { return Err("error.retentionRange".into()); }
    save_preferences(&state, |prefs| prefs.audit_retention_days = days)?;
    audit(&state, "audit_retention_changed", &admin, &format!("detail.auditRetention|{days}"));
    Ok(())
}

// ---------- Encrypted backup ----------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BackupSaved { path: String, files: usize }

/// Saves an encrypted backup in the Downloads folder. The password is not kept anywhere.
#[tauri::command]
async fn create_backup(app: tauri::AppHandle, state: tauri::State<'_, AdminState>, file_name: String, password: String) -> Result<BackupSaved, String> {
    let admin = require_role(&state, Role::Admin)?;
    if !valid_file_name(&file_name, backup::EXTENSION) { return Err("error.exportName".into()); }
    let policy = state.accounts.lock().map(|accounts| accounts.policy.clone()).unwrap_or_default();
    account::validate_password(&password, &policy, "")?;
    let dir = app.path().download_dir().or_else(|_| app.path().home_dir()).map_err(|_| "error.exportWrite".to_string())?;
    let config_dir = state.config_dir.clone();
    let (path, files) = tauri::async_runtime::spawn_blocking(move || {
        let files = backup::collect(&config_dir);
        let count = files.len();
        let archive = backup::Archive { format: backup::FORMAT, created_at: now_secs(), app_version: env!("CARGO_PKG_VERSION").into(), files };
        let sealed = backup::seal(&archive, &password)?;
        write_new_file(&dir, &file_name, backup::EXTENSION, &[&sealed]).map(|path| (path, count))
    }).await.map_err(|_| "error.backupFailed".to_string())??;
    let shown = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    audit(&state, "backup_created", &admin, &format!("detail.backupCreated|{shown}"));
    Ok(BackupSaved { path: path.to_string_lossy().into_owned(), files })
}

/// Checks a backup and its password, then restarts the console, which puts the restored files
/// in place at start. Needs the password of the signed-in administrator too.
#[tauri::command]
async fn restore_backup(app: tauri::AppHandle, state: tauri::State<'_, AdminState>, data: Vec<u8>, password: String, current_password: String) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    if data.len() > backup::MAX_BACKUP_BYTES + 1024 { return Err("error.backupTooLarge".into()); }
    let hash = current_user(&state, &admin)?.password_hash;
    let password_ok = tauri::async_runtime::spawn_blocking(move || account::verify_password(&current_password, &hash)).await.unwrap_or(false);
    if !password_ok { audit(&state, "admin_login_failed", &admin, "detail.restoreRejected"); return Err("error.wrongPassword".into()); }
    let archive = tauri::async_runtime::spawn_blocking(move || backup::open(&data, &password)).await.map_err(|_| "error.backupFailed".to_string())??;
    // A backup must leave someone able to sign in.
    let accounts: account::Accounts = archive.files.get(account::ACCOUNTS_FILE).and_then(|text| serde_json::from_str(text).ok()).ok_or_else(|| "error.backupFormat".to_string())?;
    if accounts.active_admins() == 0 { return Err("error.backupFormat".into()); }
    backup::stage(&state.config_dir, &archive, &admin, |path, bytes| write_private(path, bytes))?;
    audit(&state, "backup_restore_started", &admin, &format!("detail.backupRestoreStarted|{}", archive.files.len()));
    thread::spawn(move || { thread::sleep(Duration::from_millis(1500)); app.restart(); });
    Ok(())
}

#[tauri::command]
fn get_performance_history(state: tauri::State<'_, AdminState>, limit: Option<usize>) -> Result<Vec<PerformanceAggregate>, String> {
    require_auth(&state)?;
    Ok({
    state.data.lock().map(|data| data.aggregates.iter().rev().take(limit.unwrap_or(200).min(1000)).cloned().collect()).unwrap_or_default()
    })
}

#[tauri::command]
fn get_server_performance_history(state: tauri::State<'_, AdminState>, limit: Option<usize>) -> Result<Vec<ServerAggregate>, String> {
    require_auth(&state)?;
    Ok({
    state.data.lock().map(|data| data.server_aggregates.iter().rev().take(limit.unwrap_or(200).min(1000)).cloned().collect()).unwrap_or_default()
    })
}

#[tauri::command]
fn get_recent_requests(state: tauri::State<'_, AdminState>, limit: Option<usize>) -> Result<Vec<RequestMetric>, String> {
    require_auth(&state)?;
    Ok({
    state.data.lock().map(|data| data.requests.iter().rev().take(limit.unwrap_or(100).min(500)).cloned().collect()).unwrap_or_default()
    })
}

#[tauri::command]
fn get_performance_overview(state: tauri::State<'_, AdminState>) -> Result<(Vec<DevicePerformance>, ServerPerformance), String> {
    require_auth(&state)?;
    Ok({
    let now = now_secs();
    let Ok(data) = state.data.lock() else { return Ok((Vec::new(), ServerPerformance { window_seconds: 300, requests_per_second: 0.0, error_rate_percent: 0.0, http_4xx: 0, http_5xx: 0, latency_p95_ms: 0, latency_p99_ms: 0 })); };
    let mut groups: HashMap<String, Vec<&PerformanceSample>> = HashMap::new();
    for sample in data.samples.iter().filter(|sample| sample.timestamp.saturating_add(300) >= now) { groups.entry(sample.device_id.clone()).or_default().push(sample); }
    let devices = groups.into_iter().filter_map(|(id, samples)| {
        let host_name = samples.last()?.host_name.clone();
        Some(DevicePerformance {
            device_id: id, host_name, app_version: samples.last()?.app_version.clone(), sample_count: samples.len(),
            cpu_p95: quantile(&samples.iter().map(|x|x.cpu_percent).collect::<Vec<_>>(),95).unwrap_or(0), cpu_p99: quantile(&samples.iter().map(|x|x.cpu_percent).collect::<Vec<_>>(),99).unwrap_or(0),
            ram_p95: quantile(&samples.iter().map(|x|x.ram_percent).collect::<Vec<_>>(),95).unwrap_or(0), ram_p99: quantile(&samples.iter().map(|x|x.ram_percent).collect::<Vec<_>>(),99).unwrap_or(0),
            disk_p95: quantile(&samples.iter().map(|x|x.disk_percent).collect::<Vec<_>>(),95).unwrap_or(0), disk_p99: quantile(&samples.iter().map(|x|x.disk_percent).collect::<Vec<_>>(),99).unwrap_or(0),
            ingest_ms_p95: quantile(&samples.iter().map(|x|x.ingest_ms).collect::<Vec<_>>(),95).unwrap_or(0), ingest_ms_p99: quantile(&samples.iter().map(|x|x.ingest_ms).collect::<Vec<_>>(),99).unwrap_or(0),
        })
    }).collect();
    let requests = data.requests.iter().filter(|item| item.timestamp.saturating_add(300) >= now).collect::<Vec<_>>();
    let http_4xx = requests.iter().filter(|item| (400..500).contains(&item.status)).count() as u64;
    let http_5xx = requests.iter().filter(|item| item.status >= 500).count() as u64;
    let errors = http_4xx + http_5xx;
    let window_seconds = now.saturating_sub(data.started_at).min(300).max(1);
    let server = ServerPerformance {
        window_seconds, requests_per_second: requests.len() as f64 / window_seconds as f64,
        error_rate_percent: if requests.is_empty() { 0.0 } else { errors as f64 * 100.0 / requests.len() as f64 },
        http_4xx, http_5xx,
        latency_p95_ms: quantile(&requests.iter().map(|x|x.latency_ms).collect::<Vec<_>>(),95).unwrap_or(0),
        latency_p99_ms: quantile(&requests.iter().map(|x|x.latency_ms).collect::<Vec<_>>(),99).unwrap_or(0),
    };
    (devices, server)
    })
}

#[tauri::command]
fn get_active_incidents(state: tauri::State<'_, AdminState>) -> Result<Vec<ActiveIncident>, String> {
    require_auth(&state)?;
    Ok({
    state.data.lock().map(|data| data.incidents.values().cloned().collect()).unwrap_or_default()
    })
}

#[tauri::command]
fn get_notification_settings(state: tauri::State<'_, AdminState>) -> Result<NotificationSettings, String> {
    require_role(&state, Role::Admin)?;
    Ok({
    state.data.lock().map(|data| data.settings.clone()).unwrap_or_default()
    })
}

#[tauri::command]
fn save_notification_settings(state: tauri::State<'_, AdminState>, settings: NotificationSettings) -> Result<(), String> {
    require_role(&state, Role::Admin)?;
    if settings.channels.len() > channels::MAX_CHANNELS { return Err("error.tooManyChannels".into()); }
    let mut settings = settings;
    for channel in settings.channels.iter_mut() {
        channels::validate(channel)?;
        if channel.id.is_empty() { channel.id = uuid::Uuid::new_v4().simple().to_string(); }
    }
    if !(60..=3600).contains(&settings.cooldown_seconds) { return Err("error.cooldownRange".into()); }
    if !(1..=15).contains(&settings.sustain_minutes) { return Err("error.sustainRange".into()); }
    if !(1..=15).contains(&settings.error_rate_sustain_minutes) { return Err("error.errorSustainRange".into()); }
    if !(1..=60_000).contains(&settings.api_latency_threshold_ms) { return Err("error.latencyRange".into()); }
    if !settings.error_rate_threshold_percent.is_finite() || !(0.1..=100.0).contains(&settings.error_rate_threshold_percent) { return Err("error.errorRateRange".into()); }
    if [settings.cpu_threshold, settings.ram_threshold, settings.disk_threshold].iter().any(|value| !(1..=100).contains(value)) { return Err("error.thresholdRange".into()); }
    write_notification_settings(&state.config_dir, &settings)?;
    if let Ok(mut data) = state.data.lock() { data.settings = settings; }
    Ok(())
}

fn test_message(lang: &str, channel: &channels::NotificationChannel) -> String {
    tr(lang, format!("✅ Veille-Parc notification test · the \"{}\" channel is working.", channel.label()),
        format!("✅ Test de notification Veille-Parc · le canal « {} » est opérationnel.", channel.label()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChannelTestResult { id: String, provider: String, name: String, error: Option<String> }

/// Sends a test message to every enabled channel and reports each result.
#[tauri::command]
async fn send_test_notification(state: tauri::State<'_, AdminState>) -> Result<Vec<ChannelTestResult>, String> {
    require_role(&state, Role::Admin)?;
    let targets: Vec<channels::NotificationChannel> = state.data.lock().map_err(|_| "error.settingsUnavailable".to_string())?.settings.channels.iter().filter(|channel| channel.enabled).cloned().collect();
    if targets.is_empty() { return Err("error.noWebhook".into()); }
    let lang = state.lang();
    tauri::async_runtime::spawn_blocking(move || {
        Ok(targets.iter().map(|channel| ChannelTestResult {
            id: channel.id.clone(), provider: channel.provider.clone(), name: channel.label(),
            error: channels::send(channel, "test", &test_message(&lang, channel)).err(),
        }).collect())
    }).await.map_err(|_| "error.webhookSend".to_string())?
}

/// Tests one channel from the setup dialog, before it is saved.
#[tauri::command]
async fn test_channel(state: tauri::State<'_, AdminState>, channel: channels::NotificationChannel) -> Result<(), String> {
    require_role(&state, Role::Admin)?;
    let lang = state.lang();
    tauri::async_runtime::spawn_blocking(move || channels::send(&channel, "test", &test_message(&lang, &channel))).await.map_err(|_| "error.webhookSend".to_string())?
}

/// Telegram pairing helper: chats that recently wrote to the bot.
#[tauri::command]
async fn telegram_detect_chats(state: tauri::State<'_, AdminState>, token: String) -> Result<Vec<channels::TelegramChat>, String> {
    require_role(&state, Role::Admin)?;
    tauri::async_runtime::spawn_blocking(move || channels::telegram_recent_chats(&token)).await.map_err(|_| "error.webhookSend".to_string())?
}

/// Counts rejected codes per source address: each failure is logged (up to 10 a minute) and
/// the fifth in a minute raises a security notification.
fn record_auth_failure(state: &AdminState, source_ip: &str, now: u64, mobile: bool) {
    let (key, failed_event, failed_detail, anomaly_detail) = if mobile {
        (format!("mobile:{source_ip}"), "mobile_auth_failed", "detail.mobileAuthFailed", "detail.mobileAuthAnomaly")
    } else {
        (source_ip.to_owned(), "pairing_auth_failed", "detail.authFailed", "detail.authAnomaly")
    };
    let anomaly = if let Ok(mut data) = state.data.lock() {
        let attempts = data.auth_failures.entry(key).or_insert((now, 0));
        if now.saturating_sub(attempts.0) > 60 { *attempts = (now, 0); }
        attempts.1 = attempts.1.saturating_add(1);
        let count = attempts.1;
        if count <= 10 { push_audit(&state.config_dir, &mut data, failed_event, "", "", source_ip, failed_detail, now); }
        if count == 5 {
            push_audit(&state.config_dir, &mut data, "pairing_auth_anomaly", "", "", source_ip, anomaly_detail, now);
            true
        } else { false }
    } else { false };
    if anomaly {
        let message = if mobile {
            tr(&state.lang(), format!("🔐 Veille-Parc · 5 phone access codes rejected in less than a minute from {source_ip}."), format!("🔐 Veille-Parc · 5 codes d'accès téléphone refusés en moins d'une minute depuis {source_ip}."))
        } else {
            tr(&state.lang(), format!("🔐 Veille-Parc · 5 pairing codes rejected in less than a minute from {source_ip}."), format!("🔐 Veille-Parc · 5 codes d'association refusés en moins d'une minute depuis {source_ip}."))
        };
        notify(state, "security", &format!("auth:{source_ip}"), message, false);
    }
}

/// `GET /api/mobile/overview`: the fleet as the phone app shows it. Returns (status, body).
/// 403 while phone access is off or the network is not allowed (see `remote_refusal`),
/// 401 for a wrong code (counted like rejected pairing codes). `presented` is the
/// Authorization header; `secure` is true when the request came over HTTPS.
fn mobile_overview(state: &AdminState, presented: &str, source_ip: &str, now: u64, secure: bool) -> (u16, String) {
    let new_session = {
        let Ok(mut access) = state.mobile.lock() else { return (500, r#"{"error":"unavailable"}"#.into()); };
        // Network first: a refused address does not even learn whether phone access is on.
        if let Some(reason) = remote_refusal(&access, source_ip, secure) { return (403, format!(r#"{{"error":"{reason}"}}"#)); }
        if !access.enabled { return (403, r#"{"error":"disabled"}"#.into()); }
        let Some(index) = phones::find_index(&access.phones, presented) else {
            drop(access);
            record_auth_failure(state, source_ip, now, true);
            return (401, r#"{"error":"unauthorized"}"#.into());
        };
        if access.phones[index].expired(now) { return (401, r#"{"error":"expired"}"#.into()); }
        let phone = &mut access.phones[index];
        let new_session = now.saturating_sub(phone.last_used) > MOBILE_SESSION_GAP_SECS || phone.last_ip != source_ip;
        phone.last_used = now;
        phone.last_ip = source_ip.to_owned();
        let name = phone.name.clone();
        // Saved once per session, not at every poll.
        if new_session { let _ = save_mobile_access(&state.config_dir, &access); }
        new_session.then_some(name)
    };
    if let Some(name) = new_session {
        let detail = if name == phones::SHARED_CODE_NAME { "detail.mobileConnectedShared".to_string() } else { format!("detail.mobileConnectedAs|{name}") };
        if let Ok(mut data) = state.data.lock() { push_audit(&state.config_dir, &mut data, "mobile_connected", "", "", source_ip, &detail, now); }
    }
    let overview = MobileOverview {
        generated_at: now,
        app_version: env!("CARGO_PKG_VERSION").into(),
        offline_after_secs: OFFLINE_AFTER_SECS,
        admin: collect_metrics(),
        clients: client_snapshots(state),
        incidents: state.data.lock().map(|data| data.incidents.values().cloned().collect()).unwrap_or_default(),
        profiles: state.profiles.lock().map(|profiles| profiles.clone()).unwrap_or_default(),
        maintenance: state.maintenance.lock().map(|windows| windows.iter().filter(|(_, window)| window.active(now)).map(|(id, window)| (id.clone(), window.clone())).collect()).unwrap_or_default(),
        agent_baseline: agent_baseline(),
    };
    match serde_json::to_string(&overview) { Ok(body) => (200, body), Err(_) => (500, r#"{"error":"unavailable"}"#.into()) }
}

/// Refuses (or allows again) reports over plain HTTP. Computers that still use it stop
/// reporting until they are set up for HTTPS.
#[tauri::command]
fn set_https_reports(state: tauri::State<'_, AdminState>, required: bool) -> Result<(), String> {
    let admin = require_role(&state, Role::Admin)?;
    save_preferences(&state, |prefs| prefs.require_https_reports = required)?;
    audit(&state, if required { "https_reports_required" } else { "https_reports_optional" }, &admin, if required { "detail.httpsReportsRequired" } else { "detail.httpsReportsOptional" });
    Ok(())
}

/// Checks the pairing code of a report. A wrong code is counted for the security alert.
fn report_authorized(state: &AdminState, authorization: &str, source_ip: &str, now: u64) -> bool {
    let expected = format!("Bearer {}", state.token);
    let authorized = constant_time_eq(authorization.as_bytes(), expected.as_bytes());
    if !authorized { record_auth_failure(state, source_ip, now, false); }
    authorized
}

/// Records a report from a computer, received over HTTP or HTTPS. Returns the HTTP status.
fn accept_report(state: &AdminState, body: &[u8], source_ip: &str, route: &str, trace_id: &str, started: Instant, now: u64) -> u16 {
    let parsed = serde_json::from_slice::<ClientReport>(body).ok();
    let Some(mut report) = parsed.filter(|report| !report.device_id.trim().is_empty() && report.device_id.len() <= 128) else { return 400; };
    let source_ip = source_ip.to_owned();
    let trace_id = trace_id.to_owned();
    let route = route.to_owned();
    let secure = route.starts_with("HTTPS ");
    clean_agent_fields(&mut report.metrics);
    let elapsed = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    let report_device_id = report.device_id.clone();
    let host_name = report.metrics.host_name.clone();
    let mut should_log_connection = true;
    let mut was_reconnected = false;
    let mut missed_disconnect = None;
    if let Ok(mut clients) = state.clients.lock() {
        if let Some(previous) = clients.get(&report_device_id) {
            was_reconnected = !previous.online || now.saturating_sub(previous.last_seen) > OFFLINE_AFTER_SECS;
            should_log_connection = was_reconnected;
            if previous.online && now.saturating_sub(previous.last_seen) > OFFLINE_AFTER_SECS {
                missed_disconnect = Some((previous.source_ip.clone(), previous.last_seen));
            }
        }
        clients.insert(report_device_id.clone(), ClientRecord { metrics: report.metrics.clone(), last_seen: now, online: true, source_ip: source_ip.clone(), secure });
        if should_log_connection { state.clients_dirty.store(true, Ordering::SeqCst); }
    }
    // A disconnect missed during planned maintenance is not an outage.
    let suspended = state.in_maintenance(&report_device_id, now);
    if was_reconnected {
        let key = format!("offline:{report_device_id}");
        state.with_history(|history| {
            if let Some((_, last_seen)) = missed_disconnect.as_ref().filter(|_| !suspended) { history.open(&key, "offline", &report_device_id, &host_name, "offline", 0.0, 0.0, "", *last_seen); }
            history.close(&key, now, "reconnected")
        });
    }
    if let Ok(mut data) = state.data.lock() {
        if let Some((old_ip, _)) = &missed_disconnect {
            push_audit(&state.config_dir, &mut data, "client_disconnected", &report_device_id, &host_name, old_ip, "detail.missedTimeout", now);
        }
        if should_log_connection {
            let detail = if was_reconnected { "detail.reconnected" } else { "detail.newSession" };
            push_audit(&state.config_dir, &mut data, "client_connected", &report_device_id, &host_name, &source_ip, detail, now);
        }
        let sample = PerformanceSample {
            timestamp: now, trace_id: trace_id.clone(), route: route.clone(), app_version: report.metrics.agent_version.clone().unwrap_or_default(),
            device_id: report_device_id.clone(), host_name: host_name.clone(), cpu_percent: report.metrics.cpu_percent,
            ram_percent: report.metrics.ram_percent, disk_percent: latest_disk_percent(&report.metrics), ingest_ms: elapsed,
        };
        append_sample(&state.config_dir, &mut data, sample);
    }
    if missed_disconnect.is_some() && !suspended {
        let message = tr(&state.lang(), format!("⚠️ Veille-Parc · {host_name} was offline and has reconnected."), format!("⚠️ Veille-Parc · {host_name} a été hors ligne puis s'est reconnecté."));
        notify(state, "offline", &format!("offline:{report_device_id}"), message, false);
    }
    evaluate_performance(state, &report_device_id, &host_name, now);
    200
}

/// HTTPS reports only, when the administrator asked for it: plain HTTP reports are refused.
fn https_reports_required(state: &AdminState) -> bool { state.prefs.lock().is_ok_and(|prefs| prefs.require_https_reports) }

fn handle_request(state: &AdminState, mut request: tiny_http::Request) {
    let started = Instant::now();
    let now = now_secs();
    let route = request.url().to_owned();
    let source_ip = request.remote_addr().map(|address| address.ip().to_string()).unwrap_or_default();
    let trace_id = uuid::Uuid::new_v4().simple().to_string();
    let state_code;
    let mut response = if request.method() == &tiny_http::Method::Get && route == "/api/mobile/overview" {
        let presented = request.headers().iter().find(|header| header.field.equiv("Authorization")).map(|header| header.value.as_str().to_owned()).unwrap_or_default();
        let (code, body) = mobile_overview(state, &presented, &source_ip, now, false);
        state_code = code;
        tiny_http::Response::from_string(body).with_status_code(code)
            .with_header(tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json; charset=utf-8"[..]).expect("Header JSON valide"))
            .with_header(tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]).expect("Header cache valide"))
    } else if request.method() != &tiny_http::Method::Post || route != "/api/report" {
        state_code = 404;
        tiny_http::Response::from_string("Not found").with_status_code(404)
    } else if https_reports_required(state) {
        state_code = 403;
        tiny_http::Response::from_string("HTTPS required").with_status_code(403)
    } else {
        let presented = request.headers().iter().find(|header| header.field.equiv("Authorization")).map(|header| header.value.as_str().to_owned()).unwrap_or_default();
        if !report_authorized(state, &presented, &source_ip, now) {
            state_code = 401;
            tiny_http::Response::from_string("Unauthorized").with_status_code(401)
        } else if request.body_length().is_some_and(|length| length as u64 > MAX_REPORT_BYTES) {
            state_code = 413;
            tiny_http::Response::from_string("Report too large").with_status_code(413)
        } else {
            // Lecture bornée : un client ne peut pas saturer la mémoire avec un corps sans Content-Length.
            let mut body = Vec::new();
            let read = request.as_reader().take(MAX_REPORT_BYTES + 1).read_to_end(&mut body);
            state_code = if read.is_ok_and(|size| (size as u64) <= MAX_REPORT_BYTES) { accept_report(state, &body, &source_ip, &route, &trace_id, started, now) } else { 400 };
            if state_code == 200 { tiny_http::Response::from_string("ok") } else { tiny_http::Response::from_string("Invalid report").with_status_code(400) }
        }
    };
    let elapsed = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    if let Ok(mut data) = state.data.lock() { add_request_metric(&state.config_dir, &mut data, now, &trace_id, &route, state_code, elapsed); }
    if route == "/api/report" { evaluate_receiver_performance(state, now); }
    response.add_header(tiny_http::Header::from_bytes(&b"X-Trace-Id"[..], trace_id.as_bytes()).expect("Header de trace valide"));
    let _ = request.respond(response);
}

fn start_receiver(state: Arc<AdminState>) {
    thread::spawn(move || {
        let server = match tiny_http::Server::http(("0.0.0.0", RECEIVER_PORT)) {
            Ok(server) => server,
            Err(error) => { eprintln!("Serveur clients Veille-Parc indisponible : {error}"); return; }
        };
        serve_requests(state, server);
    });
}

/// Un thread par requête : un client lent (corps envoyé au compte-gouttes) ne bloque plus
/// les rapports des autres postes. Le nombre de requêtes simultanées reste plafonné.
fn serve_requests(state: Arc<AdminState>, server: tiny_http::Server) {
    let in_flight = Arc::new(AtomicUsize::new(0));
    for request in server.incoming_requests() {
        if in_flight.fetch_add(1, Ordering::SeqCst) >= MAX_IN_FLIGHT_REQUESTS {
            in_flight.fetch_sub(1, Ordering::SeqCst);
            let _ = request.respond(tiny_http::Response::from_string("Busy").with_status_code(503));
            continue;
        }
        let state = state.clone();
        let in_flight = in_flight.clone();
        thread::spawn(move || {
            handle_request(&state, request);
            in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

/// Answers one request that came through the HTTPS endpoint: only the fleet view exists there.
fn handle_tls_request(state: &AdminState, request: &mobile_tls::Request) -> mobile_tls::Response {
    let started = Instant::now();
    let now = now_secs();
    let source_ip = request.source_ip.to_canonical().to_string();
    let trace_id = uuid::Uuid::new_v4().simple().to_string();
    // Fixed labels: a path sent by an unknown client never becomes a new route in the statistics.
    let (route, status, body) = match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/api/mobile/overview") => {
            let (status, body) = mobile_overview(state, &request.authorization, &source_ip, now, true);
            ("HTTPS /api/mobile/overview", status, body)
        }
        ("POST", "/api/report") => {
            let route = "HTTPS /api/report";
            let (status, body) = if !report_authorized(state, &request.authorization, &source_ip, now) { (401, r#"{"error":"unauthorized"}"#) }
                else if accept_report(state, &request.body, &source_ip, route, &trace_id, started, now) == 200 { (200, r#"{"ok":true}"#) }
                else { (400, r#"{"error":"invalid-report"}"#) };
            (route, status, body.to_string())
        }
        _ => ("HTTPS (other)", 404, r#"{"error":"not-found"}"#.into()),
    };
    let elapsed = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    if let Ok(mut data) = state.data.lock() { add_request_metric(&state.config_dir, &mut data, now, &trace_id, route, status, elapsed); }
    if route == "HTTPS /api/report" { evaluate_receiver_performance(state, now); }
    mobile_tls::Response { status, body }
}

/// Starts the HTTPS endpoint for the phone app and the reports. The certificate is created on
/// first start. If it cannot start, the console works as before over plain HTTP.
fn start_mobile_tls(state: Arc<AdminState>) {
    thread::spawn(move || {
        let identity = match mobile_tls::load_or_create(&state.config_dir, |path, bytes| write_private(path, bytes)) {
            Ok(identity) => identity,
            Err(error) => { eprintln!("Certificat HTTPS Veille-Parc indisponible : {error}"); return; }
        };
        let config = match mobile_tls::server_config(&identity) {
            Ok(config) => config,
            Err(error) => { eprintln!("Configuration HTTPS Veille-Parc invalide : {error}"); return; }
        };
        let listener = match std::net::TcpListener::bind(("0.0.0.0", MOBILE_TLS_PORT)) {
            Ok(listener) => listener,
            Err(error) => { eprintln!("Point d'accès HTTPS Veille-Parc indisponible : {error}"); return; }
        };
        if let Ok(mut tls) = state.mobile_tls.lock() { *tls = Some(identity.fingerprint.clone()); }
        let handler_state = state.clone();
        mobile_tls::serve(listener, config, MAX_IN_FLIGHT_REQUESTS, MAX_REPORT_BYTES as usize, move |request| handle_tls_request(&handler_state, request));
    });
}

fn start_monitor(state: Arc<AdminState>) {
    thread::spawn(move || {
        let mut ticks: u64 = 0;
        loop {
            thread::sleep(Duration::from_secs(5)); maintenance(&state, now_secs());
            // Connexions/déconnexions : écriture immédiate ; dernières mesures : toutes les minutes.
            ticks += 1;
            if ticks % 12 == 0 { state.clients_dirty.store(true, Ordering::SeqCst); }
            save_clients_if_dirty(&state);
        }
    });
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let config_dir = app.path().app_config_dir()?;
            fs::create_dir_all(&config_dir)?;
            let token_path = config_dir.join("client-token.txt");
            let existing = fs::read_to_string(&token_path).ok().map(|text| text.trim().to_owned()).filter(|value| value.len() >= 16);
            let token = match existing {
                Some(value) => {
                    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let _ = fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)); }
                    value
                }
                None => { let value = uuid::Uuid::new_v4().simple().to_string(); write_private(&token_path, value.as_bytes())?; value }
            };
            let now = now_secs();
            let clients = Arc::new(Mutex::new(load_clients(&config_dir)));
            let restored = backup::apply_pending(&config_dir, now);
            let audit_days = load_preferences(&config_dir).audit_retention_days;
            let data = Arc::new(Mutex::new(load_runtime(&config_dir, now, audit_days)));
            if let (Some((count, user)), Ok(mut data)) = (restored, data.lock()) { push_audit_by(&config_dir, &mut data, &user, "backup_restored", "", "", "", &format!("detail.backupRestored|{count}"), now); }
            let prefs = Arc::new(Mutex::new(load_preferences(&config_dir)));
            let mobile = Arc::new(Mutex::new(load_mobile_access(&config_dir, now)));
            let profiles = Arc::new(Mutex::new(inventory::load(&config_dir)));
            let history = Arc::new(Mutex::new(history::History::load(&config_dir, now)));
            let maintenance = Arc::new(Mutex::new(maintenance::load(&config_dir)));
            let tickets = Arc::new(Mutex::new(tickets::Tickets::load(&config_dir)));
            let sla = Arc::new(Mutex::new(kpi::load_sla(&config_dir)));
            let migrated = account::Accounts::migrate_legacy(&config_dir, |path, bytes| write_private(path, bytes));
            let accounts = Arc::new(Mutex::new(account::Accounts::load(&config_dir)));
            if let (Some(username), Ok(mut data)) = (migrated, data.lock()) { push_audit(&config_dir, &mut data, "accounts_migrated", "", &username, "", "detail.accountsMigrated", now); }
            let state = Arc::new(AdminState { token, clients, data, config_dir, clients_dirty: Arc::new(AtomicBool::new(false)), prefs, auth: Arc::new(Mutex::new(account::AuthState::default())), accounts, mobile, profiles, history, maintenance, tickets, mobile_tls: Arc::new(Mutex::new(None)), sla });
            start_receiver(state.clone()); start_mobile_tls(state.clone()); start_monitor(state.clone());
            app.manage((*state).clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_local_metrics, get_clients, get_device_history, forget_client, get_pairing_token, get_audit_events,
            get_performance_history, get_server_performance_history, get_recent_requests, get_performance_overview, get_active_incidents,
            get_notification_settings, save_notification_settings, send_test_notification, test_channel, telegram_detect_chats,
            get_auth_status, create_admin_account, login, logout, touch_session, change_password, set_language, set_auto_lock,
            get_mobile_access, set_mobile_access, add_phone, revoke_phone, set_mobile_remote,
            get_device_profiles, save_device_profile, get_incident_history,
            get_maintenance, start_maintenance, end_maintenance,
            get_tickets, create_ticket, update_ticket, close_ticket, reopen_ticket,
            save_export, get_metric_aggregates, get_agent_baseline, get_kpis, get_sla, save_sla_target,
            begin_totp_setup, confirm_totp_setup, disable_totp, regenerate_recovery_codes, set_appearance,
            list_users, create_user, set_user_role, set_user_disabled, reset_user_password, unlock_user, reset_user_2fa, delete_user, set_security_policy,
            get_audit_log, set_audit_retention, create_backup, restore_backup, set_https_reports, get_report_security
        ])
        .run(tauri::generate_context!())
        .expect("Impossible de démarrer Veille-Parc");
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn quantile_uses_nearest_rank() {
        let values: Vec<u8> = (1..=100).collect();
        assert_eq!(quantile(&values, 95), Some(95));
        assert_eq!(quantile(&values, 99), Some(99));
        assert_eq!(quantile(&[42u8], 95), Some(42));
        assert_eq!(quantile::<u8>(&[], 95), None);
    }

    #[test]
    fn window_coverage_tolerates_report_jitter() {
        // Rapports toutes les ~5 s : le premier échantillon d'une fenêtre de 180 s arrive entre t-180 et t-175.
        assert!(covers_window(1_000, 1_178, 180));
        assert!(covers_window(1_000, 1_180, 180));
        assert!(!covers_window(1_000, 1_100, 180));
    }

    #[test]
    fn token_comparison() {
        assert!(constant_time_eq(b"Bearer abc", b"Bearer abc"));
        assert!(!constant_time_eq(b"Bearer abc", b"Bearer abd"));
        assert!(!constant_time_eq(b"Bearer ", b"Bearer abc"));
    }

    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn test_state() -> Arc<AdminState> {
        let dir = std::env::temp_dir().join(format!("veille-parc-test-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        Arc::new(AdminState {
            token: "0123456789abcdef0123456789abcdef".into(),
            clients: Arc::new(Mutex::new(HashMap::new())),
            data: Arc::new(Mutex::new(load_runtime(&dir, now_secs(), DEFAULT_AUDIT_RETENTION_DAYS))),
            config_dir: dir,
            clients_dirty: Arc::new(AtomicBool::new(false)),
            prefs: Arc::new(Mutex::new(Preferences::default())),
            auth: Arc::new(Mutex::new(account::AuthState::default())),
            accounts: Arc::new(Mutex::new(account::Accounts::default())),
            mobile: Arc::new(Mutex::new(MobileAccess::default())),
            profiles: Arc::new(Mutex::new(HashMap::new())),
            history: Arc::new(Mutex::new(history::History::default())),
            maintenance: Arc::new(Mutex::new(HashMap::new())),
            tickets: Arc::new(Mutex::new(tickets::Tickets::default())),
            mobile_tls: Arc::new(Mutex::new(None)),
            sla: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    fn add_user(state: &AdminState, username: &str, role: Role) {
        with_accounts(state, |accounts| { accounts.users.push(account::UserAccount::new(username, String::new(), role, 0)); Ok(()) }).unwrap();
    }

    #[test]
    fn unknown_appearance_values_fall_back_to_the_defaults() {
        let dir = std::env::temp_dir().join(format!("veille-parc-prefs-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(PREFERENCES_FILE), r#"{"language":"fr","autoLockMinutes":5}"#).unwrap();
        let prefs = load_preferences(&dir);
        assert_eq!((prefs.language.as_str(), prefs.theme.as_str(), prefs.accent.as_str()), ("fr", "system", "green"));
        fs::write(dir.join(PREFERENCES_FILE), r#"{"theme":"neon","accent":"url(x)"}"#).unwrap();
        let prefs = load_preferences(&dir);
        assert_eq!((prefs.theme.as_str(), prefs.accent.as_str()), ("system", "green"));
        fs::write(dir.join(PREFERENCES_FILE), r#"{"theme":"dark","accent":"teal","auditRetentionDays":5000}"#).unwrap();
        let prefs = load_preferences(&dir);
        assert_eq!((prefs.theme.as_str(), prefs.accent.as_str(), prefs.audit_retention_days), ("dark", "teal", 730));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_factor_is_turned_on_by_a_first_valid_code() {
        let state = test_state();
        add_user(&state, "admin", Role::Admin);
        assert_eq!(confirm_totp_for(&state, "admin", "123456", 0).unwrap_err(), "error.totpSetup", "no setup started");
        let secret = totp::new_secret().unwrap();
        state.auth.lock().unwrap().pending_totp = Some(secret.clone());
        let now = 1_700_000_000;
        let key = totp::base32_decode(&secret).unwrap();
        let wrong = format!("{:06}", totp::code_at(&key, now / totp::STEP_SECS + 10));
        assert_eq!(confirm_totp_for(&state, "admin", &wrong, now).unwrap_err(), "error.totpInvalid");
        let right = format!("{:06}", totp::code_at(&key, now / totp::STEP_SECS));
        let codes = confirm_totp_for(&state, "admin", &right, now).unwrap();
        assert_eq!(codes.len(), 10);
        let saved = account::Accounts::load(&state.config_dir).find("admin").unwrap().totp.clone().unwrap();
        assert_eq!((saved.secret, saved.last_step, saved.recovery_hashes.len()), (secret, now / totp::STEP_SECS, 10));
        assert!(state.auth.lock().unwrap().pending_totp.is_none());
    }

    #[test]
    fn agent_version_is_kept_and_checked() {
        let state = test_state();
        let address = start_test_server(&state);
        let with_agent = |kind: &str, version: &str| report_body("pc-a", "PCA").replacen("\"hostName\"", &format!("\"agentKind\":\"{kind}\",\"agentVersion\":\"{version}\",\"hostName\""), 1);
        assert_eq!(post(address, &state.token, &with_agent("linux", "0.3.0")), 200);
        let metrics = state.clients.lock().unwrap()["pc-a"].metrics.clone();
        assert_eq!((metrics.agent_kind.as_deref(), metrics.agent_version.as_deref()), (Some("linux"), Some("0.3.0")));
        assert!(state.data.lock().unwrap().samples.iter().any(|sample| sample.device_id == "pc-a" && sample.app_version == "0.3.0"));
        // Unknown kinds and odd version strings are dropped, the report is still accepted.
        assert_eq!(post(address, &state.token, &with_agent("toaster", "<script>")), 200);
        let metrics = state.clients.lock().unwrap()["pc-a"].metrics.clone();
        assert_eq!((metrics.agent_kind, metrics.agent_version), (None, None));
    }

    #[test]
    fn agent_baseline_matches_the_windows_client() {
        // The Windows client lives in this repository: its version must be the one the console expects.
        let manifest = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../client-windows/Cargo.toml")).unwrap();
        let version = manifest.lines().find_map(|line| line.strip_prefix("version = \"")).and_then(|rest| rest.split('"').next()).unwrap();
        assert_eq!(agent_baseline()["windows"], version);
    }

    #[test]
    fn maintenance_suspends_outages_until_it_ends() {
        let state = test_state();
        let address = start_test_server(&state);
        assert_eq!(post(address, &state.token, &report_body("pc-m", "PCM")), 200);
        let last_seen = state.clients.lock().unwrap()["pc-m"].last_seen;
        start_maintenance_for(&state, "pc-m", "PCM", 60, "Windows update", last_seen).unwrap();
        assert!(state.in_maintenance("pc-m", last_seen + 30));
        // Offline during maintenance: no incident.
        maintenance(&state, last_seen + 30);
        assert!(!state.clients.lock().unwrap()["pc-m"].online);
        assert!(state.history.lock().unwrap().records.is_empty());
        // The window ends while the PC is still offline: the outage starts at the end of the window.
        maintenance(&state, last_seen + 3600);
        assert!(!state.in_maintenance("pc-m", last_seen + 3600));
        let history = state.history.lock().unwrap();
        let record = history.records.iter().find(|record| record.device_id == "pc-m").unwrap();
        assert_eq!((record.kind.as_str(), record.started_at, record.ended_at), ("offline", last_seen + 3600, None));
        drop(history);
        let audit = state.data.lock().unwrap().audit.iter().map(|event| event.event_type.clone()).collect::<Vec<_>>();
        assert!(audit.contains(&"maintenance_started".to_string()) && audit.contains(&"maintenance_ended".to_string()));
        assert!(state.config_dir.join(maintenance::MAINTENANCE_FILE).exists());
    }

    #[test]
    fn starting_maintenance_closes_open_incidents() {
        let state = test_state();
        update_performance_incident(&state, "performance:pc:cpu".into(), "pc", "PC", "cpu", 95.0, 85.0, "%", 3, 1000);
        start_maintenance_for(&state, "pc", "PC", 0, "", 1100).unwrap();
        assert!(state.data.lock().unwrap().incidents.is_empty());
        let history = state.history.lock().unwrap();
        assert_eq!((history.records[0].ended_at, history.records[0].resolution.as_str()), (Some(1100), "maintenance"));
        drop(history);
        assert_eq!(end_maintenance_for(&state, "pc", 1200), Ok(()));
        assert_eq!(end_maintenance_for(&state, "pc", 1200), Err("error.maintenanceNone".into()));
    }

    #[test]
    fn a_ticket_opened_from_an_alert_is_linked_to_its_incident() {
        let state = test_state();
        update_performance_incident(&state, "performance:pc:ram".into(), "pc", "PC", "ram", 95.0, 90.0, "%", 3, 1000);
        let record_id = state.history.lock().unwrap().records[0].id.clone();
        let ticket = create_ticket_for(&state, "pc", "PC", "RAM full", "", "performance:pc:ram", 1100).unwrap();
        assert_eq!((ticket.id, ticket.incident_id.as_str(), ticket.status.as_str()), (1, record_id.as_str(), "open"));
        let manual = create_ticket_for(&state, "pc", "PC", "Keyboard missing", "", "", 1200).unwrap();
        assert_eq!((manual.id, manual.incident_id.as_str()), (2, ""));
        assert!(state.config_dir.join(tickets::TICKETS_FILE).exists());
        assert!(state.data.lock().unwrap().audit.iter().any(|event| event.event_type == "ticket_opened" && event.details == "detail.ticket|1"));
    }

    #[test]
    fn exports_never_leave_the_folder_or_replace_a_file() {
        let dir = std::env::temp_dir().join(format!("veille-parc-export-{}", uuid::Uuid::new_v4().simple()));
        for bad in ["../x.csv", "a/b.csv", ".csv", ".hidden.csv", "x.txt", "x", "é.csv"] { assert_eq!(write_export(&dir, bad, "a").unwrap_err(), "error.exportName", "{bad}"); }
        let first = write_export(&dir, "veille-parc-devices.csv", "a;b\n").unwrap();
        let second = write_export(&dir, "veille-parc-devices.csv", "c;d\n").unwrap();
        assert_eq!(second.file_name().unwrap().to_string_lossy(), "veille-parc-devices (2).csv");
        assert_eq!(fs::read(&first).unwrap(), b"\xEF\xBB\xBFa;b\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn outages_are_kept_in_the_history() {
        let state = test_state();
        let address = start_test_server(&state);
        assert_eq!(post(address, &state.token, &report_body("pc-9", "PC9")), 200);
        // The device stops reporting: the monitor marks it offline 20 s after its last report.
        let last_seen = state.clients.lock().unwrap()["pc-9"].last_seen;
        maintenance(&state, last_seen + 20);
        {
            let history = state.history.lock().unwrap();
            let record = history.records.iter().find(|record| record.device_id == "pc-9").unwrap();
            assert_eq!((record.kind.as_str(), record.started_at, record.ended_at), ("offline", last_seen, None));
        }
        assert_eq!(post(address, &state.token, &report_body("pc-9", "PC9")), 200);
        let history = state.history.lock().unwrap();
        let record = history.records.iter().find(|record| record.device_id == "pc-9").unwrap();
        assert_eq!(record.resolution, "reconnected");
        assert!(record.ended_at.is_some());
        assert!(state.config_dir.join(history::HISTORY_FILE).exists());
    }

    #[test]
    fn performance_incidents_are_kept_in_the_history() {
        let state = test_state();
        update_performance_incident(&state, "performance:pc:cpu".into(), "pc", "PC", "cpu", 90.0, 85.0, "%", 3, 1000);
        update_performance_incident(&state, "performance:pc:cpu".into(), "pc", "PC", "cpu", 97.0, 85.0, "%", 3, 1060);
        update_performance_incident(&state, "performance:pc:cpu".into(), "pc", "PC", "cpu", 40.0, 85.0, "%", 3, 1300);
        let history = state.history.lock().unwrap();
        let record = &history.records[0];
        assert_eq!((record.peak, record.started_at, record.ended_at, record.resolution.as_str()), (97.0, 1000, Some(1300), "recovered"));
    }

    fn get(address: std::net::SocketAddr, path: &str, token: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(address).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write!(stream, "GET {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n").unwrap();
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        let code = response.split_whitespace().nth(1).and_then(|code| code.parse().ok()).unwrap_or(0);
        (code, response.split_once("\r\n\r\n").map(|(_, body)| body.to_owned()).unwrap_or_default())
    }

    #[test]
    fn mobile_overview_requires_access_and_its_own_code() {
        let state = test_state();
        let address = start_test_server(&state);
        let phone = json!({"deviceId": "pixel-1", "metrics": {
            "hostName": "Pixel 8", "osName": "Android 15", "cpuPercent": 0, "cpuCount": 8,
            "ramTotalBytes": 8000, "ramUsedBytes": 4000, "ramPercent": 50, "uptimeSeconds": 60,
            "disks": [], "network": {"connected": true, "interfaces": []},
            "deviceKind": "phone", "batteryPercent": 76, "batteryCharging": false
        }}).to_string();
        assert_eq!(post(address, &state.token, &phone), 200);
        let mobile_token = add_test_phone(&state, "Pixel", 0);
        assert_eq!(get(address, "/api/mobile/overview", &mobile_token).0, 403, "access is off by default");
        state.mobile.lock().unwrap().enabled = true;
        assert_eq!(get(address, "/api/mobile/overview", &state.token).0, 401, "the pairing code must not open the fleet view");
        assert_eq!(get(address, "/api/mobile/overview", "wrong").0, 401);
        let (code, body) = get(address, "/api/mobile/overview", &mobile_token);
        assert_eq!(code, 200);
        let overview: serde_json::Value = serde_json::from_str(&body).unwrap();
        let client = &overview["clients"][0];
        assert_eq!(client["deviceId"], "pixel-1");
        assert_eq!(client["metrics"]["batteryPercent"], 76);
        assert_eq!(client["metrics"]["deviceKind"], "phone");
        assert!(overview["admin"]["hostName"].is_string());
        assert!(overview["admin"].get("batteryPercent").is_none(), "computers do not send phone fields");
        let events: Vec<String> = state.data.lock().unwrap().audit.iter().map(|event| event.event_type.clone()).collect();
        assert_eq!(events.iter().filter(|event| *event == "mobile_auth_failed").count(), 2);
        assert_eq!(events.iter().filter(|event| *event == "mobile_connected").count(), 1);
        assert_eq!(get(address, "/api/mobile/overview", &mobile_token).0, 200);
        let connected = state.data.lock().unwrap().audit.iter().filter(|event| event.event_type == "mobile_connected").count();
        assert_eq!(connected, 1, "polling again soon is not a new connection");
    }

    #[test]
    fn only_local_and_vpn_addresses_count_as_private() {
        let private = ["10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.20", "127.0.0.1", "169.254.10.1", "100.64.0.1", "100.127.255.254", "::1", "fd12:3456::1", "fe80::1", "::ffff:192.168.1.20"];
        let public = ["8.8.8.8", "172.32.0.1", "100.128.0.1", "100.63.255.255", "203.0.113.5", "2001:db8::1", "2a01:e0a::1", "::ffff:8.8.8.8"];
        for ip in private { assert!(is_private_ip(ip.parse().unwrap()), "{ip} is private"); }
        for ip in public { assert!(!is_private_ip(ip.parse().unwrap()), "{ip} is public"); }
    }

    #[test]
    fn phones_outside_the_network_need_remote_access_and_https() {
        let state = test_state();
        let now = now_secs();
        assert_eq!(mobile_overview(&state, "", "203.0.113.5", now, true).1, r#"{"error":"lan-only"}"#, "outsiders do not learn whether phone access is on");
        state.mobile.lock().unwrap().enabled = true;
        let token = format!("Bearer {}", add_test_phone(&state, "Pixel", 0));
        assert_eq!(mobile_overview(&state, &token, "192.168.1.20", now, false).0, 200, "plain HTTP stays available on the local network");
        assert_eq!(mobile_overview(&state, &token, "203.0.113.5", now, true), (403, r#"{"error":"lan-only"}"#.to_string()));
        assert_eq!(mobile_overview(&state, "Bearer wrong", "203.0.113.5", now, true).0, 403, "refused before the code is checked");
        state.mobile.lock().unwrap().allow_remote = true;
        assert_eq!(mobile_overview(&state, &token, "203.0.113.5", now, false), (403, r#"{"error":"https-required"}"#.to_string()));
        assert_eq!(mobile_overview(&state, &token, "203.0.113.5", now, true).0, 200);
        assert_eq!(mobile_overview(&state, "Bearer wrong", "203.0.113.5", now, true).0, 401);
        let failures = state.data.lock().unwrap().audit.iter().filter(|event| event.event_type == "mobile_auth_failed").count();
        assert_eq!(failures, 1, "only the wrong code that reached the check is counted");
        let saved: MobileAccess = serde_json::from_str(r#"{"enabled":true,"token":"0123456789abcdef0123"}"#).unwrap();
        assert!(!saved.allow_remote, "files written by older versions keep remote access off");
    }

    /// Adds a phone the way `add_phone` does and returns its code.
    fn add_test_phone(state: &AdminState, name: &str, expires_at: u64) -> String {
        let code = phones::new_code().unwrap();
        state.mobile.lock().unwrap().phones.push(phones::Phone { id: name.into(), name: name.into(), token_hash: phones::hash(&code), created_at: 0, created_by: "boss".into(), expires_at, last_used: 0, last_ip: String::new() });
        code
    }

    #[test]
    fn each_phone_has_its_own_revocable_code() {
        let state = test_state();
        let now = now_secs();
        state.mobile.lock().unwrap().enabled = true;
        let pixel = format!("Bearer {}", add_test_phone(&state, "Pixel", 0));
        let galaxy = format!("Bearer {}", add_test_phone(&state, "Galaxy", 0));
        let old = format!("Bearer {}", add_test_phone(&state, "Old", now - 1));
        assert_eq!(mobile_overview(&state, &pixel, "192.168.1.20", now, false).0, 200);
        assert_eq!(mobile_overview(&state, &galaxy, "192.168.1.21", now, false).0, 200);
        assert_eq!(mobile_overview(&state, &old, "192.168.1.22", now, false), (401, r#"{"error":"expired"}"#.to_string()));
        {
            let access = state.mobile.lock().unwrap();
            let pixel = access.phones.iter().find(|phone| phone.name == "Pixel").unwrap();
            assert_eq!((pixel.last_used, pixel.last_ip.as_str()), (now, "192.168.1.20"));
        }
        let connected: Vec<String> = state.data.lock().unwrap().audit.iter().filter(|event| event.event_type == "mobile_connected").map(|event| event.details.clone()).collect();
        assert_eq!(connected, ["detail.mobileConnectedAs|Pixel", "detail.mobileConnectedAs|Galaxy"]);
        // Polling again within the session is not logged again.
        mobile_overview(&state, &pixel, "192.168.1.20", now + 10, false);
        assert_eq!(state.data.lock().unwrap().audit.iter().filter(|event| event.event_type == "mobile_connected").count(), 2);
        // Revoking one phone leaves the other working.
        state.mobile.lock().unwrap().phones.retain(|phone| phone.name != "Pixel");
        assert_eq!(mobile_overview(&state, &pixel, "192.168.1.20", now, false).0, 401);
        assert_eq!(mobile_overview(&state, &galaxy, "192.168.1.21", now, false).0, 200);
    }

    #[test]
    fn the_shared_code_of_older_consoles_becomes_a_phone_entry() {
        let dir = std::env::temp_dir().join(format!("veille-phones-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(MOBILE_ACCESS_FILE), r#"{"enabled":true,"token":"0123456789abcdef0123","allowRemote":false}"#).unwrap();
        let access = load_mobile_access(&dir, 42);
        assert!(access.token.is_empty() && access.enabled);
        assert_eq!(access.phones.len(), 1);
        assert_eq!((access.phones[0].name.as_str(), access.phones[0].created_at), (phones::SHARED_CODE_NAME, 42));
        assert_eq!(phones::find_index(&access.phones, "Bearer 0123456789abcdef0123"), Some(0), "phones paired before keep working");
        let saved = fs::read_to_string(dir.join(MOBILE_ACCESS_FILE)).unwrap();
        assert!(!saved.contains("0123456789abcdef0123"), "the code itself is no longer stored");
        assert_eq!(load_mobile_access(&dir, 99).phones.len(), 1, "migrated once");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Accepts exactly one certificate, by SHA-256 fingerprint: what the phone app does.
    #[derive(Debug)]
    struct PinnedCertificate { fingerprint: String, provider: Arc<rustls::crypto::CryptoProvider> }

    impl rustls::client::danger::ServerCertVerifier for PinnedCertificate {
        fn verify_server_cert(&self, end_entity: &rustls::pki_types::CertificateDer<'_>, _: &[rustls::pki_types::CertificateDer<'_>], _: &rustls::pki_types::ServerName<'_>, _: &[u8], _: rustls::pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            if mobile_tls::fingerprint(end_entity) == self.fingerprint { Ok(rustls::client::danger::ServerCertVerified::assertion()) } else { Err(rustls::Error::General("certificate changed".into())) }
        }
        fn verify_tls12_signature(&self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>, dss: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }
        fn verify_tls13_signature(&self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>, dss: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> { self.provider.signature_verification_algorithms.supported_schemes() }
    }

    #[allow(deprecated)]
    fn https_get(address: std::net::SocketAddr, fingerprint: &str, request: &str) -> std::io::Result<String> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = PinnedCertificate { fingerprint: fingerprint.into(), provider: provider.clone() };
        let config = rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap()
            .dangerous().with_custom_certificate_verifier(Arc::new(verifier)).with_no_client_auth();
        let connection = rustls::ClientConnection::new(Arc::new(config), "veille-parc".try_into().unwrap()).map_err(std::io::Error::other)?;
        let mut tls = rustls::StreamOwned::new(connection, TcpStream::connect(address)?);
        tls.write_all(request.as_bytes())?;
        let mut response = String::new();
        tls.read_to_string(&mut response)?;
        Ok(response)
    }

    #[test]
    fn the_fleet_view_is_served_over_https_to_a_pinned_phone() {
        let state = test_state();
        let identity = mobile_tls::load_or_create(&state.config_dir, |path, bytes| write_private(path, bytes)).unwrap();
        let config = mobile_tls::server_config(&identity).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handler_state = state.clone();
        thread::spawn(move || mobile_tls::serve(listener, config, 4, MAX_REPORT_BYTES as usize, move |request| handle_tls_request(&handler_state, request)));
        state.mobile.lock().unwrap().enabled = true;
        let token = add_test_phone(&state, "Pixel", 0);
        let overview = format!("GET /api/mobile/overview HTTP/1.1\r\nHost: veille-parc\r\nAuthorization: Bearer {token}\r\n\r\n");
        let response = https_get(address, &identity.fingerprint, &overview).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        let body = response.split_once("\r\n\r\n").unwrap().1;
        assert!(serde_json::from_str::<serde_json::Value>(body).unwrap()["admin"]["hostName"].is_string());
        let wrong = https_get(address, &identity.fingerprint, "GET /api/mobile/overview HTTP/1.1\r\nAuthorization: Bearer nope\r\n\r\n").unwrap();
        assert!(wrong.starts_with("HTTP/1.1 401 "), "{wrong}");
        // Reports from computers, with the pairing code.
        let body = report_body("pc-tls", "PC-TLS");
        let post = |token: &str, body: &str| https_get(address, &identity.fingerprint, &format!("POST /api/report HTTP/1.1\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{body}", body.len())).unwrap();
        let accepted = post(&state.token, &body);
        assert!(accepted.starts_with("HTTP/1.1 200 "), "{accepted}");
        let client = state.clients.lock().unwrap()["pc-tls"].clone();
        assert!(client.secure && client.online);
        assert!(post("wrong-code", &body).starts_with("HTTP/1.1 401 "));
        assert!(post(&state.token, "{").starts_with("HTTP/1.1 400 "));
        let too_large = https_get(address, &identity.fingerprint, &format!("POST /api/report HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_REPORT_BYTES + 1)).unwrap();
        assert!(too_large.starts_with("HTTP/1.1 413 "), "{too_large}");
        let no_length = https_get(address, &identity.fingerprint, "POST /api/report HTTP/1.1\r\n\r\n").unwrap();
        assert!(no_length.starts_with("HTTP/1.1 411 "), "{no_length}");
        assert!(https_get(address, &identity.fingerprint, "GET /api/report HTTP/1.1\r\n\r\n").unwrap().starts_with("HTTP/1.1 404 "));
        let other_pin = "00:".repeat(31) + "00";
        assert!(https_get(address, &other_pin, &overview).is_err(), "a phone that pinned another certificate refuses this one");
        let routes: Vec<String> = state.data.lock().unwrap().requests.iter().map(|item| item.route.clone()).collect();
        assert!(routes.contains(&"HTTPS /api/mobile/overview".to_string()) && routes.contains(&"HTTPS (other)".to_string()) && routes.contains(&"HTTPS /api/report".to_string()));
    }

    #[test]
    fn plain_http_reports_can_be_refused() {
        let state = test_state();
        let address = start_test_server(&state);
        assert_eq!(post(address, &state.token, &report_body("pc-a", "PCA")), 200);
        assert!(!state.clients.lock().unwrap()["pc-a"].secure);
        state.prefs.lock().unwrap().require_https_reports = true;
        assert_eq!(post(address, &state.token, &report_body("pc-a", "PCA")), 403);
        assert_eq!(check_code("3A:9F:C2:71:0B:5E:D4:18:6A:E0"), "3A9F C271 0B5E D418");
    }

    #[test]
    fn old_reports_and_saved_clients_still_load() {
        let metrics: LocalMetrics = serde_json::from_str(r#"{"hostName":"PC","osName":"Linux","cpuPercent":1,"cpuCount":2,"ramTotalBytes":1,"ramUsedBytes":1,"ramPercent":100,"uptimeSeconds":1,"disks":[],"network":{"connected":true,"interfaces":[]}}"#).unwrap();
        assert!(metrics.device_kind.is_none() && metrics.battery_percent.is_none());
    }

    fn start_test_server(state: &Arc<AdminState>) -> std::net::SocketAddr {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let address = server.server_addr().to_ip().unwrap();
        let state = state.clone();
        thread::spawn(move || serve_requests(state, server));
        address
    }

    fn report_body(device_id: &str, host: &str) -> String {
        json!({"deviceId": device_id, "metrics": {
            "hostName": host, "osName": "Linux", "cpuPercent": 12, "cpuCount": 4,
            "ramTotalBytes": 1000, "ramUsedBytes": 500, "ramPercent": 50, "uptimeSeconds": 60,
            "disks": [], "network": {"connected": true, "interfaces": []}
        }}).to_string()
    }

    fn post(address: std::net::SocketAddr, token: &str, body: &str) -> u16 {
        let mut stream = TcpStream::connect(address).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(stream, "POST /api/report HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        response.split_whitespace().nth(1).and_then(|code| code.parse().ok()).unwrap_or(0)
    }

    #[test]
    fn receiver_accepts_valid_reports_and_rejects_bad_ones() {
        let state = test_state();
        let address = start_test_server(&state);
        assert_eq!(post(address, "mauvais-code", &report_body("pc-1", "PC1")), 401);
        assert_eq!(post(address, &state.token, &"x".repeat(300 * 1024)), 413);
        assert_eq!(post(address, &state.token, "{pas du json"), 400);
        assert_eq!(post(address, &state.token, &report_body("pc-1", "PC1")), 200);
        let clients = state.clients.lock().unwrap();
        assert!(clients.get("pc-1").is_some_and(|client| client.online && client.metrics.host_name == "PC1"));
        assert!(state.clients_dirty.load(Ordering::SeqCst), "une nouvelle connexion doit déclencher l'enregistrement");
    }

    #[test]
    fn slow_client_does_not_block_other_reports() {
        let state = test_state();
        let address = start_test_server(&state);
        // Annonce 1000 octets mais n'en envoie qu'un : avant, toute la file d'attente restait bloquée.
        let mut slow = TcpStream::connect(address).unwrap();
        write!(slow, "POST /api/report HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nContent-Length: 1000\r\n\r\n{{", state.token).unwrap();
        thread::sleep(Duration::from_millis(200));
        let started = Instant::now();
        assert_eq!(post(address, &state.token, &report_body("pc-2", "PC2")), 200);
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(slow);
    }

    #[test]
    fn known_clients_survive_restart_as_offline() {
        let state = test_state();
        let metrics: LocalMetrics = serde_json::from_value(serde_json::from_str::<serde_json::Value>(&report_body("pc-3", "PC3")).unwrap()["metrics"].clone()).unwrap();
        state.clients.lock().unwrap().insert("pc-3".into(), ClientRecord { metrics, last_seen: 42, online: true, source_ip: "10.0.0.3".into(), secure: false });
        state.clients_dirty.store(true, Ordering::SeqCst);
        save_clients_if_dirty(&state);
        let loaded = load_clients(&state.config_dir);
        let client = loaded.get("pc-3").expect("poste rechargé");
        assert!(!client.online);
        assert_eq!((client.last_seen, client.source_ip.as_str()), (42, "10.0.0.3"));
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; assert_eq!(fs::metadata(state.config_dir.join("clients.json")).unwrap().permissions().mode() & 0o777, 0o600); }
    }

    #[test]
    fn device_history_is_downsampled_with_peaks() {
        let state = test_state();
        let mut data = state.data.lock().unwrap();
        for index in 0..1000u64 {
            data.samples.push_back(PerformanceSample {
                timestamp: 10_000 + index, trace_id: String::new(), route: String::new(), app_version: String::new(),
                device_id: "pc".into(), host_name: "PC".into(), cpu_percent: if index == 500 { 99 } else { 10 }, ram_percent: 40, disk_percent: 0, ingest_ms: 0,
            });
        }
        let points = device_history(&data, "pc", 0);
        assert!(points.len() <= HISTORY_MAX_POINTS);
        assert!(points.iter().any(|point| point.cpu_percent == 99), "un pic ne doit pas disparaître au sous-échantillonnage");
        assert!(device_history(&data, "autre", 0).is_empty());
    }

    #[test]
    fn session_required_and_auto_lock() {
        let state = test_state();
        add_user(&state, "admin", Role::Admin);
        assert_eq!(require_auth(&state), Err("auth.required".to_string()));
        state.auth.lock().unwrap().record_success("admin", now_secs());
        assert!(require_auth(&state).is_ok());
        // Idle longer than the 15-minute default: the session closes and the event is logged.
        state.auth.lock().unwrap().session.as_mut().unwrap().last_activity = now_secs() - 16 * 60;
        assert_eq!(require_auth(&state), Err("auth.required".to_string()));
        assert!(state.auth.lock().unwrap().session.is_none());
        assert!(state.data.lock().unwrap().audit.iter().any(|event| event.event_type == "admin_auto_locked"));
        // Auto-lock disabled: idle sessions stay open.
        state.prefs.lock().unwrap().auto_lock_minutes = 0;
        state.auth.lock().unwrap().record_success("admin", now_secs() - 10 * 3600);
        assert!(require_auth(&state).is_ok());
    }

    #[test]
    fn roles_limit_commands_and_changes_apply_at_once() {
        let state = test_state();
        add_user(&state, "boss", Role::Admin);
        add_user(&state, "tech", Role::Technician);
        add_user(&state, "guest", Role::Viewer);
        let sign_in = |name: &str| state.auth.lock().unwrap().record_success(name, now_secs());
        sign_in("guest");
        assert_eq!(require_role(&state, Role::Viewer), Ok("guest".into()));
        assert_eq!(require_role(&state, Role::Technician), Err("error.forbidden".into()));
        sign_in("tech");
        assert!(require_role(&state, Role::Technician).is_ok());
        assert_eq!(require_role(&state, Role::Admin), Err("error.forbidden".into()));
        // Promoted while signed in: the next command already sees the new role.
        change_user(&state, "tech", |user| { user.role = Role::Admin; Ok(()) }).unwrap();
        assert!(require_role(&state, Role::Admin).is_ok());
        // Disabled while signed in: the session ends.
        change_user(&state, "tech", |user| { user.disabled = true; Ok(()) }).unwrap();
        assert_eq!(require_role(&state, Role::Viewer), Err("auth.required".into()));
        assert!(state.auth.lock().unwrap().session.is_none());
    }

    #[test]
    fn a_temporary_password_or_missing_two_factor_blocks_everything_else() {
        let state = test_state();
        add_user(&state, "boss", Role::Admin);
        add_user(&state, "tech", Role::Technician);
        change_user(&state, "tech", |user| { user.must_change_password = true; Ok(()) }).unwrap();
        state.auth.lock().unwrap().record_success("tech", now_secs());
        assert_eq!(require_role(&state, Role::Viewer), Err("auth.mustChangePassword".into()));
        assert_eq!(check_session(&state), Ok(("tech".into(), Role::Technician)), "changing the password stays possible");
        change_user(&state, "tech", |user| { user.must_change_password = false; Ok(()) }).unwrap();
        assert!(require_role(&state, Role::Viewer).is_ok());
        with_accounts(&state, |accounts| { accounts.policy.require_two_factor = true; Ok(()) }).unwrap();
        assert_eq!(require_role(&state, Role::Viewer), Err("auth.twoFactorRequired".into()));
    }

    #[test]
    fn there_is_always_an_active_administrator() {
        let state = test_state();
        add_user(&state, "boss", Role::Admin);
        add_user(&state, "tech", Role::Technician);
        assert_eq!(change_user(&state, "boss", |user| { user.role = Role::Viewer; Ok(()) }), Err("error.lastAdmin".into()));
        assert_eq!(change_user(&state, "boss", |user| { user.disabled = true; Ok(()) }), Err("error.lastAdmin".into()));
        assert_eq!(state.accounts.lock().unwrap().find("boss").unwrap().role, Role::Admin, "a refused change is not kept");
        change_user(&state, "tech", |user| { user.role = Role::Admin; Ok(()) }).unwrap();
        assert!(change_user(&state, "boss", |user| { user.role = Role::Viewer; Ok(()) }).is_ok());
        assert_eq!(account::Accounts::load(&state.config_dir).find("boss").unwrap().role, Role::Viewer, "saved");
    }

    #[test]
    fn the_activity_log_is_read_by_period_and_category_with_its_author() {
        let state = test_state();
        let day = 20_000 * DAY_SECS;
        {
            let mut data = state.data.lock().unwrap();
            push_audit_by(&state.config_dir, &mut data, "boss", "user_created", "", "", "", "detail.userCreated|tech · technician", day + 10);
            push_audit(&state.config_dir, &mut data, "client_connected", "pc-1", "PC-1", "192.168.1.5", "", day + 20);
            push_audit_by(&state.config_dir, &mut data, "tech", "ticket_opened", "pc-1", "PC-1", "", "detail.ticket|1", day + DAY_SECS + 5);
        }
        let (all, truncated) = read_audit(&state.config_dir, day, day + 2 * DAY_SECS, None, 100);
        assert!(!truncated);
        assert_eq!(all.iter().map(|event| event.event_type.as_str()).collect::<Vec<_>>(), ["ticket_opened", "client_connected", "user_created"], "newest first, across days");
        assert_eq!((all[0].user.as_str(), all[1].user.as_str()), ("tech", ""));
        let (security, _) = read_audit(&state.config_dir, day, day + 2 * DAY_SECS, Some("security"), 100);
        assert_eq!(security.len(), 1);
        let (first_day, _) = read_audit(&state.config_dir, day, day + 15, None, 100);
        assert_eq!(first_day.len(), 1);
        let (limited, truncated) = read_audit(&state.config_dir, day, day + 2 * DAY_SECS, None, 2);
        assert_eq!((limited.len(), truncated), (2, true));
        assert_eq!(audit_category("maintenance_started"), "devices");
        assert_eq!(audit_category("backup_created"), "system");
        assert_eq!(audit_category("admin_login_failed"), "security");
        assert_eq!(audit_category("performance_alert"), "alerts");
        // Events from older consoles, without an author, still load.
        let old: AuditEvent = serde_json::from_str(r#"{"id":"a","timestamp":1,"eventType":"admin_login","deviceId":"","deviceName":"admin","sourceIp":"","details":""}"#).unwrap();
        assert_eq!(old.user, "");
    }

    #[test]
    fn notification_language_follows_preference() {
        assert_eq!(metric_label("en", "disk"), "Disk");
        assert_eq!(metric_label("fr", "disk"), "Disque");
        assert_eq!(tr("fr", "a".into(), "b".into()), "b");
        assert_eq!(tr("de", "a".into(), "b".into()), "a");
    }

    #[test]
    fn legacy_settings_file_is_migrated() {
        let state = test_state();
        fs::write(state.config_dir.join("notifications.json"), r#"{"securityWebhook":"https://discord.com/api/webhooks/1/a","offlineWebhook":"","performanceWebhook":"https://example.com/hook","cpuThreshold":80}"#).unwrap();
        let data = load_runtime(&state.config_dir, now_secs(), DEFAULT_AUDIT_RETENTION_DAYS);
        assert_eq!(data.settings.channels.len(), 2);
        assert_eq!(data.settings.cpu_threshold, 80);
        let saved = fs::read_to_string(state.config_dir.join("notifications.json")).unwrap();
        assert!(saved.contains("\"channels\"") && !saved.contains("securityWebhook"), "{saved}");
        // A second load must not duplicate the channels.
        assert_eq!(load_runtime(&state.config_dir, now_secs(), DEFAULT_AUDIT_RETENTION_DAYS).settings.channels.len(), 2);
    }
}
