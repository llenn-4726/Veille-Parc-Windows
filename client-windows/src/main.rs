// Veille-Parc client for Windows.
//
// Double-click: a small window asks for the admin IP address and the pairing code, installs
// the client in %LOCALAPPDATA%\Veille-Parc, registers it to start with the Windows session and
// starts the reporting agent in the background. Opening it again shows the agent status and
// lets the user change the settings or uninstall.
//
// `--background` runs the agent: every 5 seconds it sends CPU, RAM, volumes and network
// details to the admin console (POST /api/report, same protocol as the Linux client).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use serde::Serialize;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sysinfo::{Disks, System};

const DEFAULT_PORT: u16 = 38741;
const REPORT_INTERVAL: Duration = Duration::from_secs(5);
const EXE_NAME: &str = "veille-parc-client.exe";
#[cfg(windows)]
const RUN_VALUE: &str = "Veille-Parc Client";

// ---------- Measurements (same JSON as the Linux client) ----------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiskInfo { name: String, mount_point: String, total_bytes: u64, used_bytes: u64, percent: u8 }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NetworkInfo { connected: bool, interfaces: Vec<NetworkAddress> }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NetworkAddress { name: String, ip: String, netmask: String, mac: String }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LocalMetrics {
    host_name: String, os_name: String, cpu_percent: u8, cpu_count: usize,
    ram_total_bytes: u64, ram_used_bytes: u64, ram_percent: u8,
    uptime_seconds: u64, disks: Vec<DiskInfo>, network: NetworkInfo,
    /// Lets the console flag outdated clients (console 0.3.0 and later; older consoles ignore it).
    agent_kind: &'static str, agent_version: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Report<'a> { device_id: &'a str, metrics: LocalMetrics }

fn percent(used: u64, total: u64) -> u8 {
    if total == 0 { 0 } else { ((used as f64 / total as f64) * 100.0).round().clamp(0.0, 100.0) as u8 }
}

fn collect(system: &mut System) -> LocalMetrics {
    system.refresh_cpu_usage();
    system.refresh_memory();
    let ram_total_bytes = system.total_memory();
    let ram_used_bytes = system.used_memory();
    let disks = Disks::new_with_refreshed_list().iter().map(|disk| {
        let total_bytes = disk.total_space();
        let used_bytes = total_bytes.saturating_sub(disk.available_space());
        DiskInfo {
            name: disk.name().to_string_lossy().into_owned(),
            mount_point: disk.mount_point().to_string_lossy().into_owned(),
            total_bytes, used_bytes, percent: percent(used_bytes, total_bytes),
        }
    }).collect();
    let interfaces = NetworkInterface::show().unwrap_or_default().into_iter().filter(|interface| !interface.internal).flat_map(|interface| {
        let mac = interface.mac_addr.clone().unwrap_or_else(|| "Unavailable".into());
        interface.addr.into_iter().filter_map(move |addr| {
            let ip = addr.ip();
            if ip.is_loopback() || ip.is_unspecified() { return None; }
            Some(NetworkAddress {
                name: interface.name.clone(), ip: ip.to_string(),
                netmask: addr.netmask().map(|mask| mask.to_string()).unwrap_or_else(|| "Unavailable".into()),
                mac: mac.clone(),
            })
        })
    }).collect();
    let connected = default_net::get_default_interface().map(|interface| interface.is_up() && interface.gateway.is_some()).unwrap_or(false);
    LocalMetrics {
        host_name: System::host_name().unwrap_or_else(|| "Windows PC".into()),
        os_name: System::long_os_version().or_else(System::name).unwrap_or_else(|| "Windows".into()),
        cpu_percent: system.global_cpu_usage().round().clamp(0.0, 100.0) as u8,
        cpu_count: system.cpus().len(),
        ram_total_bytes, ram_used_bytes, ram_percent: percent(ram_used_bytes, ram_total_bytes),
        uptime_seconds: System::uptime(), disks,
        network: NetworkInfo { connected, interfaces },
        agent_kind: "windows", agent_version: env!("CARGO_PKG_VERSION"),
    }
}

// ---------- Language ----------

/// French when Windows is set to French, English otherwise.
fn is_french() -> bool {
    sys_locale::get_locale().is_some_and(|locale| locale.to_lowercase().starts_with("fr"))
}

fn tr(en: &str, fr: &str) -> String { if is_french() { fr.to_owned() } else { en.to_owned() } }

// ---------- Files ----------

/// %LOCALAPPDATA%\Veille-Parc: per-user folder, private to the user by default on Windows.
/// On other systems (development only) a folder under the home directory is used.
fn data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("Veille-Parc")
}

struct Paths { dir: PathBuf, exe: PathBuf, config: PathBuf, status: PathBuf, device_id: PathBuf, lock: PathBuf }

impl Paths {
    fn new() -> Self {
        let dir = data_dir();
        Self {
            exe: dir.join(EXE_NAME), config: dir.join("client.conf"), status: dir.join("status.txt"),
            device_id: dir.join("device-id.txt"), lock: dir.join("agent.lock"), dir,
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
struct Config { server_ip: String, token: String, port: u16 }

fn parse_config(contents: &str) -> Result<Config, String> {
    let (mut server_ip, mut token, mut port) = (String::new(), String::new(), DEFAULT_PORT);
    for line in contents.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        if let Some((key, value)) = line.split_once('=') {
            match key.trim() {
                "server_ip" => server_ip = value.trim().to_owned(),
                "token" => token = value.trim().to_owned(),
                "port" => port = value.trim().parse().map_err(|_| tr("Invalid port.", "Port invalide."))?,
                _ => {}
            }
        }
    }
    validate_config(Config { server_ip, token, port })
}

fn validate_config(config: Config) -> Result<Config, String> {
    config.server_ip.parse::<std::net::Ipv4Addr>()
        .map_err(|_| tr("Enter the local IPv4 address of the admin computer (for example 192.168.1.20).", "Entre l’adresse IPv4 locale de l’ordinateur admin (par exemple 192.168.1.20)."))?;
    if config.token.trim().len() < 16 { return Err(tr("The pairing code looks incomplete.", "Le code d’association semble incomplet.")); }
    if config.port == 0 { return Err(tr("The port must be between 1 and 65535.", "Le port doit être compris entre 1 et 65535.")); }
    Ok(config)
}

fn load_config(path: &Path) -> Result<Config, String> {
    parse_config(&std::fs::read_to_string(path).map_err(|error| error.to_string())?)
}

fn save_config(path: &Path, config: &Config) -> std::io::Result<()> {
    std::fs::write(path, format!("server_ip={}\ntoken={}\nport={}\n", config.server_ip, config.token, config.port))
}

/// Stable ID for this PC: host name + random part, so cloned PCs with the same name
/// appear separately. A new ID is created if the host name changes.
fn device_id(path: &Path) -> String {
    let host: String = System::host_name().unwrap_or_else(|| "windows-client".into()).chars().filter(|c| !c.is_whitespace()).take(100).collect();
    let saved = std::fs::read_to_string(path).ok().and_then(|text| text.trim().split_once(' ').map(|(id, name)| (id.to_owned(), name.to_owned())));
    let id = match saved {
        Some((id, name)) if name == host && id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit()) => id,
        _ => {
            let id = uuid::Uuid::new_v4().simple().to_string();
            let _ = std::fs::write(path, format!("{id} {host}\n"));
            id
        }
    };
    format!("{host}-{}", &id[..8])
}

fn now_secs() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }

/// Last result of the agent, read by the window: "ok <time>" or "error <time> <message>".
fn write_status(path: &Path, result: &Result<(), String>) {
    let line = match result { Ok(()) => format!("ok {}", now_secs()), Err(error) => format!("error {} {error}", now_secs()) };
    let _ = std::fs::write(path, line);
}

enum AgentStatus { NotInstalled, Waiting, Ok(u64), Error(String) }

fn read_status(paths: &Paths) -> AgentStatus {
    if !paths.config.exists() { return AgentStatus::NotInstalled; }
    let Ok(text) = std::fs::read_to_string(&paths.status) else { return AgentStatus::Waiting; };
    let mut parts = text.trim().splitn(3, ' ');
    let (kind, time) = (parts.next().unwrap_or(""), parts.next().and_then(|value| value.parse().ok()).unwrap_or(0));
    match kind {
        "ok" => AgentStatus::Ok(time),
        "error" => AgentStatus::Error(parts.next().unwrap_or("").to_owned()),
        _ => AgentStatus::Waiting,
    }
}

// ---------- Installation (Windows session start-up) ----------

/// Copies this program to %LOCALAPPDATA%\Veille-Parc. A running .exe cannot be overwritten on
/// Windows but it can be renamed, so an older copy is moved aside first.
fn install_executable(paths: &Paths) -> Result<(), String> {
    std::fs::create_dir_all(&paths.dir).map_err(|error| error.to_string())?;
    let current = std::env::current_exe().map_err(|error| error.to_string())?;
    let same = std::fs::canonicalize(&current).ok().zip(std::fs::canonicalize(&paths.exe).ok()).is_some_and(|(a, b)| a == b);
    if same { return Ok(()); }
    if paths.exe.exists() {
        let old = paths.dir.join("veille-parc-client.old");
        let _ = std::fs::remove_file(&old);
        std::fs::rename(&paths.exe, &old).map_err(|error| error.to_string())?;
    }
    std::fs::copy(&current, &paths.exe).map(|_| ()).map_err(|error| error.to_string())
}

#[cfg(windows)]
fn set_autostart(paths: &Paths, enabled: bool) -> Result<(), String> {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
    let run = winreg::RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(r"Software\Microsoft\Windows\CurrentVersion\Run", KEY_SET_VALUE)
        .map_err(|error| error.to_string())?;
    if enabled {
        run.set_value(RUN_VALUE, &format!("\"{}\" --background", paths.exe.display())).map_err(|error| error.to_string())
    } else {
        match run.delete_value(RUN_VALUE) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.to_string()),
            _ => Ok(()),
        }
    }
}

#[cfg(not(windows))]
fn set_autostart(_paths: &Paths, _enabled: bool) -> Result<(), String> { Ok(()) }

fn start_background(paths: &Paths) -> Result<(), String> {
    let mut command = std::process::Command::new(&paths.exe);
    command.arg("--background").stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        command.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }
    command.spawn().map(|_| ()).map_err(|error| error.to_string())
}

fn install_and_start(paths: &Paths, config: &Config) -> Result<(), String> {
    install_executable(paths)?;
    save_config(&paths.config, config).map_err(|error| error.to_string())?;
    let _ = std::fs::remove_file(&paths.status);
    set_autostart(paths, true)?;
    // If an agent is already running, the new one exits at once and the running one
    // picks up the new settings at its next report.
    start_background(paths)
}

/// Removes the start-up entry and the settings. The running agent notices that its
/// settings are gone and stops on its own.
fn uninstall(paths: &Paths) -> Result<(), String> {
    set_autostart(paths, false)?;
    for path in [&paths.config, &paths.status] {
        if let Err(error) = std::fs::remove_file(path) {
            if error.kind() != std::io::ErrorKind::NotFound { return Err(error.to_string()); }
        }
    }
    Ok(())
}

// ---------- Agent ----------

fn send_report(config: &Config, report: &Report) -> Result<(), String> {
    let address = format!("{}:{}", config.server_ip, config.port).to_socket_addrs().map_err(|error| error.to_string())?
        .next().ok_or_else(|| tr("Invalid admin address", "Adresse admin invalide"))?;
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(3))
        .map_err(|error| tr(&format!("Admin computer unreachable ({error})"), &format!("Ordinateur admin injoignable ({error})")))?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let body = serde_json::to_vec(report).map_err(|error| error.to_string())?;
    // Headers and body in one write: a single packet, nothing left half-sent if the server answers early.
    let mut request = format!("POST /api/report HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", config.token, body.len()).into_bytes();
    request.extend_from_slice(&body);
    stream.write_all(&request).map_err(|error| error.to_string())?;
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    let status = response.split_whitespace().nth(1).unwrap_or("");
    match status {
        "200" => Ok(()),
        "401" => Err(tr("Pairing code refused by the admin computer", "Code d’association refusé par l’ordinateur admin")),
        "" => Err(tr("No answer from the admin computer", "Pas de réponse de l’ordinateur admin")),
        other => Err(format!("HTTP {other}")),
    }
}

fn modified(path: &Path) -> Option<SystemTime> { std::fs::metadata(path).and_then(|meta| meta.modified()).ok() }

fn run_agent(paths: &Paths) {
    let _ = std::fs::create_dir_all(&paths.dir);
    // Only one agent per session: the lock is released by Windows when the process ends.
    let Ok(lock) = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&paths.lock) else { return; };
    if lock.try_lock().is_err() { return; }
    let _ = std::fs::remove_file(paths.dir.join("veille-parc-client.old"));
    let Ok(mut config) = load_config(&paths.config) else { return; };
    let mut config_time = modified(&paths.config);
    let device_id = device_id(&paths.device_id);
    let mut system = System::new_all();
    std::thread::sleep(Duration::from_millis(250));
    loop {
        if !paths.config.exists() { return; }
        let current = modified(&paths.config);
        if current != config_time {
            config_time = current;
            if let Ok(updated) = load_config(&paths.config) { config = updated; }
        }
        let result = send_report(&config, &Report { device_id: &device_id, metrics: collect(&mut system) });
        write_status(&paths.status, &result);
        std::thread::sleep(REPORT_INTERVAL);
    }
}

// ---------- Window ----------

const ACCENT: egui::Color32 = egui::Color32::from_rgb(0x2e, 0x8b, 0x57);
const DANGER: egui::Color32 = egui::Color32::from_rgb(0xb5, 0x53, 0x3f);
const MUTED: egui::Color32 = egui::Color32::from_rgb(0x7d, 0x8b, 0x82);
const TEXT: egui::Color32 = egui::Color32::from_rgb(0x1c, 0x26, 0x20);

struct SetupApp { paths: Paths, ip: String, token: String, message: Option<(bool, String)>, installed: bool }

impl SetupApp {
    fn new(paths: Paths) -> Self {
        let previous = load_config(&paths.config).ok();
        Self {
            installed: previous.is_some(),
            ip: previous.as_ref().map(|config| config.server_ip.clone()).unwrap_or_default(),
            token: previous.map(|config| config.token).unwrap_or_default(),
            message: None, paths,
        }
    }

    fn save(&mut self) {
        let config = Config { server_ip: self.ip.trim().to_owned(), token: self.token.trim().to_owned(), port: DEFAULT_PORT };
        self.message = Some(match validate_config(config).and_then(|config| install_and_start(&self.paths, &config)) {
            Ok(()) => { self.installed = true; (true, tr("Saved. The client now runs in the background and starts with Windows.", "Enregistré. Le client tourne en arrière-plan et démarre avec Windows.")) }
            Err(error) => (false, error),
        });
    }

    fn uninstall(&mut self) {
        self.message = Some(match uninstall(&self.paths) {
            Ok(()) => { self.installed = false; (true, tr("Uninstalled. The client has stopped and will no longer start with Windows.", "Désinstallé. Le client est arrêté et ne démarrera plus avec Windows.")) }
            Err(error) => (false, error),
        });
    }

    fn status_line(&self) -> (egui::Color32, String) {
        match read_status(&self.paths) {
            AgentStatus::NotInstalled => (MUTED, tr("Not set up yet.", "Pas encore configuré.")),
            AgentStatus::Waiting => (MUTED, tr("Starting…", "Démarrage…")),
            AgentStatus::Ok(time) if now_secs().saturating_sub(time) <= 20 => (ACCENT, tr("Connected: measurements sent every 5 seconds.", "Connecté : mesures envoyées toutes les 5 secondes.")),
            AgentStatus::Ok(_) => (MUTED, tr("The agent is not running. Click Save and start.", "L’agent ne tourne pas. Clique sur Enregistrer et démarrer.")),
            AgentStatus::Error(error) => (DANGER, error),
        }
    }
}

impl eframe::App for SetupApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        ctx.request_repaint_after(Duration::from_secs(1));
        egui::Frame::new().fill(egui::Color32::WHITE).inner_margin(26.0).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            ui.spacing_mut().item_spacing.y = 8.0;
            ui.label(egui::RichText::new(tr("Pair this computer with Veille-Parc", "Associer cet ordinateur à Veille-Parc")).size(19.0).strong().color(TEXT));
            ui.label(egui::RichText::new(tr("On the admin computer, open Veille-Parc → Pair a client, then enter the IP address and the pairing code shown there.", "Sur l’ordinateur admin, ouvre Veille-Parc → Associer un client, puis saisis l’adresse IP et le code d’association affichés.")).color(MUTED));
            ui.add_space(10.0);
            ui.label(egui::RichText::new(tr("Admin IP address", "Adresse IP admin")).strong().color(TEXT));
            ui.add(egui::TextEdit::singleline(&mut self.ip).hint_text("192.168.1.20").desired_width(f32::INFINITY).margin(egui::vec2(8.0, 6.0)));
            ui.label(egui::RichText::new(tr("Pairing code", "Code d’association")).strong().color(TEXT));
            ui.add(egui::TextEdit::singleline(&mut self.token).password(true).hint_text(tr("Code shown on the admin computer", "Code affiché sur l’ordinateur admin")).desired_width(f32::INFINITY).margin(egui::vec2(8.0, 6.0)));
            ui.label(egui::RichText::new(tr(&format!("TCP port {DEFAULT_PORT} must be allowed between the two computers."), &format!("Le port TCP {DEFAULT_PORT} doit être autorisé entre les deux ordinateurs."))).small().color(MUTED));
            ui.add_space(6.0);
            let (color, text) = self.status_line();
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("●").color(color));
                ui.label(egui::RichText::new(text).color(color));
            });
            if let Some((ok, message)) = &self.message {
                ui.label(egui::RichText::new(message).color(if *ok { ACCENT } else { DANGER }));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let save = egui::Button::new(egui::RichText::new(tr("Save and start", "Enregistrer et démarrer")).color(egui::Color32::WHITE).strong()).fill(ACCENT).min_size(egui::vec2(0.0, 32.0));
                if ui.add(save).clicked() { self.save(); }
                if ui.add(egui::Button::new(tr("Close", "Fermer")).min_size(egui::vec2(0.0, 32.0))).clicked() { ctx.send_viewport_cmd(egui::ViewportCommand::Close); }
                if self.installed {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(egui::Button::new(egui::RichText::new(tr("Uninstall", "Désinstaller")).color(DANGER)).min_size(egui::vec2(0.0, 32.0))).clicked() { self.uninstall(); }
                    });
                }
            });
        });
    }
}

fn run_window(paths: Paths) {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(tr("Veille-Parc Client", "Veille-Parc Client"))
            .with_inner_size([520.0, 400.0])
            .with_resizable(false),
        ..Default::default()
    };
    let _ = eframe::run_native("Veille-Parc Client", options, Box::new(|cc| {
        cc.egui_ctx.set_visuals(egui::Visuals::light());
        Ok(Box::new(SetupApp::new(paths)))
    }));
}

fn main() {
    let paths = Paths::new();
    if std::env::args().any(|arg| arg == "--background") { run_agent(&paths); } else { run_window(paths); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trip_and_validation() {
        let config = parse_config("# comment\nserver_ip=192.168.1.20\ntoken=0123456789abcdef0123\nport=38741\n").unwrap();
        assert_eq!(config, Config { server_ip: "192.168.1.20".into(), token: "0123456789abcdef0123".into(), port: 38741 });
        assert!(parse_config("server_ip=admin-pc\ntoken=0123456789abcdef0123").is_err());
        assert!(parse_config("server_ip=192.168.1.20\ntoken=short").is_err());
        assert!(parse_config("server_ip=192.168.1.20\ntoken=0123456789abcdef0123\nport=0").is_err());
    }

    #[test]
    fn device_id_is_stable_per_host() {
        let path = std::env::temp_dir().join(format!("vp-device-{}", uuid::Uuid::new_v4().simple()));
        let first = device_id(&path);
        assert_eq!(first, device_id(&path));
        assert!(first.len() > 9);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn report_matches_the_console_format() {
        let mut system = System::new_all();
        let value = serde_json::to_value(Report { device_id: "pc-1", metrics: collect(&mut system) }).unwrap();
        for key in ["hostName", "osName", "cpuPercent", "cpuCount", "ramTotalBytes", "ramUsedBytes", "ramPercent", "uptimeSeconds", "disks", "network"] {
            assert!(value["metrics"].get(key).is_some(), "missing {key}");
        }
        assert_eq!(value["deviceId"], "pc-1");
        assert_eq!((value["metrics"]["agentKind"].as_str(), value["metrics"]["agentVersion"].as_str()), (Some("windows"), Some(env!("CARGO_PKG_VERSION"))));
    }

    #[test]
    fn report_is_accepted_by_a_server() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // Read the whole request (headers + Content-Length bytes) before answering, like a real server.
            let mut data = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let size = stream.read(&mut chunk).unwrap();
                if size == 0 { break; }
                data.extend_from_slice(&chunk[..size]);
                let text = String::from_utf8_lossy(&data).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head.lines().find_map(|line| line.strip_prefix("Content-Length: ")).and_then(|value| value.trim().parse::<usize>().ok()).unwrap_or(0);
                    if body.len() >= length { break; }
                }
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();
            String::from_utf8_lossy(&data).to_string()
        });
        let config = Config { server_ip: "127.0.0.1".into(), token: "0123456789abcdef0123".into(), port };
        let mut system = System::new_all();
        send_report(&config, &Report { device_id: "pc-1", metrics: collect(&mut system) }).unwrap();
        let request = server.join().unwrap();
        assert!(request.starts_with("POST /api/report HTTP/1.1"));
        assert!(request.contains("Authorization: Bearer 0123456789abcdef0123"));
    }
}
