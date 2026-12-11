# Veille-Parc for Windows

<h1 align="center">Mon Projet</h1>

<p align="center">
  <img width="500" height="460" alt="Eco-tech logo: terminal planet and trees" src="https://github.com/user-attachments/assets/65b1cfd4-4fcb-43ab-8677-51bfb1f73802" />
</p>

*[Version française](README.fr.md)*

> **Windows edition.** This repository contains the admin console packaged for Windows and the Windows client ([`client-windows/`](client-windows/README.md)). Everything is built and tested on Windows by GitHub Actions. The Linux edition is in [Veille-Parc-Linux-Win](https://github.com/llenn-4726/Veille-Parc-Linux-Win), the phone app in [Veille-Parc-Android](https://github.com/llenn-4726/Veille-Parc-Android). All editions use the same protocol: a Windows console can monitor Linux PCs and phones, and the other way round.

Desktop application for monitoring the school's computer fleet. It uses a native Tauri 2 window, a JavaScript interface and a Rust backend. The interface is in English by default; French can be selected on the sign-in screen or in **Settings**.

## Install on Windows

Download the files from the [latest release](https://github.com/llenn-4726/Veille-Parc-Windows/releases/tag/latest):

- **Admin computer:** `Veille-Parc_<version>_x64-setup.exe` (or the `.msi`). Windows 10 and 11 already include the WebView2 runtime the console needs.
- **Each Windows PC to monitor:** `Veille-Parc-Client.exe`, see [the client README](client-windows/README.md).

The files are not code-signed: Windows SmartScreen may show *Windows protected your PC*. Click **More info**, then **Run anyway**.

On the admin computer, allow TCP port 38741 from the local network only. In PowerShell as administrator:

```powershell
New-NetFirewallRule -DisplayName "Veille-Parc" -Direction Inbound -Protocol TCP -LocalPort 38741 -RemoteAddress LocalSubnet -Action Allow
```

## Set up the environment

Install Node.js (with npm), Rust (`rustup`) and the Microsoft C++ Build Tools. The WebView2 runtime is already part of Windows 10 and 11.

## Run in development mode

From the repository root:

```sh
npm install
npm run tauri dev
```

Run `npm install` again after each fresh clone or ZIP download: the `node_modules/` folder is not in the repository. The first launch compiles the Rust part and takes a few minutes.

To build an installer or a binary for the current system:

```sh
npm run tauri build
```

The installers are created in `src-tauri/target/release/bundle/nsis` (`.exe`) and `src-tauri/target/release/bundle/msi` (`.msi`). GitHub Actions does the same on every push to `main` and publishes the files in the `latest` release.

## Administrator account

On first launch, Veille-Parc asks you to create the administrator account (username and password of at least 8 characters). The console, the pairing code and the notification settings stay locked until you sign in.

- The password is stored as an Argon2id hash in `admin-account.json`, readable only by your user on Linux.
- After 5 failed sign-ins, attempts are blocked for 30 seconds, then for twice as long after each new failure (up to 15 minutes).
- The console locks itself after 15 minutes without keyboard or mouse activity. Change the delay, or disable it with 0, in **Settings**. The **Lock** button in the sidebar locks it immediately.
- Sign-ins, failures, sign-outs, automatic locks and password changes appear in the activity log.
- **Forgotten password:** close Veille-Parc, delete `admin-account.json` from the configuration folder, then create a new account. Monitoring data is kept.

The configuration folder is `~/.config/fr.lycee.veilleparc/` on Linux and `%APPDATA%\fr.lycee.veilleparc\` on Windows.

## Features

The application reads the PC name, operating system, CPU/RAM usage, disk volumes (used and free space), interface IP/netmask/MAC addresses and uptime. Click a PC to expand its details: CPU/RAM chart of the last 30 minutes, storage and network. Search accepts a PC name or an IP address. Computers already seen are kept in `clients.json` and reappear as offline when the admin app restarts. Local information is refreshed every four seconds.

## Activity log, performance and alerts

- **Activity log:** client connections and disconnections, source IP, rejected pairing codes, administrator sign-ins and notification failures. Five rejected codes from the same IP within a minute raise a security alert. The log keeps events for 90 days and shows the 10,000 most recent.
- **Performance:** each Linux report is linked to the received route, an application version and a trace ID. Veille-Parc shows CPU, RAM, disk, receive latency P95/P99, throughput and HTTP errors over the last five minutes. Raw measurements are kept for 24 hours; percentiles aggregated per 15-minute slot are kept for 30 days.
- **Performance alerts:** by default, CPU P95 above 85 %, RAM above 90 % or disk above 95 %, or receiver P95 latency above 800 ms for three minutes opens an incident. An HTTP error rate above 2 % for five minutes also raises an alert. Thresholds and durations can be changed in **Notifications**. Returning to normal closes the incident and sends a resolution message if a performance webhook is configured.
- **Notifications:** in **Notifications**, click the app that should receive the alerts: Discord, Slack, Microsoft Teams, Telegram, WhatsApp, phone push notifications (ntfy) or any HTTPS webhook. A setup dialog shows the steps and asks only for what that app needs. For Telegram, **Detect chat** finds the chat ID by itself; for ntfy, a secret topic is generated. Each channel chooses its alerts (security, offline computers, performance), can be tested before saving and can be paused. WhatsApp goes through CallMeBot, a free third-party service, because WhatsApp has no free official API. Messages are sent in the interface language. Links and keys stay in the user configuration folder, with private permissions on Linux. Webhook URLs from earlier versions are converted into channels automatically. When a test fails, the app shows what went wrong in plain words: the service's own reply (for example `Unknown Webhook`), the HTTP status, and a hint on how to fix it (link deleted, wrong token, no Internet access, rate limit…). **Test all channels** lists the result of every active channel. The app logos are bundled with Veille-Parc, so the console looks the same without Internet access (see `ui/public/brands/README.md` for their sources).

## Add a Windows client

The admin application listens for client reports on TCP port `38741` and shows a pairing code in **Pair a client**. The code is created automatically on first launch and kept in the configuration folder. In the firewall, allow this port only from the trusted local network. HTTP reports are not encrypted: do not expose this port to the Internet or to a public network.

The Windows client is in `client-windows/` (see [its README](client-windows/README.md)): double-click `Veille-Parc-Client.exe`, enter the admin IP address and the pairing code, and it starts with Windows from then on. The Linux client is in the [Linux edition](https://github.com/llenn-4726/Veille-Parc-Linux-Win/tree/main/client-linux). Both clients send CPU, RAM, volumes, network status, IP/netmask/MAC and uptime every five seconds. They do not collect files or processes and do not scan the network. After 15 seconds without a report, the computer appears offline. An offline computer can be removed from its details (**Remove this computer from the list**); it reappears if it sends a new report.

Each client is identified by its host name followed by a random ID stored locally: two PCs with the same name (cloned room) appear separately.

## Phone app (Android)

The Android app [Veille-Parc-Android](https://github.com/llenn-4726/Veille-Parc-Android) can show the fleet on a phone and send the phone's own measurements.

- **Fleet view (read-only):** in **Pair a client**, click **Enable phone access**. Enter the address shown (`IP:38741`) and the **phone access code** in the app. This code is separate from the pairing code: the pairing code only lets a device send reports, it does not open the fleet view. Phone access is off by default, can be turned off at any time, and **New code** revokes the old one. Rejected codes are logged and counted like pairing codes.
- **This phone as a client:** enter the pairing code in the app. The phone then appears as a card with a **PHONE** tag showing battery, RAM and storage. Android does not let apps read CPU usage, so phones raise no CPU alerts.

The app talks to `GET /api/mobile/overview` on the same port, with `Authorization: Bearer <phone access code>`. It returns `403` while phone access is off and `401` for a wrong code. On success it returns JSON with `admin` (this computer's metrics), `clients` (same fields as the console), `incidents` and `offlineAfterSecs`. Reports may include the optional fields `deviceKind` (`"phone"`), `batteryPercent` and `batteryCharging`; computers do not send them. Like reports, this uses plain HTTP: keep it on the trusted local network.
