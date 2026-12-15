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

Encrypted reports (Windows client 0.5, Linux client 0.4, Android app 1.2 and later) and the phone app use the HTTPS endpoint on port 38742 (see [Add a Windows client](#add-a-windows-client) and [Phone app](#phone-app-android)). To allow it from the local network:

```powershell
New-NetFirewallRule -DisplayName "Veille-Parc HTTPS" -Direction Inbound -Protocol TCP -LocalPort 38742 -RemoteAddress LocalSubnet -Action Allow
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

## Accounts and roles

On first launch, Veille-Parc asks you to create the first administrator account. The console, the pairing code and the notification settings stay locked until you sign in. Administrators then add one account per person in **Settings → Users**, so the activity log shows who did what.

| Role | Can |
| --- | --- |
| Viewer | See the fleet, indicators, alerts, tickets and performance; export CSV files |
| Technician | Also edit inventory sheets, start or end maintenance, open and close tickets, see the pairing code |
| Administrator | Everything, including users, security policy, notifications, phone access, service level targets, auto-lock and the activity log |

The interface hides what a role cannot use, and the console refuses the command anyway. A role change, a disabled or a deleted account applies at the next action, without signing out.

- **New accounts:** the administrator chooses the role and a temporary password (**Generate** draws a random one). The user must replace it at the first sign-in before using the console. **Password** sets a new temporary password for a user who forgot theirs, and **Reset 2FA** removes the authenticator app of a user who lost their phone.
- **Password policy:** at least 12 characters by default (10 to 64 in **Settings → Security policy**). Common passwords ("Password2024!", "azertyuiop…"), passwords that contain the username, digits only, runs such as "abcdef" or "123456" and too few different characters are refused. A new password must differ from the current one.
- **Two-factor authentication mandatory (optional policy):** accounts without an authenticator app must link one at their next sign-in. An administrator can turn it on only after turning it on for their own account, and nobody can then turn theirs off.
- **Lockouts:** after 5 failed sign-ins on the console, attempts are blocked for 30 seconds, then twice as long after each new failure (up to 15 minutes). After 10 failures in a row, the account itself is locked for 30 minutes, even after a restart; **Unlock** lifts it.
- **Always one administrator:** the last active administrator cannot be demoted, disabled or deleted, and nobody can disable or delete their own account.
- Passwords are stored as Argon2id hashes in `accounts.json`, readable only by your user on Linux. A console from before version 0.4 turns its `admin-account.json` into the first administrator account at the first start.
- The console locks itself after 15 minutes without keyboard or mouse activity. Change the delay, or disable it with 0, in **Settings**. The **Lock** button in the sidebar locks it immediately.
- **Two-factor authentication:** in **Settings**, **Turn on two-factor authentication** shows a QR code to scan with an authenticator app (Google Authenticator, Microsoft Authenticator, Authy, FreeOTP…), then asks for a first code. Signing in then needs the password and the 6-digit code of the app. Ten single-use recovery codes are shown once, to sign in without the phone; **New recovery codes** replaces them. Turning 2FA off needs the password and a code. Codes follow RFC 6238 (30 seconds, one step of clock drift allowed); a code cannot be used twice, and a wrong code counts as a failed sign-in. The secret is kept in `accounts.json`; only a hash of each recovery code is kept.
- Sign-ins, failures, sign-outs, automatic locks, account locks, password and two-factor changes, and every change to users or to the security policy appear in the activity log.
- **Forgotten password:** ask an administrator for a temporary one. If no administrator can sign in, close Veille-Parc, delete `accounts.json` from the configuration folder, then create a new account. Monitoring data is kept.

**Appearance:** **Settings → Appearance** chooses the theme (System, which follows the light or dark mode of the computer, Light or Dark) and the accent colour (green, blue, violet, orange, pink, teal). The choice is saved with the console preferences and also applies to the sign-in screen.

The configuration folder is `~/.config/fr.lycee.veilleparc/` on Linux and `%APPDATA%\fr.lycee.veilleparc\` on Windows.

## Features

The application reads the PC name, operating system, CPU/RAM usage, disk volumes (used and free space), interface IP/netmask/MAC addresses and uptime. Click a PC to expand its details: CPU/RAM chart of the last 30 minutes, storage and network. Search accepts a PC name or an IP address. Computers already seen are kept in `clients.json` and reappear as offline when the admin app restarts. Local information is refreshed every four seconds.

## Locations, inventory and incident history

- **Locations:** open a PC and click **Edit details** to place it in a location (for example Room 101, Library, Office). The location appears next to the PC name. The **All locations** menu filters the computer list, the alerts and the incident history; it also offers **No location**.
- **Inventory record:** the same dialog stores the owner or department, the inventory number, the purchase date, the end of warranty and free notes. The expanded PC shows this record. A tag warns when the warranty ends within 60 days or has expired. Records are kept in `devices.json`, with private permissions on Linux, and each change is written to the activity log.
- **Incident history:** under the active alerts, **Incident history** lists past outages and performance incidents over 7 days, 30 days, 90 days or 12 months. It shows the number of incidents, the time offline, the mean duration and the incidents still open, then a summary per PC (how often it fails, how long it stays down) and every incident with its worst value, its duration and how it ended (back to normal, reconnected, removed from the list, console restarted). An outage starts at the last report received. Incidents are kept for 12 months in `incident-history.json`. The expanded PC also shows its count of incidents and its time offline over the last 30 days.

## Interventions, maintenance and CSV export

- **Interventions:** the **Interventions** page lists tickets per PC: the problem, the action taken, who opened and closed the ticket and when. In the alert center, **Open a ticket** creates a ticket already filled in and linked to the alert; the alert then shows **Ticket #n open**, and the incident history shows the ticket number next to the incident. A ticket can also be opened from an expanded PC (**New intervention**) or from the Interventions page. Closing a ticket requires the action taken; a closed ticket can be reopened. Tickets are kept in `tickets.json` and every opening or closing is written to the activity log.
- **Maintenance mode:** in an expanded PC, **Start maintenance** suspends its outage and performance alerts for 1 hour, 4 hours, 8 hours, 1 day, 1 week or until you end it, with an optional reason. During maintenance the PC raises no alert, sends no notification and adds nothing to the incident history; its status shows **Maintenance**. Starting maintenance closes the PC's open incidents. When the window ends, alerts come back by themselves; if the PC is still offline, a new outage starts at that moment. Windows are kept in `maintenance.json`.
- **CSV export:** **Export CSV** saves a file in the Downloads folder: the computer list (status, last report, metrics, inventory record, incidents and time offline over 30 days), the incident history, the tickets, or the 15-minute metrics of the last 24 hours, 7 days or 30 days (**Performance** page). Each export follows the filters of the page (location, search, period, ticket status). Files use the separators of the interface language (French: `;` and decimal comma) and start with a UTF-8 byte order mark, so spreadsheet programs read accents correctly. Text that would run as a formula in a spreadsheet is written as plain text.

## Key indicators and service levels

**Indicators** shows the fleet over the last 7, 30 or 90 days, each figure compared with the period just before:

- **Availability:** share of device time without an outage.
- **MTTR** (mean time to restore): average length of the outages that ended in the period.
- **MTBF** (mean time between failures): device time without an outage divided by the number of outages.
- **Incidents per week:** outages and performance incidents.
- **Open tickets** and **ticket resolution:** average time between opening and closing a ticket.

The figures cover the devices in the list now. Time in planned maintenance raises no incident, so it counts as available.

Each location can have a **service level**: an availability target (for example 99.5 %) and a time to restore an outage (for example 4 hours). A location meets its service level when it reaches the target and every outage was restored in time. Targets are kept in `sla.json`, and every change is written to the activity log.

## Client versions

Each client sends its kind and version with its reports (Linux client 0.3.0 or later, Windows client 0.4.0 or later, Android app 1.1.0 or later). An expanded PC shows its client and version under **Client**. A PC is flagged **Outdated client** when its version is older than the newest one known to the console or seen in the fleet, or when the client is too old to send its version. A notice above the computer list counts the PCs to update and gives the latest version of each client. The **Performance** page shows the client version of each PC, and the computer CSV export has the client, its version and whether it is up to date.

## Activity log, performance and alerts

- **Activity log:** sign-ins and failures, every change made in the console with the account that made it, client connections and disconnections, source IP, rejected pairing codes, notifications, exports and backups. Filter by period (24 hours to the whole log), category (security and accounts, computers, alerts, interventions, exports and backups) and free text; **Export CSV** saves every matching event, with its date, user, computer, IP, detail and event code. Five rejected codes from the same IP within a minute raise a security alert. The log is kept for 90 days by default; choose 30 days to 2 years under the table. The activity log is for administrators only.
- **Encrypted backup:** **Settings → Encrypted backup** saves accounts, settings, paired computers, inventory, tickets, incident history, service levels, the phone certificate and the activity log into one `.vpbackup` file in the Downloads folder. The file is encrypted with a password you choose (Argon2id key derivation, ChaCha20-Poly1305): without the password it reveals nothing, and a modified file is refused. **Restore and restart** asks for the backup password and your own password, checks the file, then restarts the console with the restored data; the files it replaces are kept in `before-restore-<time>/` in the configuration folder. Measurements (rebuilt within a day) are not part of the backup.
- **Performance:** each report is linked to the received route, the client version and a trace ID. Veille-Parc shows CPU, RAM, disk, receive latency P95/P99, throughput and HTTP errors over the last five minutes. Raw measurements are kept for 24 hours; percentiles aggregated per 15-minute slot are kept for 30 days.
- **Performance alerts:** by default, CPU P95 above 85 %, RAM above 90 % or disk above 95 %, or receiver P95 latency above 800 ms for three minutes opens an incident. An HTTP error rate above 2 % for five minutes also raises an alert. Thresholds and durations can be changed in **Notifications**. Returning to normal closes the incident and sends a resolution message if a performance webhook is configured.
- **Notifications:** in **Notifications**, click the app that should receive the alerts: Discord, Slack, Microsoft Teams, Telegram, WhatsApp, phone push notifications (ntfy) or any HTTPS webhook. A setup dialog shows the steps and asks only for what that app needs. For Telegram, **Detect chat** finds the chat ID by itself; for ntfy, a secret topic is generated. Each channel chooses its alerts (security, offline computers, performance), can be tested before saving and can be paused. WhatsApp goes through CallMeBot, a free third-party service, because WhatsApp has no free official API. Messages are sent in the interface language. Links and keys stay in the user configuration folder, with private permissions on Linux. Webhook URLs from earlier versions are converted into channels automatically. When a test fails, the app shows what went wrong in plain words: the service's own reply (for example `Unknown Webhook`), the HTTP status, and a hint on how to fix it (link deleted, wrong token, no Internet access, rate limit…). **Test all channels** lists the result of every active channel. The app logos are bundled with Veille-Parc, so the console looks the same without Internet access (see `ui/public/brands/README.md` for their sources).

## Add a Windows client

The admin application shows a pairing code in **Pair a client**. The code is created automatically on first launch and kept in the configuration folder. Reports arrive over HTTPS on TCP port `38742`, with the console's own certificate, also used by the phone app (see [Phone app](#phone-app-android)), and over plain HTTP on `38741` for older clients. In the firewall, allow both ports only from the trusted local network, never from the Internet.

**Encrypted reports:** **Pair a client → Encrypted reports** shows the HTTPS port, the certificate fingerprint and a 16-character **check code** (its first 8 bytes). Typed into a client at pairing, the check code makes it accept only this console's certificate; without it, the client trusts the first certificate it sees and keeps it. Linux 0.4, Windows 0.5 and Android 1.2 clients and later report over HTTPS; an expanded PC shows whether its reports are encrypted, and the section counts the computers still on plain HTTP. **Refuse reports over plain HTTP** then makes HTTPS mandatory. Older clients stop reporting until they are updated.

The Windows client is in `client-windows/` (see [its README](client-windows/README.md)): double-click `Veille-Parc-Client.exe`, enter the admin IP address, the pairing code and the check code, and it starts with Windows from then on. The Linux client is in the [Linux edition](https://github.com/llenn-4726/Veille-Parc-Linux-Win/tree/main/client-linux). Both clients send CPU, RAM, volumes, network status, IP/netmask/MAC and uptime every five seconds. They do not collect files or processes and do not scan the network. After 15 seconds without a report, the computer appears offline. An offline computer can be removed from its details (**Remove this computer from the list**); it reappears if it sends a new report.

Each client is identified by its host name followed by a random ID stored locally: two PCs with the same name (cloned room) appear separately.

## Phone app (Android)

The Android app [Veille-Parc-Android](https://github.com/llenn-4726/Veille-Parc-Android) can show the fleet on a phone and send the phone's own measurements.

- **Fleet view (read-only), one code per phone:** in **Pair a client**, click **Enable phone access**, then **Add a phone**. Give it a name and a validity (30 days, 90 days, 1 year or no expiry). The console shows the phone's own code once, with a QR code of a `veilleparc://pair` link holding the address, the code and the certificate fingerprint. The app (1.2 and later) scans it or opens the link and connects over HTTPS straight away. The list shows each phone with who added it, when it was last used and from which IP, and its expiry date. **Revoke** stops one phone's code at once without touching the others. Only a SHA-256 hash of each code is kept. The phone codes are separate from the pairing code, which only lets a device send reports. Phone access is off by default and can be turned off at any time. Rejected codes are logged and counted like pairing codes; an expired code gets `401` with `{"error":"expired"}`. The shared code of consoles before 0.4 appears as **Shared code (before 0.4)** until it is revoked.
- **Encrypted connection (HTTPS):** the console also serves the fleet view over HTTPS on port `38742`, with a certificate it creates on first start. **Pair a client** shows the HTTPS address and the certificate's SHA-256 fingerprint. The app (version 1.1 and later) shows the fingerprint at the first connection and then refuses any other certificate.
- **Outside the local network:** by default, the fleet view only answers phones on the local network or a VPN (WireGuard, Tailscale). **Allow phones outside the local network** opens it to other networks, over HTTPS only. A VPN is safer than opening a port on the router. See [Remote access](docs/remote-access.md) for the network rules, the threat model and the next steps.
- **This phone as a client:** enter the pairing code in the app. The phone then appears as a card with a **PHONE** tag showing battery, RAM and storage. Android does not let apps read CPU usage, so phones raise no CPU alerts.

The app talks to `GET /api/mobile/overview` on the same port, with `Authorization: Bearer <phone code>`. It returns `403` while phone access is off and `401` for a wrong code. On success it returns JSON with `admin` (this computer's metrics), `clients` (same fields as the console), `incidents` and `offlineAfterSecs`. Reports may include the optional fields `deviceKind` (`"phone"`), `batteryPercent` and `batteryCharging`; computers do not send them. On port `38741` this uses plain HTTP and only answers the local network and VPNs; `https://IP:38742/api/mobile/overview` serves the same JSON over TLS. A request refused for its network gets `403` with `{"error":"lan-only"}` or `{"error":"https-required"}`.
