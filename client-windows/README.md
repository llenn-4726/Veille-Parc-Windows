# Veille-Parc client for Windows

*[Version française](README.fr.md)*

The client reads the PC's resources and sends a report to the admin console every 5 seconds: CPU, RAM, volumes, network status, IP/netmask/MAC and uptime. Each report also carries the client's kind and version (`windows`, 0.5.0), so the console can flag outdated clients. It does not collect files, processes or passwords, and it does not scan the network. It uses the same protocol as the Linux client. Reports are encrypted (HTTPS) and go only to your admin computer.

## Install

1. On the admin computer, open Veille-Parc and sign in. In **Pair a client**, note the admin IP address, copy the pairing code and note the **check code** under **Encrypted reports**.
2. On the Windows PC to monitor, download `Veille-Parc-Client.exe` from the [latest release](https://github.com/llenn-4726/Veille-Parc-Windows/releases/tag/latest) and double-click it. No administrator rights are needed.
3. Enter the admin IP address, the pairing code and the check code, then click **Save and start**.

The program copies itself to `%LOCALAPPDATA%\Veille-Parc`, starts the agent in the background (no window) and adds it to the Windows session start-up (`HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`). After a reboot it resumes without asking again. The window is in French when Windows is in French, in English otherwise.

The file is not code-signed. If Windows SmartScreen shows *Windows protected your PC*, click **More info**, then **Run anyway**.

## Change the settings or uninstall

Double-click `Veille-Parc-Client.exe` again (or `%LOCALAPPDATA%\Veille-Parc\veille-parc-client.exe`). The window shows the agent status: **Connected** (with encrypted or plain HTTP reports), or the error (admin computer unreachable, pairing code refused, unexpected certificate…). Change the address or the code and click **Save and start**: the running agent picks up the new settings at its next report.

**Uninstall** removes the start-up entry and the settings; the agent stops by itself within 5 seconds. You can then delete the `%LOCALAPPDATA%\Veille-Parc` folder.

Only one agent runs per session. After 15 seconds without a report, the PC shows as offline in the console.

## Network security

The client sends its reports over HTTPS to TCP port 38742 of the admin computer, with the pairing code. The console uses its own certificate, and the client pins it by its SHA-256 fingerprint:

- With the check code (16 characters shown in **Pair a client → Encrypted reports**), the client accepts only a certificate whose fingerprint starts with that code.
- Without it, the client trusts the first certificate it sees, then keeps it, as SSH does.

From then on, any other certificate is refused: the client stops sending and shows the error instead of giving the pairing code to another computer. If Veille-Parc was reinstalled on the admin computer, enter its new check code and click **Save and start**. Changing the admin address or the check code also pins the certificate again.

Consoles before 0.4 have no HTTPS report endpoint. As long as no certificate is pinned, the client then falls back to plain HTTP on port 38741, and the window says so. A pinned client never falls back to plain HTTP. In the console, **Refuse reports over plain HTTP** makes HTTPS mandatory.

Allow ports 38742 (and 38741 for older clients) only from the trusted local network. If the admin computer runs Windows, these PowerShell commands (as administrator) allow them from the local subnet only:

```powershell
New-NetFirewallRule -DisplayName "Veille-Parc HTTPS" -Direction Inbound -Protocol TCP -LocalPort 38742 -RemoteAddress LocalSubnet -Action Allow
New-NetFirewallRule -DisplayName "Veille-Parc" -Direction Inbound -Protocol TCP -LocalPort 38741 -RemoteAddress LocalSubnet -Action Allow
```

Do not expose these ports to the Internet or to a public network.

## Build from source

On Windows, with Rust (`rustup`) and the Microsoft C++ Build Tools:

```powershell
cargo build --release --manifest-path client-windows/Cargo.toml
```

The program is `client-windows\target\release\veille-parc-client.exe`. `cargo test` runs the tests. The window uses egui, so the code also compiles on Linux for development; the start-up registration only exists on Windows.
