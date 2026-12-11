# Remote access for the phone app

*[Version française](remote-access.fr.md)*

This document describes how the Veille-Parc Android app reaches the console, what protects that access, and how to use it from outside the local network. It also lists what is planned next.

The admin console itself is never reachable over the network: it is a desktop window. Only two small endpoints listen on the network, and the phone can only read through them.

## Endpoints

| Port | Protocol | Routes | Answered from |
|---|---|---|---|
| `38741` | HTTP (not encrypted) | `POST /api/report` (pairing code), `GET /api/mobile/overview` (phone access code) | Reports: any address the firewall lets through. Fleet view: local network and VPNs only. |
| `38742` | HTTPS (TLS 1.2 and 1.3) | `GET /api/mobile/overview` only | Local network and VPNs. Other networks only when **Allow phones outside the local network** is on. |

The HTTPS endpoint starts with the console. If it cannot start (for example because port `38742` is already in use), the console works as before and the **Pair a client** page says so.

## Network policy for the fleet view

The console looks at the address each request comes from before it checks the access code.

| Source address | Remote access off (default) | Remote access on |
|---|---|---|
| Local network or VPN | HTTP and HTTPS are answered | HTTP and HTTPS are answered |
| Any other address | `403 {"error":"lan-only"}` on both ports | HTTPS is answered; HTTP gets `403 {"error":"https-required"}` |

"Local network or VPN" means:

- IPv4: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, loopback `127.0.0.0/8`, link-local `169.254.0.0/16`, and `100.64.0.0/10`, which Tailscale and other VPNs use. Some Internet providers also use `100.64.0.0/10` behind carrier-grade NAT; the access code still applies there.
- IPv6: loopback `::1`, unique local `fc00::/7`, link-local `fe80::/10`, and IPv4-mapped addresses of the ranges above.

A refused source address is answered before the code is checked. Codes sent from outside are therefore never tested, and they do not fill the activity log.

Do not put a reverse proxy in front of the console in this version. Behind a proxy on the same computer, every request would come from the proxy's address, and the console would treat all of them as local.

## Certificate and pinning

On first start, the console creates a self-signed ECDSA P-256 certificate. It keeps it in its configuration folder as `mobile-tls-cert.pem` and `mobile-tls-key.pem`; on Linux, only the owner can read these files. The **Pair a client** page shows the certificate's SHA-256 fingerprint.

A school or office network usually has no domain name and no certificate authority for this computer, so the phone pins the certificate instead of trusting an authority:

1. On the first HTTPS connection, the app shows the fingerprint it received.
2. The user checks that it matches the one in the console, then accepts it.
3. The app keeps that fingerprint and refuses any other certificate afterwards, even one signed by a public authority.

To replace the certificate, close the console, delete both files and start it again. Each phone then refuses the new certificate until its user accepts the new fingerprint, which is the expected behaviour.

The TLS layer is [rustls](https://github.com/rustls/rustls) 0.23 with the *ring* crypto provider and rustls' safe defaults: TLS 1.2 and 1.3 only, forward-secret cipher suites only. rustls 0.23.48 marks *ring* as deprecated because it has no post-quantum key exchange. It is still maintained; see [Next steps](#next-steps).

## Authentication

- **Phone access code:** about 150 random bits, separate from the pairing code. It is compared in constant time.
- **Failures:** every rejected code is written to the activity log. Five rejected codes in one minute from the same address raise a security alert on the notification channels.
- **New connections:** a phone that connects, or polls again after ten minutes of silence, is written to the activity log with its address.
- **Revoking:** **New code** revokes the code on every phone at once, and **Turn off phone access** closes both endpoints to phones.
- **Read-only:** neither endpoint lets a phone change anything. The HTTPS endpoint does not accept reports yet.

## Recommended setups

1. **Local network only (default).** Nothing to do. Firewall ports `38741` and `38742` so that only the trusted local network reaches them.
2. **From outside, through a VPN (recommended).** Install WireGuard or Tailscale on the console computer and on the phone. The phone then has a VPN address that counts as local, so remote access can stay off. Use the HTTPS address anyway, so that the app pins the certificate.
3. **From outside, by opening a port (last resort).** Turn on **Allow phones outside the local network**. On the router, forward TCP `38742` only, never `38741`. Enter `https://<public address or dynamic DNS name>:38742` in the app. The endpoint is then exposed to Internet-wide scanning, and only the access code and TLS protect it. Watch the activity log, and turn the option off when it is no longer needed.

## Threat model

The fleet view contains host names, IP and MAC addresses, measurements, incidents and inventory sheets. Inventory sheets can name the people responsible for a computer, so treat the fleet view as personal data.

| Threat | Mitigation in this version |
|---|---|
| Someone listens on the Wi-Fi or on the Internet | TLS on port `38742`. Plain HTTP is refused from outside the local network. |
| A fake console intercepts the phone | Certificate pinning in the app. |
| The access code is guessed | Long random code. Codes from refused networks are not even checked. Failures are logged and raise alerts. |
| A phone is lost | **New code** revokes it, but also every other phone (see the limits below). |
| A client opens many slow connections | At most 64 connections at once. The request head is limited to 8 KiB and must arrive within 15 seconds. |
| A phone changes the fleet | Not possible: the endpoint is read-only. |

## Limits of this version

- All phones share one access code.
- Reports from computers still use plain HTTP on port `38741`.
- Port `38741` is served by tiny_http, whose own TLS option relies on an old, unmaintained rustls. That is why the HTTPS endpoint is a separate server.
- Repeated failures raise alerts but do not block the address.
- No post-quantum key exchange (the *ring* provider does not offer one).
- Each poll opens a new TLS connection. This is fine at the app's polling interval.

## Next steps

1. **One access per phone:** pair with a QR code that holds the address, the fingerprint and a one-time code. Each phone then gets its own token, stored hashed, with a name, an expiry date and its last use, and can be revoked on its own from the console.
2. **Reports over TLS:** move `POST /api/report` to the HTTPS endpoint, with clients pinning the certificate. Plain HTTP can then be turned off.
3. **One maintained server for both ports:** replace tiny_http with hyper and rustls.
4. **Temporary blocking** of an address after repeated failures.
5. **Post-quantum key exchange:** switch to the aws-lc-rs provider once the Windows build can include its C toolchain (cmake, NASM).
6. **Relay mode:** the console connects out to a relay, so that no inbound port needs to be opened at all.

## API reference

```
GET https://<address>:38742/api/mobile/overview
Authorization: Bearer <phone access code>
```

| Status | Body | Meaning |
|---|---|---|
| `200` | overview JSON | Same JSON as on port `38741` (see the README). |
| `401` | `{"error":"unauthorized"}` | Wrong access code. |
| `403` | `{"error":"disabled"}` | Phone access is turned off. |
| `403` | `{"error":"lan-only"}` | Request from outside the local network while remote access is off. |
| `403` | `{"error":"https-required"}` | Request from outside the local network over plain HTTP. |
| `404` | `{"error":"not-found"}` | Any other route. |
| `400` / `431` | `{"error":"bad-request"}` / `{"error":"request-too-large"}` | Malformed request, or request head over 8 KiB. |

Responses carry `Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store` and `Connection: close`.
