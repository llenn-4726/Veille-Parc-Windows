//! Reports over HTTPS to the console, which uses its own self-signed certificate.
//!
//! There is no certificate authority on a school or office network, so the client pins the
//! console's certificate by its SHA-256 fingerprint:
//! - with a check code (the first 16 hex digits of the fingerprint, shown in the console under
//!   Pair a client), only a certificate whose fingerprint starts with it is accepted;
//! - without one, the first certificate seen is trusted (as SSH does), then kept.
//!
//! Once a fingerprint is saved, a different certificate is refused: the client reports an error
//! instead of sending the pairing code to another server.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// SHA-256 of a certificate as `AB:CD:…`, like the console shows it.
pub fn fingerprint(cert: &[u8]) -> String {
    Sha256::digest(cert).iter().map(|byte| format!("{byte:02X}")).collect::<Vec<_>>().join(":")
}

/// Hex digits only, upper case: "3a9f c271-0b5e" and "3A:9F:C2…" compare the same way.
pub fn normalize(text: &str) -> String { text.chars().filter(char::is_ascii_hexdigit).map(|c| c.to_ascii_uppercase()).collect() }

/// A check code has 16 hex digits; a saved fingerprint has 64.
pub fn valid_pin(text: &str) -> bool { matches!(normalize(text).len(), 16 | 64) && text.chars().all(|c| c.is_ascii_hexdigit() || " :-".contains(c)) }

#[derive(Debug)]
pub enum Failure {
    /// The console answered with another certificate than the pinned one.
    CertificateChanged(String),
    /// No TLS answer at all (old console, port closed, not reachable).
    Unreachable(String),
    /// The console answered, but not with 200.
    Refused(String),
}

#[derive(Debug)]
struct Pinned { pin: Option<String>, seen: Arc<Mutex<Option<String>>>, provider: Arc<CryptoProvider> }

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        let found = fingerprint(end_entity.as_ref());
        if let Ok(mut seen) = self.seen.lock() { *seen = Some(found.clone()); }
        match &self.pin {
            Some(pin) if !normalize(&found).starts_with(pin.as_str()) => Err(rustls::Error::General("certificate changed".into())),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { self.provider.signature_verification_algorithms.supported_schemes() }
}

/// Sends one report. `pin` is a saved fingerprint or a check code (or nothing, to trust the first
/// certificate). Returns the full fingerprint of the console's certificate on success.
// rustls marks ring deprecated (no post-quantum key exchange); it is maintained and secure, and
// avoids a C toolchain. Same choice as the console.
#[allow(deprecated)]
pub fn post_report(address: SocketAddr, pin: Option<&str>, token: &str, body: &[u8]) -> Result<String, Failure> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let seen = Arc::new(Mutex::new(None));
    let verifier = Pinned { pin: pin.map(normalize).filter(|pin| !pin.is_empty()), seen: seen.clone(), provider: provider.clone() };
    let config = ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions().map_err(|error| Failure::Unreachable(error.to_string()))?
        .dangerous().with_custom_certificate_verifier(Arc::new(verifier)).with_no_client_auth();
    let name = ServerName::try_from("veille-parc").map_err(|error| Failure::Unreachable(error.to_string()))?;
    let connection = ClientConnection::new(Arc::new(config), name).map_err(|error| Failure::Unreachable(error.to_string()))?;
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(3)).map_err(|error| Failure::Unreachable(error.to_string()))?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();
    let mut tls = StreamOwned::new(connection, stream);
    let head = format!("POST /api/report HTTP/1.1\r\nHost: veille-parc\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let sent = tls.write_all(head.as_bytes()).and_then(|_| tls.write_all(body)).and_then(|_| tls.flush());
    let mut response = String::new();
    let read = sent.and_then(|_| tls.read_to_string(&mut response));
    let found = seen.lock().ok().and_then(|seen| seen.clone());
    if let Err(error) = read {
        // A refused certificate shows up as an I/O error wrapping the rustls error.
        let changed = error.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()).is_some_and(|inner| matches!(inner, rustls::Error::General(text) if text == "certificate changed"));
        if changed && response.is_empty() { return Err(Failure::CertificateChanged(found.unwrap_or_default())); }
        // The console closes without close_notify on some errors: keep what was read.
        if response.is_empty() { return Err(Failure::Unreachable(error.to_string())); }
    }
    let status = response.lines().next().unwrap_or("").to_owned();
    if status.starts_with("HTTP/1.1 200") || status.starts_with("HTTP/1.0 200") { found.ok_or_else(|| Failure::Unreachable("no certificate".into())) }
    else { Err(Failure::Refused(if status.is_empty() { "empty answer".into() } else { status })) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_are_compared_on_hex_digits() {
        assert_eq!(normalize("3a9f c271-0B5E:d418"), "3A9FC2710B5ED418");
        assert!(valid_pin("3A9F C271 0B5E D418"));
        assert!(valid_pin(&format!("{}AB", "AB:".repeat(31))));
        assert!(!valid_pin("3A9F C271"));
        assert!(!valid_pin("3A9F C271 0B5E D41Z"));
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;
    use std::net::TcpListener;

    /// A console stand-in: answers each connection with `status` after reading the request.
    #[allow(deprecated)]
    fn console(status: &'static str) -> (SocketAddr, String) {
        let generated = rcgen::generate_simple_self_signed(vec!["veille-parc".to_string()]).unwrap();
        let cert = generated.cert.der().clone();
        let key = PrivateKeyDer::try_from(generated.key_pair.serialize_der()).unwrap();
        let fingerprint = fingerprint(cert.as_ref());
        let config = Arc::new(rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_single_cert(vec![cert], key).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let connection = rustls::ServerConnection::new(config.clone()).unwrap();
                let mut tls = StreamOwned::new(connection, stream);
                let mut request = Vec::new();
                let mut chunk = [0u8; 4096];
                // Head and body arrive together in these tests; read until the body is complete.
                while let Ok(read) = tls.read(&mut chunk) {
                    if read == 0 { break; }
                    request.extend_from_slice(&chunk[..read]);
                    if request.ends_with(b"}") { break; }
                }
                let _ = tls.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}").as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        (address, fingerprint)
    }

    #[test]
    fn the_first_certificate_is_trusted_then_only_the_pinned_one() {
        let (address, expected) = console("200 OK");
        assert_eq!(post_report(address, None, "code", b"{}").unwrap(), expected, "trust on first use returns the fingerprint to keep");
        assert!(post_report(address, Some(&expected), "code", b"{}").is_ok());
        let check_code: String = normalize(&expected)[..16].to_owned();
        assert!(post_report(address, Some(&check_code), "code", b"{}").is_ok(), "a check code pins by prefix");
        let other = "00".repeat(32);
        assert!(matches!(post_report(address, Some(&other), "code", b"{}"), Err(Failure::CertificateChanged(found)) if found == expected));
    }

    #[test]
    fn refusals_and_missing_consoles_are_told_apart() {
        let (address, _) = console("401 Unauthorized");
        assert!(matches!(post_report(address, None, "wrong", b"{}"), Err(Failure::Refused(status)) if status.contains("401")));
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        assert!(matches!(post_report(closed, None, "code", b"{}"), Err(Failure::Unreachable(_))));
    }
}
