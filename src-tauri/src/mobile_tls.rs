//! HTTPS endpoint for the phone app and for the reports of the computers.
//!
//! The console creates its own self-signed certificate on first start and keeps it in the
//! configuration folder. There is no certificate authority on a school or office network, so
//! the phone pins the certificate instead: the console shows its SHA-256 fingerprint, the app
//! shows the fingerprint it received, and the app keeps that fingerprint after the first
//! connection (trust on first use). A different certificate later is refused by the app.
//!
//! The server is deliberately tiny: it reads one request head (at most 8 KiB) and, for a POST,
//! a body of known length (at most `max_body` bytes), answers once and closes the connection.
//! The read-only fleet view and the reports of the computers go through it.

use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};

pub const CERT_FILE: &str = "mobile-tls-cert.pem";
pub const KEY_FILE: &str = "mobile-tls-key.pem";

/// Longest request head accepted: a phone sends a few hundred bytes.
const MAX_HEAD_BYTES: usize = 8 * 1024;
/// A connection that has not finished its TLS handshake and sent its whole request by
/// then is closed, however slowly it sends (one byte every few seconds would otherwise hold
/// a connection slot for as long as it likes).
const REQUEST_DEADLINE: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// The console's certificate and private key, plus the fingerprint shown to the administrator.
pub struct Identity {
    pub cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    pub fingerprint: String,
}

/// Loads the certificate kept in `config_dir`, or creates one if it is missing or unreadable.
/// `write` saves a file readable by the owner only.
pub fn load_or_create(config_dir: &Path, write: impl Fn(&Path, &[u8]) -> io::Result<()>) -> Result<Identity, String> {
    let cert_path = config_dir.join(CERT_FILE);
    let key_path = config_dir.join(KEY_FILE);
    let stored = std::fs::read(&cert_path).ok().zip(std::fs::read(&key_path).ok()).and_then(|(cert, key)| {
        let cert = CertificateDer::from_pem_slice(&cert).ok()?;
        let key = PrivateKeyDer::from_pem_slice(&key).ok()?;
        Some((cert, key))
    });
    let (cert, key) = match stored {
        Some(pair) => pair,
        None => {
            let generated = rcgen::generate_simple_self_signed(vec!["veille-parc".to_string(), "localhost".to_string()]).map_err(|error| error.to_string())?;
            // Key first: a certificate without its key would be replaced on the next start anyway.
            write(&key_path, generated.key_pair.serialize_pem().as_bytes()).map_err(|error| error.to_string())?;
            write(&cert_path, generated.cert.pem().as_bytes()).map_err(|error| error.to_string())?;
            let key = PrivateKeyDer::try_from(generated.key_pair.serialize_der()).map_err(|error| error.to_string())?;
            (generated.cert.der().clone(), key)
        }
    };
    let fingerprint = fingerprint(&cert);
    Ok(Identity { cert, key, fingerprint })
}

/// SHA-256 of the certificate, as `AB:CD:…` (the format browsers and Android tools show).
pub fn fingerprint(cert: &CertificateDer<'_>) -> String {
    Sha256::digest(cert.as_ref()).iter().map(|byte| format!("{byte:02X}")).collect::<Vec<_>>().join(":")
}

/// TLS 1.2 and 1.3 with rustls' safe defaults, ring as the crypto provider, no client certificate.
///
/// rustls 0.23.48 marks the ring provider deprecated because it has no post-quantum key
/// exchange. It is still maintained and secure; aws-lc-rs would add a C toolchain (cmake,
/// NASM) to every build, including the Windows one. Switching is listed in docs/remote-access.md.
#[allow(deprecated)]
pub fn server_config(identity: &Identity) -> Result<Arc<ServerConfig>, String> {
    let config = ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|error| error.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert.clone()], identity.key.clone_key())
        .map_err(|error| error.to_string())?;
    Ok(Arc::new(config))
}

/// What the HTTPS endpoint passes to the console for each request.
pub struct Request {
    pub method: String,
    pub path: String,
    pub authorization: String,
    pub source_ip: IpAddr,
    /// Body of a POST request; empty otherwise.
    pub body: Vec<u8>,
}

pub struct Response {
    pub status: u16,
    pub body: String,
}

/// Accepts connections until the listener fails. One thread per connection, at most
/// `max_in_flight` at once: extra connections are closed straight away.
pub fn serve<F>(listener: TcpListener, config: Arc<ServerConfig>, max_in_flight: usize, max_body: usize, handler: F)
where
    F: Fn(&Request) -> Response + Send + Sync + 'static,
{
    let handler = Arc::new(handler);
    let in_flight = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        // Accept errors (for example too many open files) would otherwise make this loop spin.
        let Ok(stream) = stream else { thread::sleep(Duration::from_millis(100)); continue };
        if in_flight.fetch_add(1, Ordering::SeqCst) >= max_in_flight {
            in_flight.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (config, handler, in_flight) = (config.clone(), handler.clone(), in_flight.clone());
        thread::spawn(move || {
            let _ = handle_connection(stream, config, max_body, handler.as_ref());
            in_flight.fetch_sub(1, Ordering::SeqCst);
        });
    }
}

fn handle_connection(stream: TcpStream, config: Arc<ServerConfig>, max_body: usize, handler: &dyn Fn(&Request) -> Response) -> io::Result<()> {
    let source_ip = stream.peer_addr()?.ip();
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let connection = ServerConnection::new(config).map_err(io::Error::other)?;
    let mut tls = StreamOwned::new(connection, Deadline { stream, until: Instant::now() + REQUEST_DEADLINE });
    let response = match read_head(&mut tls)? {
        Some((head, rest)) => match parse_head(&head, source_ip) {
            Some((mut request, length)) if request.method == "POST" => match length {
                None => Response { status: 411, body: r#"{"error":"length-required"}"#.into() },
                Some(length) if length > max_body => Response { status: 413, body: r#"{"error":"body-too-large"}"#.into() },
                Some(length) => {
                    request.body = read_body(&mut tls, rest, length)?;
                    handler(&request)
                }
            },
            Some((request, _)) => handler(&request),
            None => Response { status: 400, body: r#"{"error":"bad-request"}"#.into() },
        },
        None => Response { status: 431, body: r#"{"error":"request-too-large"}"#.into() },
    };
    tls.write_all(render(&response).as_bytes())?;
    tls.conn.send_close_notify();
    tls.flush()
}

/// A socket whose reads all share one deadline: each read waits at most for the time left.
struct Deadline { stream: TcpStream, until: Instant }

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() { return Err(io::ErrorKind::TimedOut.into()); }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> { self.stream.write(buf) }
    fn flush(&mut self) -> io::Result<()> { self.stream.flush() }
}

/// Reads up to the blank line that ends the request head. Returns the head and the bytes read
/// after it (the start of the body); `None` if the head is too large.
fn read_head(stream: &mut impl Read) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut head = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 { return Err(io::ErrorKind::UnexpectedEof.into()); }
        head.extend_from_slice(&chunk[..read]);
        if let Some(end) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            if end > MAX_HEAD_BYTES { return Ok(None); }
            let rest = head.split_off(end + 4);
            head.truncate(end);
            return Ok(Some((head, rest)));
        }
        if head.len() > MAX_HEAD_BYTES { return Ok(None); }
    }
}

/// Reads the rest of a body of `length` bytes, of which `start` has already arrived.
fn read_body(stream: &mut impl Read, mut start: Vec<u8>, length: usize) -> io::Result<Vec<u8>> {
    start.truncate(length);
    let mut chunk = [0u8; 8192];
    while start.len() < length {
        let wanted = (length - start.len()).min(chunk.len());
        let read = stream.read(&mut chunk[..wanted])?;
        if read == 0 { return Err(io::ErrorKind::UnexpectedEof.into()); }
        start.extend_from_slice(&chunk[..read]);
    }
    Ok(start)
}

/// The request and its Content-Length, if it has one. Chunked bodies are not supported: a POST
/// without Content-Length gets 411.
fn parse_head(head: &[u8], source_ip: IpAddr) -> Option<(Request, Option<usize>)> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let mut request_line = lines.next()?.split(' ');
    let method = request_line.next()?.to_owned();
    let path = request_line.next()?.to_owned();
    if !request_line.next()?.starts_with("HTTP/1.") { return None; }
    let headers: Vec<(&str, &str)> = lines.filter_map(|line| line.split_once(':')).map(|(name, value)| (name.trim(), value.trim())).collect();
    let header = |wanted: &str| headers.iter().find(|(name, _)| name.eq_ignore_ascii_case(wanted)).map(|(_, value)| *value);
    let authorization = header("authorization").unwrap_or_default().to_owned();
    let length = match header("content-length") {
        Some(value) => Some(value.parse::<usize>().ok()?),
        None => None,
    };
    if header("transfer-encoding").is_some() { return None; }
    Some((Request { method, path, authorization, source_ip, body: Vec::new() }, length))
}

fn render(response: &Response) -> String {
    let reason = match response.status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        411 => "Length Required",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        response.status,
        response.body.len(),
        response.body
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_heads_are_parsed_and_bounded() {
        let ip: IpAddr = "192.168.1.20".parse().unwrap();
        let (request, length) = parse_head(b"GET /api/mobile/overview HTTP/1.1\r\nHost: x\r\nauthorization:  Bearer abc \r\nAccept: */*", ip).unwrap();
        assert_eq!((request.method.as_str(), request.path.as_str(), request.authorization.as_str(), length), ("GET", "/api/mobile/overview", "Bearer abc", None));
        let (_, length) = parse_head(b"POST /api/report HTTP/1.1\r\nContent-Length: 42", ip).unwrap();
        assert_eq!(length, Some(42));
        assert!(parse_head(b"POST /api/report HTTP/1.1\r\nContent-Length: -1", ip).is_none());
        assert!(parse_head(b"POST /api/report HTTP/1.1\r\nTransfer-Encoding: chunked", ip).is_none());
        assert!(parse_head(b"GET /x", ip).is_none());
        assert!(parse_head(b"GET /x SMTP/1.0", ip).is_none());

        let mut complete = &b"GET / HTTP/1.1\r\nHost: x\r\n\r\nbody"[..];
        assert_eq!(read_head(&mut complete).unwrap().unwrap(), (b"GET / HTTP/1.1\r\nHost: x".to_vec(), b"body".to_vec()));
        let mut more = &b" of the report, and more"[..];
        assert_eq!(read_body(&mut more, b"start".to_vec(), 19).unwrap(), b"start of the report");
        let mut short = &b"ab"[..];
        assert!(read_body(&mut short, Vec::new(), 10).is_err());
        let huge = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD_BYTES + 10));
        assert!(read_head(&mut huge.as_bytes()).unwrap().is_none());
        let mut cut = &b"GET / HTTP/1.1\r\n"[..];
        assert!(read_head(&mut cut).is_err());
    }

    #[test]
    fn a_client_that_sends_slowly_runs_out_of_time() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        // One byte every 50 ms: each read gets data in time, only the shared deadline stops it.
        let sender = thread::spawn(move || {
            let mut client = TcpStream::connect(address).unwrap();
            for _ in 0..40 { if client.write_all(b"G").is_err() { break; } thread::sleep(Duration::from_millis(50)); }
        });
        let (stream, _) = listener.accept().unwrap();
        let started = Instant::now();
        let mut slow = Deadline { stream, until: Instant::now() + Duration::from_millis(300) };
        assert!(read_head(&mut slow).is_err());
        assert!(started.elapsed() < Duration::from_millis(1_000), "stopped at the deadline, not when the client gave up");
        drop(slow);
        sender.join().unwrap();
    }

    #[test]
    fn the_certificate_is_created_once_then_reused() {
        let dir = std::env::temp_dir().join(format!("veille-tls-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |path: &Path, bytes: &[u8]| std::fs::write(path, bytes);
        let first = load_or_create(&dir, write).unwrap();
        assert_eq!(first.fingerprint.len(), 32 * 3 - 1);
        assert!(first.fingerprint.chars().all(|c| c == ':' || c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
        let again = load_or_create(&dir, write).unwrap();
        assert_eq!(first.fingerprint, again.fingerprint);
        assert!(server_config(&again).is_ok());
        // A damaged file is replaced by a new certificate rather than stopping the console.
        std::fs::write(dir.join(CERT_FILE), b"not a certificate").unwrap();
        let replaced = load_or_create(&dir, write).unwrap();
        assert_ne!(replaced.fingerprint, first.fingerprint);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
