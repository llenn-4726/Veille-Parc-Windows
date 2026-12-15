//! One access code per phone for the read-only fleet view of the Android app.
//!
//! Each phone gets its own random code, shown once (as text and as a QR code holding a
//! `veilleparc://pair` link). The console keeps only a SHA-256 hash of the code, with the phone's
//! name, who added it, when it was last used and from where, and an optional expiry date.
//! Revoking a phone deletes its entry: its code stops working at once, the others keep working.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_PHONES: usize = 100;
/// Name shown for the shared code of consoles before 0.4, kept so phones paired then still work.
pub const SHARED_CODE_NAME: &str = "";

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Phone {
    pub id: String,
    pub name: String,
    pub token_hash: String,
    pub created_at: u64,
    #[serde(default)]
    pub created_by: String,
    /// 0: never expires.
    #[serde(default)]
    pub expires_at: u64,
    #[serde(default)]
    pub last_used: u64,
    #[serde(default)]
    pub last_ip: String,
}

impl Phone {
    pub fn expired(&self, now: u64) -> bool { self.expires_at != 0 && now >= self.expires_at }
}

/// 160 random bits as 40 hex digits, from the OS generator.
pub fn new_code() -> Result<String, String> {
    let mut bytes = [0u8; 20];
    getrandom::getrandom(&mut bytes).map_err(|_| "error.phoneAdd".to_string())?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub fn hash(code: &str) -> String { Sha256::digest(code.trim().as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect() }

/// The phone whose code was presented as `Bearer <code>`, expired or not. Every stored hash is
/// compared, in constant time, so the answer time does not depend on which one matches.
pub fn find_index(phones: &[Phone], authorization: &str) -> Option<usize> {
    let code = authorization.strip_prefix("Bearer ")?.trim();
    if code.is_empty() { return None; }
    let presented = hash(code);
    let mut found = None;
    for (index, phone) in phones.iter().enumerate() {
        if constant_time_eq(presented.as_bytes(), phone.token_hash.as_bytes()) && found.is_none() { found = Some(index); }
    }
    found
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn validate_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    let length = name.chars().count();
    if !(1..=40).contains(&length) || name.chars().any(char::is_control) { return Err("error.phoneName".into()); }
    Ok(name.to_owned())
}

fn encode(value: &str) -> String {
    value.bytes().map(|byte| match byte {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (byte as char).to_string(),
        _ => format!("%{byte:02X}"),
    }).collect()
}

/// Link opened by the Android app (or scanned from the QR code): everything it needs to connect,
/// including the certificate fingerprint to pin, so the first HTTPS connection is already checked.
pub fn pairing_link(host: &str, port: u16, tls_port: Option<u16>, fingerprint: Option<&str>, code: &str, name: &str) -> String {
    let mut link = format!("veilleparc://pair?v=1&host={}&port={port}", encode(host));
    if let (Some(tls_port), Some(fingerprint)) = (tls_port, fingerprint) {
        let hex: String = fingerprint.chars().filter(char::is_ascii_hexdigit).collect();
        link.push_str(&format!("&tls={tls_port}&fp={hex}"));
    }
    link.push_str(&format!("&code={code}&name={}", encode(name)));
    link
}

#[cfg(test)]
mod tests {
    use super::*;

    fn phone(name: &str, code: &str, expires_at: u64) -> Phone {
        Phone { id: name.into(), name: name.into(), token_hash: hash(code), created_at: 0, created_by: String::new(), expires_at, last_used: 0, last_ip: String::new() }
    }

    #[test]
    fn each_phone_has_its_own_code() {
        let codes = [new_code().unwrap(), new_code().unwrap()];
        assert_eq!(codes[0].len(), 40);
        assert_ne!(codes[0], codes[1]);
        let phones = vec![phone("Pixel", &codes[0], 0), phone("Galaxy", &codes[1], 100)];
        assert_eq!(find_index(&phones, &format!("Bearer {}", codes[1])), Some(1));
        assert_eq!(find_index(&phones, &format!("Bearer {}", codes[0])), Some(0));
        assert_eq!(find_index(&phones, "Bearer "), None);
        assert_eq!(find_index(&phones, &codes[0]), None, "the Bearer prefix is required");
        assert_eq!(find_index(&phones, "Bearer nope"), None);
        assert!(phones[1].expired(100) && !phones[1].expired(99) && !phones[0].expired(u64::MAX));
        assert!(!phones[0].token_hash.contains(&codes[0]), "only a hash is kept");
    }

    #[test]
    fn names_and_links() {
        assert_eq!(validate_name("  Pixel de Marie "), Ok("Pixel de Marie".into()));
        assert!(validate_name("").is_err() && validate_name(&"x".repeat(41)).is_err() && validate_name("a\nb").is_err());
        let link = pairing_link("192.168.1.10", 38741, Some(38742), Some("3A:9F:00"), "abc123", "Pixel de Marie & co");
        assert_eq!(link, "veilleparc://pair?v=1&host=192.168.1.10&port=38741&tls=38742&fp=3A9F00&code=abc123&name=Pixel%20de%20Marie%20%26%20co");
        assert!(!pairing_link("fe80::1", 1, None, None, "c", "n").contains("tls="));
    }
}
