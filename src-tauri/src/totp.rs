//! Two-factor authentication: time-based one-time codes (RFC 6238, as shown by Google
//! Authenticator, Authy, Microsoft Authenticator…) and single-use recovery codes.
//!
//! The shared secret is kept in `admin-account.json` (private file): it is needed to check
//! the codes. Recovery codes are shown once and only their SHA-256 hash is kept.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const STEP_SECS: u64 = 30;
const RECOVERY_CODE_COUNT: usize = 10;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// No 0/o, 1/l/i: recovery codes are typed by hand.
const RECOVERY_ALPHABET: &[u8; 31] = b"abcdefghjkmnpqrstuvwxyz23456789";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TotpConfig {
    /// Shared secret in base32, as given to the authenticator app.
    pub secret: String,
    pub enabled_at: u64,
    /// Last time step accepted: a code cannot be used twice.
    pub last_step: u64,
    /// SHA-256 (hex) of the recovery codes not used yet.
    pub recovery_hashes: Vec<String>,
}

fn random_bytes(buffer: &mut [u8]) -> Result<(), String> { getrandom::getrandom(buffer).map_err(|_| "error.accountSave".to_string()) }

/// 160 random bits, the size recommended by RFC 4226.
pub fn new_secret() -> Result<String, String> {
    let mut bytes = [0u8; 20];
    random_bytes(&mut bytes)?;
    Ok(base32_encode(&bytes))
}

pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        buffer = (buffer << 8) | byte as u32; bits += 8;
        while bits >= 5 { bits -= 5; out.push(BASE32[((buffer >> bits) & 31) as usize] as char); }
    }
    if bits > 0 { out.push(BASE32[((buffer << (5 - bits)) & 31) as usize] as char); }
    out
}

pub fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in text.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let value = BASE32.iter().position(|&letter| letter as char == c.to_ascii_uppercase())? as u32;
        buffer = (buffer << 5) | value; bits += 5;
        if bits >= 8 { bits -= 8; out.push(((buffer >> bits) & 0xff) as u8); }
    }
    Some(out)
}

/// Six-digit code of a time step (HOTP with dynamic truncation, RFC 4226).
pub fn code_at(key: &[u8], step: u64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[19] & 0x0f) as usize;
    let value = u32::from_be_bytes([hash[offset] & 0x7f, hash[offset + 1], hash[offset + 2], hash[offset + 3]]);
    value % 1_000_000
}

/// Accepts the code of the current step or of the step just before or after (clock drift).
/// Returns the step used, which must be stored so the same code is refused next time.
pub fn verify(secret: &str, code: &str, now: u64, last_step: u64) -> Option<u64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) { return None; }
    let value: u32 = code.parse().ok()?;
    let key = base32_decode(secret).filter(|key| !key.is_empty())?;
    let current = now / STEP_SECS;
    let mut found = None;
    // Every candidate is computed, so the time taken does not tell which one matched.
    for step in [current.saturating_sub(1), current, current + 1] {
        if code_at(&key, step) == value && step > last_step && found.is_none() { found = Some(step); }
    }
    found
}

fn percent_encode(text: &str) -> String {
    text.bytes().map(|byte| if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) { (byte as char).to_string() } else { format!("%{byte:02X}") }).collect()
}

/// Link read by authenticator apps from the QR code.
pub fn uri(secret: &str, account: &str) -> String {
    format!("otpauth://totp/Veille-Parc:{}?secret={secret}&issuer=Veille-Parc&algorithm=SHA1&digits=6&period=30", percent_encode(account))
}

pub fn qr_svg(text: &str) -> Result<String, String> {
    let code = qrcode::QrCode::new(text.as_bytes()).map_err(|_| "error.totpSetup".to_string())?;
    Ok(code.render::<qrcode::render::svg::Color>().min_dimensions(200, 200).quiet_zone(true).build())
}

fn normalize_recovery(code: &str) -> String { code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect() }

pub fn hash_recovery(code: &str) -> String {
    Sha256::digest(normalize_recovery(code).as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Ten new codes such as "k3m9q-x7d2p" (about 50 bits each) and their hashes.
pub fn new_recovery_codes() -> Result<(Vec<String>, Vec<String>), String> {
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    while codes.len() < RECOVERY_CODE_COUNT {
        let mut letters = String::new();
        while letters.len() < 10 {
            let mut byte = [0u8; 1];
            random_bytes(&mut byte)?;
            // Rejection sampling keeps every letter equally likely.
            if (byte[0] as usize) < RECOVERY_ALPHABET.len() * 8 { letters.push(RECOVERY_ALPHABET[byte[0] as usize % RECOVERY_ALPHABET.len()] as char); }
        }
        codes.push(format!("{}-{}", &letters[..5], &letters[5..]));
    }
    let hashes = codes.iter().map(|code| hash_recovery(code)).collect();
    Ok((codes, hashes))
}

/// Uses a recovery code: true if it was valid, and it can no longer be used.
pub fn use_recovery(config: &mut TotpConfig, code: &str) -> bool {
    if normalize_recovery(code).len() != 10 { return false; }
    let hash = hash_recovery(code);
    match config.recovery_hashes.iter().position(|stored| stored == &hash) {
        Some(index) => { config.recovery_hashes.remove(index); true }
        None => false,
    }
}

/// Checks a six-digit code or a recovery code. Updates `last_step` or removes the recovery code.
/// Returns Some(true) for a recovery code, Some(false) for an app code, None if refused.
pub fn check(config: &mut TotpConfig, code: &str, now: u64) -> Option<bool> {
    if let Some(step) = verify(&config.secret, code, now, config.last_step) { config.last_step = step; return Some(false); }
    use_recovery(config, code).then_some(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"

    #[test]
    fn codes_match_the_rfc_6238_test_vectors() {
        assert_eq!(base32_encode(b"12345678901234567890"), RFC_SECRET);
        assert_eq!(base32_decode(RFC_SECRET).unwrap(), b"12345678901234567890");
        let key = base32_decode(RFC_SECRET).unwrap();
        // RFC 6238 appendix B (SHA-1), last six digits.
        assert_eq!(code_at(&key, 59 / STEP_SECS), 287_082);
        assert_eq!(code_at(&key, 1_111_111_109 / STEP_SECS), 81_804);
        assert_eq!(code_at(&key, 1_234_567_890 / STEP_SECS), 5_924);
        assert_eq!(code_at(&key, 2_000_000_000 / STEP_SECS), 279_037);
    }

    #[test]
    fn a_code_is_accepted_once_with_some_clock_drift() {
        let now = 1_234_567_890;
        assert_eq!(verify(RFC_SECRET, "005 924", now, 0), Some(now / STEP_SECS));
        let next = format!("{:06}", code_at(&base32_decode(RFC_SECRET).unwrap(), now / STEP_SECS + 1));
        assert!(verify(RFC_SECRET, &next, now, 0).is_some());
        assert_eq!(verify(RFC_SECRET, "005924", now, now / STEP_SECS), None, "the same code twice");
        assert_eq!(verify(RFC_SECRET, "005924", now + 120, 0), None, "too old");
        assert_eq!(verify(RFC_SECRET, "12345", now, 0), None);
        assert_eq!(verify(RFC_SECRET, "abcdef", now, 0), None);
    }

    #[test]
    fn recovery_codes_work_once() {
        let (codes, hashes) = new_recovery_codes().unwrap();
        assert_eq!(codes.len(), 10);
        assert!(codes.iter().all(|code| code.len() == 11 && code.as_bytes()[5] == b'-'));
        let mut config = TotpConfig { secret: new_secret().unwrap(), recovery_hashes: hashes, ..Default::default() };
        assert_eq!(check(&mut config, &codes[3].to_uppercase().replace('-', " "), 0), Some(true));
        assert_eq!(check(&mut config, &codes[3], 0), None);
        assert_eq!(config.recovery_hashes.len(), 9);
    }

    #[test]
    fn the_setup_link_and_qr_code_are_built() {
        let link = uri("ABC", "admin é");
        assert_eq!(link, "otpauth://totp/Veille-Parc:admin%20%C3%A9?secret=ABC&issuer=Veille-Parc&algorithm=SHA1&digits=6&period=30");
        assert!(qr_svg(&link).unwrap().starts_with("<?xml"));
        assert_eq!(new_secret().unwrap().len(), 32);
    }
}
