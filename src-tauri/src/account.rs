//! Admin account: a single local administrator protects the console.
//!
//! The password is stored as an Argon2id hash (PHC string) in `admin-account.json`,
//! readable only by the current user. Failed sign-ins are throttled with an
//! exponential lockout. Deleting `admin-account.json` resets the account.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const ACCOUNT_FILE: &str = "admin-account.json";
pub const MIN_PASSWORD_LEN: usize = 8;
const FREE_ATTEMPTS: u32 = 5;
const BASE_LOCKOUT_SECS: u64 = 30;
const MAX_LOCKOUT_SECS: u64 = 15 * 60;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdminAccount {
    pub username: String,
    pub password_hash: String,
    pub created_at: u64,
    /// Two-factor authentication, when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<crate::totp::TotpConfig>,
}

pub struct Session {
    pub username: String,
    pub last_activity: u64,
}

#[derive(Default)]
pub struct AuthState {
    pub session: Option<Session>,
    pub failures: u32,
    pub locked_until: u64,
    /// Secret being set up: shown as a QR code, saved once a first code confirms it.
    pub pending_totp: Option<String>,
}

impl AuthState {
    /// Seconds left before another sign-in attempt is allowed.
    pub fn lockout_remaining(&self, now: u64) -> u64 { self.locked_until.saturating_sub(now) }

    pub fn record_failure(&mut self, now: u64) {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= FREE_ATTEMPTS {
            let exponent = (self.failures - FREE_ATTEMPTS).min(10);
            self.locked_until = now + (BASE_LOCKOUT_SECS << exponent).min(MAX_LOCKOUT_SECS);
        }
    }

    pub fn record_success(&mut self, username: &str, now: u64) {
        self.failures = 0;
        self.locked_until = 0;
        self.session = Some(Session { username: username.to_owned(), last_activity: now });
    }
}

pub fn validate_username(username: &str) -> Result<(), String> {
    let length = username.chars().count();
    if !(3..=32).contains(&length) || !username.chars().all(|c| c.is_alphanumeric() || "._-".contains(c)) {
        return Err("error.usernameInvalid".into());
    }
    Ok(())
}

pub fn validate_password(password: &str) -> Result<(), String> {
    if password.chars().count() < MIN_PASSWORD_LEN || password.len() > 1024 { return Err("error.passwordTooShort".into()); }
    Ok(())
}

pub fn hash_password(password: &str) -> Result<String, String> {
    // 128-bit random salt from the OS generator (uuid v4 is backed by getrandom).
    let salt = SaltString::encode_b64(uuid::Uuid::new_v4().as_bytes()).map_err(|_| "error.accountSave".to_string())?;
    Argon2::default().hash_password(password.as_bytes(), &salt).map(|hash| hash.to_string()).map_err(|_| "error.accountSave".to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
}

pub fn load_account(config_dir: &Path) -> Option<AdminAccount> {
    fs::read_to_string(config_dir.join(ACCOUNT_FILE)).ok().and_then(|text| serde_json::from_str(&text).ok())
}

pub fn save_account(config_dir: &Path, account: &AdminAccount, write: impl Fn(&Path, &[u8]) -> std::io::Result<()>) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(account).map_err(|_| "error.accountSave".to_string())?;
    let temp = config_dir.join(format!("{ACCOUNT_FILE}.tmp"));
    write(&temp, &bytes).and_then(|_| fs::rename(&temp, config_dir.join(ACCOUNT_FILE))).map_err(|_| "error.accountSave".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_roundtrip() {
        let hash = hash_password("correct horse").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password("correct horse", &hash));
        assert!(!verify_password("wrong horse", &hash));
        assert!(!verify_password("correct horse", "not a hash"));
    }

    #[test]
    fn lockout_grows_after_free_attempts() {
        let mut auth = AuthState::default();
        for _ in 0..4 { auth.record_failure(1_000); }
        assert_eq!(auth.lockout_remaining(1_000), 0);
        auth.record_failure(1_000);
        assert_eq!(auth.lockout_remaining(1_000), 30);
        auth.record_failure(1_000);
        assert_eq!(auth.lockout_remaining(1_000), 60);
        for _ in 0..20 { auth.record_failure(1_000); }
        assert_eq!(auth.lockout_remaining(1_000), MAX_LOCKOUT_SECS);
        auth.record_success("admin", 2_000);
        assert_eq!((auth.failures, auth.lockout_remaining(2_000)), (0, 0));
    }

    #[test]
    fn credential_rules() {
        assert!(validate_username("admin").is_ok());
        assert!(validate_username("ad").is_err());
        assert!(validate_username("bad name").is_err());
        assert!(validate_password("1234567").is_err());
        assert!(validate_password("12345678").is_ok());
    }
}
