//! User accounts of the console, with roles and a password policy.
//!
//! Accounts are kept in `accounts.json`, readable only by the current user. Passwords are
//! stored as Argon2id hashes (PHC strings). Three roles:
//! - `viewer`: reads everything except the activity log and the settings;
//! - `technician`: also edits inventory sheets, maintenance and tickets, and pairs computers;
//! - `admin`: everything, including accounts, security, notifications and phone access.
//!
//! Failed sign-ins are throttled twice: an exponential delay for the console (in memory) and a
//! lock of the account itself after repeated failures (saved, so a restart does not reset it).
//! Consoles before 0.4 had a single administrator in `admin-account.json`: it becomes the first
//! `admin` account on start.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub const ACCOUNTS_FILE: &str = "accounts.json";
pub const LEGACY_ACCOUNT_FILE: &str = "admin-account.json";
pub const DEFAULT_MIN_PASSWORD_LEN: usize = 12;
const FREE_ATTEMPTS: u32 = 5;
const BASE_LOCKOUT_SECS: u64 = 30;
const MAX_LOCKOUT_SECS: u64 = 15 * 60;
/// Consecutive failures on one account before the account itself is locked.
const ACCOUNT_LOCK_AFTER: u32 = 10;
const ACCOUNT_LOCK_SECS: u64 = 30 * 60;
pub const MAX_USERS: usize = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role { Viewer, Technician, Admin }

impl Role {
    pub fn parse(text: &str) -> Result<Self, String> {
        match text { "viewer" => Ok(Self::Viewer), "technician" => Ok(Self::Technician), "admin" => Ok(Self::Admin), _ => Err("error.roleInvalid".into()) }
    }
    pub fn name(self) -> &'static str {
        match self { Self::Viewer => "viewer", Self::Technician => "technician", Self::Admin => "admin" }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserAccount {
    pub username: String,
    pub password_hash: String,
    pub created_at: u64,
    pub role: Role,
    /// Two-factor authentication, when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<crate::totp::TotpConfig>,
    /// A disabled account cannot sign in; its history stays in the activity log.
    #[serde(default)]
    pub disabled: bool,
    /// Set when an administrator chose the password: the user must replace it at sign-in.
    #[serde(default)]
    pub must_change_password: bool,
    #[serde(default)]
    pub password_changed_at: u64,
    #[serde(default)]
    pub last_login: u64,
    #[serde(default)]
    pub failed_attempts: u32,
    #[serde(default)]
    pub locked_until: u64,
}

impl UserAccount {
    pub fn new(username: &str, password_hash: String, role: Role, now: u64) -> Self {
        Self {
            username: username.to_owned(), password_hash, created_at: now, role, totp: None, disabled: false,
            must_change_password: false, password_changed_at: now, last_login: 0, failed_attempts: 0, locked_until: 0,
        }
    }

    /// Counts a wrong password or code; locks the account after too many in a row.
    pub fn record_failure(&mut self, now: u64) {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        if self.failed_attempts >= ACCOUNT_LOCK_AFTER { self.locked_until = now + ACCOUNT_LOCK_SECS; }
    }

    pub fn record_login(&mut self, now: u64) {
        self.failed_attempts = 0;
        self.locked_until = 0;
        self.last_login = now;
    }

    pub fn locked_for(&self, now: u64) -> u64 { self.locked_until.saturating_sub(now) }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SecurityPolicy {
    /// Minimum length of new passwords (10 to 64).
    pub min_password_length: usize,
    /// Every account must use two-factor authentication.
    pub require_two_factor: bool,
}

impl Default for SecurityPolicy {
    fn default() -> Self { Self { min_password_length: DEFAULT_MIN_PASSWORD_LEN, require_two_factor: false } }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Accounts {
    pub users: Vec<UserAccount>,
    pub policy: SecurityPolicy,
}

/// Account of the single administrator of consoles before 0.4.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyAccount {
    username: String,
    password_hash: String,
    created_at: u64,
    #[serde(default)]
    totp: Option<crate::totp::TotpConfig>,
}

impl Accounts {
    pub fn load(config_dir: &Path) -> Self {
        fs::read_to_string(config_dir.join(ACCOUNTS_FILE)).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
    }

    pub fn save(&self, config_dir: &Path, write: impl Fn(&Path, &[u8]) -> std::io::Result<()>) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|_| "error.accountSave".to_string())?;
        let temp = config_dir.join(format!("{ACCOUNTS_FILE}.tmp"));
        write(&temp, &bytes).and_then(|_| fs::rename(&temp, config_dir.join(ACCOUNTS_FILE))).map_err(|_| "error.accountSave".to_string())
    }

    /// Turns the administrator of an older console into the first account, once. Returns the
    /// name of the migrated account. The old file is removed only after the new one is saved.
    pub fn migrate_legacy(config_dir: &Path, write: impl Fn(&Path, &[u8]) -> std::io::Result<()>) -> Option<String> {
        if config_dir.join(ACCOUNTS_FILE).exists() { return None; }
        let legacy_path = config_dir.join(LEGACY_ACCOUNT_FILE);
        let legacy: LegacyAccount = serde_json::from_str(&fs::read_to_string(&legacy_path).ok()?).ok()?;
        let mut user = UserAccount::new(&legacy.username, legacy.password_hash, Role::Admin, legacy.created_at);
        user.totp = legacy.totp;
        user.password_changed_at = legacy.created_at;
        let accounts = Self { users: vec![user], policy: SecurityPolicy::default() };
        accounts.save(config_dir, write).ok()?;
        let _ = fs::remove_file(&legacy_path);
        Some(legacy.username)
    }

    pub fn find(&self, username: &str) -> Option<&UserAccount> {
        self.users.iter().find(|user| user.username.eq_ignore_ascii_case(username))
    }

    pub fn find_mut(&mut self, username: &str) -> Option<&mut UserAccount> {
        self.users.iter_mut().find(|user| user.username.eq_ignore_ascii_case(username))
    }

    /// Administrators that can still sign in: there must always be at least one.
    pub fn active_admins(&self) -> usize {
        self.users.iter().filter(|user| user.role == Role::Admin && !user.disabled).count()
    }
}

pub fn validate_username(username: &str) -> Result<(), String> {
    let length = username.chars().count();
    if !(3..=32).contains(&length) || !username.chars().all(|c| c.is_alphanumeric() || "._-".contains(c)) {
        return Err("error.usernameInvalid".into());
    }
    Ok(())
}

/// Common passwords and patterns that guessing tools try first. Compared in lower case,
/// ignoring digits and symbols added at the end ("Password2024!" is "password").
const COMMON: &[&str] = &[
    "password", "motdepasse", "passw0rd", "azerty", "azertyuiop", "qwerty", "qwertyuiop", "letmein", "welcome", "bienvenue",
    "admin", "administrator", "administrateur", "root", "changeme", "secret", "iloveyou", "jetaime", "soleil", "doudou",
    "football", "baseball", "dragon", "monkey", "master", "sunshine", "princess", "shadow", "superman", "batman",
    "trustno", "starwars", "pokemon", "chocolat", "loulou", "marseille", "paris", "nicolas", "camille", "veilleparc",
    "veille-parc", "lycee", "college", "ecole", "school", "informatique", "computer", "ordinateur", "windows", "linux",
];

pub fn validate_password(password: &str, policy: &SecurityPolicy, username: &str) -> Result<(), String> {
    let length = password.chars().count();
    let minimum = policy.min_password_length.clamp(10, 64);
    if length < minimum || password.len() > 1024 { return Err(format!("error.passwordTooShort|{minimum}")); }
    let lower = password.to_lowercase();
    let core = lower.trim_end_matches(|c: char| c.is_ascii_digit() || c.is_ascii_punctuation());
    if COMMON.iter().any(|word| core == *word || lower.starts_with(word) && core.len() <= word.len() + 2) { return Err("error.passwordCommon".into()); }
    if !username.is_empty() && lower.contains(&username.to_lowercase()) { return Err("error.passwordHasUsername".into()); }
    let chars: Vec<char> = password.chars().collect();
    let distinct = { let mut seen = chars.clone(); seen.sort_unstable(); seen.dedup(); seen.len() };
    // Keyboard or alphabet runs ("abcdef…", "123456…"), even with a break or two.
    let steps = chars.windows(2).filter(|pair| (pair[1] as i64 - pair[0] as i64).abs() == 1).count();
    let only_digits = chars.iter().all(|c| c.is_ascii_digit());
    if distinct < 5 || only_digits || steps * 10 >= (chars.len() - 1) * 7 { return Err("error.passwordWeak".into()); }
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

/// Hash checked when the username does not exist, so the answer takes as long either way.
pub fn dummy_hash() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| hash_password("not a real password, only for timing").unwrap_or_default())
}

/// The open session. Role, lock and pending steps are read again from the account at every
/// command, so a change made by an administrator applies at once.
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
        self.pending_totp = None;
        self.session = Some(Session { username: username.to_owned(), last_activity: now });
    }
}

/// What the user must do before using the console, if anything: every other command answers
/// with this code until it is done.
pub fn pending_step(user: &UserAccount, policy: &SecurityPolicy) -> Option<&'static str> {
    if user.must_change_password { Some("auth.mustChangePassword") }
    else if policy.require_two_factor && user.totp.is_none() { Some("auth.twoFactorRequired") }
    else { None }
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
    fn console_lockout_grows_after_free_attempts() {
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
    fn an_account_locks_after_ten_failures_in_a_row() {
        let mut user = UserAccount::new("tech", String::new(), Role::Technician, 0);
        for _ in 0..9 { user.record_failure(100); }
        assert_eq!(user.locked_for(100), 0);
        user.record_failure(100);
        assert_eq!(user.locked_for(100), ACCOUNT_LOCK_SECS);
        user.record_login(200);
        assert_eq!((user.failed_attempts, user.locked_for(200), user.last_login), (0, 0, 200));
    }

    #[test]
    fn password_policy() {
        let policy = SecurityPolicy::default();
        assert!(validate_password("short pass", &policy, "admin").is_err());
        assert_eq!(validate_password("Password2024!", &policy, "admin"), Err("error.passwordCommon".into()));
        assert_eq!(validate_password("azertyuiop12", &policy, "admin"), Err("error.passwordCommon".into()));
        assert_eq!(validate_password("marie.dupont-1987", &policy, "marie.dupont"), Err("error.passwordHasUsername".into()));
        assert_eq!(validate_password("aaaaaaaaaaaa", &policy, "admin"), Err("error.passwordWeak".into()));
        assert_eq!(validate_password("abcdefghijklm", &policy, "admin"), Err("error.passwordWeak".into()));
        assert_eq!(validate_password("123456789012", &policy, "admin"), Err("error.passwordWeak".into()));
        assert!(validate_password("violet trombone 42", &policy, "admin").is_ok());
        assert!(validate_password("Password is the first word here", &policy, "admin").is_ok(), "a long passphrase that starts with a common word is fine");
        let strict = SecurityPolicy { min_password_length: 20, ..policy };
        assert_eq!(validate_password("violet trombone 42", &strict, "admin"), Err("error.passwordTooShort|20".into()));
    }

    #[test]
    fn credential_rules() {
        assert!(validate_username("admin").is_ok());
        assert!(validate_username("ad").is_err());
        assert!(validate_username("bad name").is_err());
        assert_eq!(Role::parse("technician"), Ok(Role::Technician));
        let mut user = UserAccount::new("tech", String::new(), Role::Technician, 0);
        let strict = SecurityPolicy { require_two_factor: true, ..SecurityPolicy::default() };
        assert_eq!(pending_step(&user, &SecurityPolicy::default()), None);
        assert_eq!(pending_step(&user, &strict), Some("auth.twoFactorRequired"));
        user.must_change_password = true;
        assert_eq!(pending_step(&user, &strict), Some("auth.mustChangePassword"));
        assert!(Role::parse("root").is_err());
        assert!(Role::Admin > Role::Technician && Role::Technician > Role::Viewer);
    }

    #[test]
    fn the_old_single_administrator_becomes_the_first_account() {
        let dir = std::env::temp_dir().join(format!("veille-accounts-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(LEGACY_ACCOUNT_FILE), r#"{"username":"direction","passwordHash":"$argon2id$x","createdAt":42}"#).unwrap();
        let write = |path: &Path, bytes: &[u8]| fs::write(path, bytes);
        assert_eq!(Accounts::migrate_legacy(&dir, write), Some("direction".into()));
        assert!(!dir.join(LEGACY_ACCOUNT_FILE).exists());
        let accounts = Accounts::load(&dir);
        let user = accounts.find("DIRECTION").unwrap();
        assert_eq!((user.role, user.created_at, user.password_hash.as_str()), (Role::Admin, 42, "$argon2id$x"));
        assert_eq!(Accounts::migrate_legacy(&dir, write), None, "only once");
        let _ = fs::remove_dir_all(&dir);
    }
}
