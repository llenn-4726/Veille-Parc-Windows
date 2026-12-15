//! Encrypted backup of the console: accounts, settings, paired computers, inventory, tickets,
//! incident history, service levels, the phone certificate and the activity log.
//!
//! File layout: `MAGIC`, a 16-byte salt, a 12-byte nonce, then the archive (JSON) encrypted with
//! ChaCha20-Poly1305. The key comes from the backup password through Argon2id, so the file can be
//! kept on a USB key or a shared drive: without the password it reveals nothing, and any change
//! to it is detected.
//!
//! A restore never writes over the files of the running console: the archive is unpacked into
//! `restore-pending/`, and the next start moves the current files to `before-restore-<time>/`
//! and puts the restored ones in place before anything is loaded.

use argon2::{Algorithm, Argon2, Params, Version};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const MAGIC: &[u8] = b"VEILLE-PARC-BACKUP/1\n";
pub const EXTENSION: &str = "vpbackup";
pub const MAX_BACKUP_BYTES: usize = 32 * 1024 * 1024;
pub const PENDING_DIR: &str = "restore-pending";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
pub const FORMAT: u32 = 1;
/// Written last into `restore-pending/`: without it the restore was interrupted and is ignored.
const COMPLETE_MARKER: &str = ".complete";

/// Files of the configuration folder that a backup holds.
const FILES: &[&str] = &[
    "accounts.json", "preferences.json", "clients.json", "client-token.txt", "mobile-access.json", "notifications.json",
    "devices.json", "maintenance.json", "tickets.json", "incident-history.json", "sla.json",
    "mobile-tls-cert.pem", "mobile-tls-key.pem",
];

/// Configuration files and daily activity logs (`audit-<day>.jsonl`). Nothing else: no path,
/// no hidden file, no metrics (they are rebuilt within a day).
pub fn is_backed_up(name: &str) -> bool {
    FILES.contains(&name)
        || name.strip_prefix("audit-").and_then(|rest| rest.strip_suffix(".jsonl")).is_some_and(|day| !day.is_empty() && day.len() <= 8 && day.chars().all(|c| c.is_ascii_digit()))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Archive {
    pub format: u32,
    pub created_at: u64,
    pub app_version: String,
    pub files: BTreeMap<String, String>,
}

/// Reads the files to back up. Files that are missing or not text are left out.
pub fn collect(config_dir: &Path) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    if let Ok(entries) = fs::read_dir(config_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_backed_up(&name) || !entry.file_type().is_ok_and(|kind| kind.is_file()) { continue; }
            if let Ok(text) = fs::read_to_string(entry.path()) { files.insert(name, text); }
        }
    }
    files
}

fn derive_key(password: &str, salt: &[u8]) -> Result<LessSafeKey, String> {
    // 64 MiB and 3 passes: a few hundred milliseconds here, slow enough against guessing.
    let params = Params::new(64 * 1024, 3, 1, Some(32)).map_err(|_| "error.backupFailed".to_string())?;
    let mut key = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(password.as_bytes(), salt, &mut key).map_err(|_| "error.backupFailed".to_string())?;
    UnboundKey::new(&CHACHA20_POLY1305, &key).map(LessSafeKey::new).map_err(|_| "error.backupFailed".to_string())
}

pub fn seal(archive: &Archive, password: &str) -> Result<Vec<u8>, String> {
    let mut plain = serde_json::to_vec(archive).map_err(|_| "error.backupFailed".to_string())?;
    if plain.len() > MAX_BACKUP_BYTES { return Err("error.backupTooLarge".into()); }
    let random = SystemRandom::new();
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    random.fill(&mut salt).and_then(|_| random.fill(&mut nonce)).map_err(|_| "error.backupFailed".to_string())?;
    let key = derive_key(password, &salt)?;
    let header = [MAGIC, &salt].concat();
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&header), &mut plain).map_err(|_| "error.backupFailed".to_string())?;
    Ok([header.as_slice(), &nonce, &plain].concat())
}

pub fn open(bytes: &[u8], password: &str) -> Result<Archive, String> {
    if bytes.len() > MAX_BACKUP_BYTES + 1024 { return Err("error.backupTooLarge".into()); }
    let header_len = MAGIC.len() + SALT_LEN;
    if bytes.len() < header_len + NONCE_LEN + 16 || !bytes.starts_with(MAGIC) { return Err("error.backupFormat".into()); }
    let (header, rest) = bytes.split_at(header_len);
    let (nonce, sealed) = rest.split_at(NONCE_LEN);
    let key = derive_key(password, &header[MAGIC.len()..])?;
    let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| "error.backupFormat".to_string())?;
    let mut data = sealed.to_vec();
    // A wrong password and a modified file look the same: the tag does not match.
    let plain = key.open_in_place(nonce, Aad::from(header), &mut data).map_err(|_| "error.backupPassword".to_string())?;
    let archive: Archive = serde_json::from_slice(plain).map_err(|_| "error.backupFormat".to_string())?;
    if archive.format != FORMAT || archive.files.keys().any(|name| !is_backed_up(name)) || !archive.files.contains_key("accounts.json") {
        return Err("error.backupFormat".into());
    }
    Ok(archive)
}

/// Unpacks the archive into `restore-pending/`; the next start applies it. `user` is the
/// administrator who asked for it, logged once the restore is applied.
pub fn stage(config_dir: &Path, archive: &Archive, user: &str, write: impl Fn(&Path, &[u8]) -> std::io::Result<()>) -> Result<(), String> {
    let pending = config_dir.join(PENDING_DIR);
    let _ = fs::remove_dir_all(&pending);
    fs::create_dir_all(&pending).map_err(|_| "error.restoreFailed".to_string())?;
    for (name, text) in &archive.files {
        if !is_backed_up(name) { return Err("error.backupFormat".into()); }
        write(&pending.join(name), text.as_bytes()).map_err(|_| "error.restoreFailed".to_string())?;
    }
    write(&pending.join(COMPLETE_MARKER), user.as_bytes()).map_err(|_| "error.restoreFailed".to_string())
}

/// Applies a staged restore, if there is a complete one. The files it replaces, and the backed-up
/// files it does not hold, move to `before-restore-<now>/`. Returns the number of restored files
/// and the administrator who asked for the restore.
pub fn apply_pending(config_dir: &Path, now: u64) -> Option<(usize, String)> {
    let pending = config_dir.join(PENDING_DIR);
    let Ok(user) = fs::read_to_string(pending.join(COMPLETE_MARKER)) else {
        let _ = fs::remove_dir_all(&pending);
        return None;
    };
    let previous = config_dir.join(format!("before-restore-{now}"));
    fs::create_dir_all(&previous).ok()?;
    for entry in fs::read_dir(config_dir).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_backed_up(&name) || name == crate::account::LEGACY_ACCOUNT_FILE { let _ = fs::rename(entry.path(), previous.join(&name)); }
    }
    let mut restored = 0;
    for entry in fs::read_dir(&pending).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_backed_up(&name) && fs::rename(entry.path(), config_dir.join(&name)).is_ok() { restored += 1; }
    }
    let _ = fs::remove_dir_all(&pending);
    Some((restored, user.chars().take(32).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive() -> Archive {
        let mut files = BTreeMap::new();
        files.insert("accounts.json".into(), r#"{"users":[]}"#.into());
        files.insert("audit-20500.jsonl".into(), "{}\n".into());
        Archive { format: FORMAT, created_at: 42, app_version: "0.4.0".into(), files }
    }

    #[test]
    fn only_configuration_files_and_activity_logs_are_kept() {
        for name in ["accounts.json", "client-token.txt", "mobile-tls-key.pem", "audit-20500.jsonl"] { assert!(is_backed_up(name), "{name}"); }
        for name in ["../accounts.json", "a/accounts.json", "audit-.jsonl", "audit-1x.jsonl", "performance-20500.jsonl", ".complete", "restore-pending", "admin-account.json"] {
            assert!(!is_backed_up(name), "{name}");
        }
    }

    #[test]
    fn a_backup_opens_only_with_its_password_and_unchanged() {
        let sealed = seal(&archive(), "correct horse battery").unwrap();
        assert!(sealed.starts_with(MAGIC));
        assert!(!sealed.windows(9).any(|window| window == b"\"users\":["), "the content is encrypted");
        let opened = open(&sealed, "correct horse battery").unwrap();
        assert_eq!((opened.created_at, opened.files.len()), (42, 2));
        assert_eq!(open(&sealed, "wrong horse battery").err(), Some("error.backupPassword".into()));
        let mut changed = sealed.clone();
        let last = changed.len() - 20;
        changed[last] ^= 1;
        assert_eq!(open(&changed, "correct horse battery").err(), Some("error.backupPassword".into()));
        let mut salt_changed = sealed.clone();
        salt_changed[MAGIC.len()] ^= 1;
        assert!(open(&salt_changed, "correct horse battery").is_err(), "the salt is authenticated too");
        assert_eq!(open(b"not a backup", "x").err(), Some("error.backupFormat".into()));
    }

    #[test]
    fn an_archive_with_other_files_is_refused() {
        let mut bad = archive();
        bad.files.insert("../evil.json".into(), String::new());
        let sealed = seal(&bad, "correct horse battery").unwrap();
        assert_eq!(open(&sealed, "correct horse battery").err(), Some("error.backupFormat".into()));
    }

    #[test]
    fn a_restore_is_applied_at_the_next_start_and_keeps_the_old_files() {
        let dir = std::env::temp_dir().join(format!("veille-backup-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("accounts.json"), "old").unwrap();
        fs::write(dir.join("tickets.json"), "old tickets").unwrap();
        fs::write(dir.join("performance-20500.jsonl"), "metrics").unwrap();
        let write = |path: &Path, bytes: &[u8]| fs::write(path, bytes);
        assert_eq!(apply_pending(&dir, 1), None, "nothing staged");
        stage(&dir, &archive(), "boss", write).unwrap();
        // Interrupted restore: no marker, nothing applied.
        fs::remove_file(dir.join(PENDING_DIR).join(COMPLETE_MARKER)).unwrap();
        assert_eq!(apply_pending(&dir, 1), None);
        assert_eq!(fs::read_to_string(dir.join("accounts.json")).unwrap(), "old");
        stage(&dir, &archive(), "boss", write).unwrap();
        assert_eq!(apply_pending(&dir, 7), Some((2, "boss".into())));
        assert_eq!(fs::read_to_string(dir.join("accounts.json")).unwrap(), r#"{"users":[]}"#);
        assert!(!dir.join("tickets.json").exists(), "files the backup does not hold are moved away too");
        assert_eq!(fs::read_to_string(dir.join("before-restore-7").join("tickets.json")).unwrap(), "old tickets");
        assert!(dir.join("performance-20500.jsonl").exists(), "metrics stay");
        assert!(!dir.join(PENDING_DIR).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
