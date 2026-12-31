//! Single-use, time-limited cluster join tokens (default TTL 24h, consumed on use).
//!
//! Tokens are generated from 256 bits of cryptographic entropy (`aws_lc_rs::rand::SystemRandom`)
//! and persisted only as SHA-256 digests (`0600` on disk) so leaking the token store never
//! discloses usable join secrets.

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Default join token lifetime (24 hours).
pub const DEFAULT_JOIN_TOKEN_TTL: Duration = Duration::from_secs(24 * 3600);

/// Prefix identifying tachyk single-use join tokens.
pub const JOIN_TOKEN_PREFIX: &str = "tkj_";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum JoinTokenError {
    #[error("invalid join token format")]
    InvalidFormat,
    #[error("join token not found")]
    NotFound,
    #[error("join token has expired")]
    Expired,
    #[error("join token has already been consumed")]
    AlreadyUsed,
    #[error("join token has been revoked")]
    Revoked,
    #[error("cryptographic RNG failure")]
    RngFailure,
    #[error("join token store I/O error: {0}")]
    Io(String),
}

/// Non-sensitive metadata for a join token record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JoinTokenRecord {
    pub id: String,
    pub secret_sha256_hex: String,
    pub role: String,
    pub description: Option<String>,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub single_use: bool,
    pub used_at_unix: Option<u64>,
    pub used_by: Option<String>,
    pub revoked: bool,
}

/// Returned once when a new join token is minted.
#[derive(Clone)]
pub struct IssuedJoinToken {
    pub id: String,
    pub token: String,
    pub role: String,
    pub expires_at_unix: u64,
    pub single_use: bool,
}

impl std::fmt::Debug for IssuedJoinToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedJoinToken")
            .field("id", &self.id)
            .field("token", &"[REDACTED]")
            .field("role", &self.role)
            .field("expires_at_unix", &self.expires_at_unix)
            .field("single_use", &self.single_use)
            .finish()
    }
}

/// Details returned when a join token is atomically verified and consumed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedJoinToken {
    pub id: String,
    pub role: String,
    pub consumed_by: String,
    pub consumed_at_unix: u64,
}

/// Thread-safe, optionally file-backed store for single-use, time-limited join tokens.
pub struct JoinTokenStore {
    inner: Mutex<HashMap<String, JoinTokenRecord>>,
    path: Option<PathBuf>,
}

impl JoinTokenStore {
    /// Creates an in-memory join token store.
    pub fn in_memory() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            path: None,
        }
    }

    /// Opens (or creates) a `0600` JSON-backed join token store on disk.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, JoinTokenError> {
        let path = path.into();
        let records = if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| JoinTokenError::Io(e.to_string()))?;
            let list: Vec<JoinTokenRecord> =
                serde_json::from_str(&raw).map_err(|e| JoinTokenError::Io(e.to_string()))?;
            list.into_iter().map(|r| (r.id.clone(), r)).collect()
        } else {
            HashMap::new()
        };
        Ok(Self {
            inner: Mutex::new(records),
            path: Some(path),
        })
    }

    /// Issues a new single-use join token with the given TTL (defaults to 24 hours).
    pub fn issue(
        &self,
        ttl: Option<Duration>,
        role: impl Into<String>,
        description: Option<String>,
    ) -> Result<IssuedJoinToken, JoinTokenError> {
        let now = now_unix_secs();
        self.issue_at(
            now,
            ttl.unwrap_or(DEFAULT_JOIN_TOKEN_TTL),
            role,
            description,
        )
    }

    /// Issues a single-use join token at an explicit Unix timestamp (deterministic for tests).
    pub fn issue_at(
        &self,
        now_unix: u64,
        ttl: Duration,
        role: impl Into<String>,
        description: Option<String>,
    ) -> Result<IssuedJoinToken, JoinTokenError> {
        let rng = SystemRandom::new();
        let mut id_bytes = [0u8; 6];
        let mut secret_bytes = [0u8; 32];
        rng.fill(&mut id_bytes)
            .map_err(|_| JoinTokenError::RngFailure)?;
        rng.fill(&mut secret_bytes)
            .map_err(|_| JoinTokenError::RngFailure)?;

        let id = hex_encode(&id_bytes);
        let secret = hex_encode(&secret_bytes);
        let token = format!("{JOIN_TOKEN_PREFIX}{id}.{secret}");
        let secret_sha256_hex = sha256_hex(secret.as_bytes());
        let role = role.into();
        let expires_at_unix = now_unix.saturating_add(ttl.as_secs().max(1));

        let record = JoinTokenRecord {
            id: id.clone(),
            secret_sha256_hex,
            role: role.clone(),
            description,
            created_at_unix: now_unix,
            expires_at_unix,
            single_use: true,
            used_at_unix: None,
            used_by: None,
            revoked: false,
        };

        let mut guard = self.inner.lock();
        guard.insert(id.clone(), record);
        self.persist_locked(&guard)?;

        Ok(IssuedJoinToken {
            id,
            token,
            role,
            expires_at_unix,
            single_use: true,
        })
    }

    /// Verifies and atomically consumes a single-use join token.
    pub fn consume(
        &self,
        presented_token: &str,
        consumer_node: &str,
    ) -> Result<ConsumedJoinToken, JoinTokenError> {
        self.consume_at(presented_token, consumer_node, now_unix_secs())
    }

    /// Verifies and atomically consumes a join token at an explicit Unix timestamp.
    pub fn consume_at(
        &self,
        presented_token: &str,
        consumer_node: &str,
        now_unix: u64,
    ) -> Result<ConsumedJoinToken, JoinTokenError> {
        let rest = presented_token
            .trim()
            .strip_prefix(JOIN_TOKEN_PREFIX)
            .ok_or(JoinTokenError::InvalidFormat)?;
        let (id, secret) = rest.split_once('.').ok_or(JoinTokenError::InvalidFormat)?;
        if id.is_empty() || secret.is_empty() {
            return Err(JoinTokenError::InvalidFormat);
        }

        let presented_hash = sha256_hex(secret.as_bytes());
        let mut guard = self.inner.lock();
        let rec = guard.get_mut(id).ok_or(JoinTokenError::NotFound)?;

        if !ct_eq_str(&rec.secret_sha256_hex, &presented_hash) {
            return Err(JoinTokenError::NotFound);
        }
        if rec.revoked {
            return Err(JoinTokenError::Revoked);
        }
        if rec.single_use && rec.used_at_unix.is_some() {
            return Err(JoinTokenError::AlreadyUsed);
        }
        if now_unix >= rec.expires_at_unix {
            return Err(JoinTokenError::Expired);
        }

        rec.used_at_unix = Some(now_unix);
        rec.used_by = Some(consumer_node.to_string());
        let out = ConsumedJoinToken {
            id: rec.id.clone(),
            role: rec.role.clone(),
            consumed_by: consumer_node.to_string(),
            consumed_at_unix: now_unix,
        };
        self.persist_locked(&guard)?;
        Ok(out)
    }

    /// Revokes a join token by ID so it can no longer be used.
    pub fn revoke(&self, token_id: &str) -> Result<(), JoinTokenError> {
        let mut guard = self.inner.lock();
        let rec = guard.get_mut(token_id).ok_or(JoinTokenError::NotFound)?;
        rec.revoked = true;
        self.persist_locked(&guard)
    }

    /// Lists all token metadata records (hashes only, never plaintext secrets).
    pub fn list(&self) -> Vec<JoinTokenRecord> {
        let guard = self.inner.lock();
        let mut list: Vec<JoinTokenRecord> = guard.values().cloned().collect();
        list.sort_by(|a, b| {
            a.created_at_unix
                .cmp(&b.created_at_unix)
                .then(a.id.cmp(&b.id))
        });
        list
    }

    /// Removes expired or consumed tokens older than `now_unix`.
    pub fn prune_expired(&self, now_unix: u64) -> Result<usize, JoinTokenError> {
        let mut guard = self.inner.lock();
        let before = guard.len();
        guard.retain(|_, r| now_unix < r.expires_at_unix && !r.revoked);
        let removed = before.saturating_sub(guard.len());
        if removed > 0 {
            self.persist_locked(&guard)?;
        }
        Ok(removed)
    }

    fn persist_locked(&self, map: &HashMap<String, JoinTokenRecord>) -> Result<(), JoinTokenError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| JoinTokenError::Io(e.to_string()))?;
        }
        let mut list: Vec<&JoinTokenRecord> = map.values().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        let json =
            serde_json::to_string_pretty(&list).map_err(|e| JoinTokenError::Io(e.to_string()))?;
        write_atomic_0600(path, json.as_bytes()).map_err(|e| JoinTokenError::Io(e.to_string()))
    }
}

fn write_atomic_0600(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, data)?;
    }
    fs::rename(&tmp, path)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::TempDir;

    #[test]
    fn single_use_join_token_consumed_on_first_use_and_rejects_replay() {
        let store = JoinTokenStore::in_memory();
        let issued = store
            .issue_at(
                1_700_000_000,
                DEFAULT_JOIN_TOKEN_TTL,
                "worker",
                Some("node-a".into()),
            )
            .unwrap();
        assert_eq!(issued.expires_at_unix, 1_700_000_000 + 86_400);

        let ok = store
            .consume_at(&issued.token, "node-a", 1_700_000_100)
            .unwrap();
        assert_eq!(ok.role, "worker");
        assert_eq!(ok.consumed_by, "node-a");

        // Second use must fail with AlreadyUsed.
        assert_eq!(
            store.consume_at(&issued.token, "node-b", 1_700_000_101),
            Err(JoinTokenError::AlreadyUsed)
        );
    }

    #[test]
    fn join_token_expires_after_ttl_and_can_be_revoked() {
        let store = JoinTokenStore::in_memory();
        let t1 = store
            .issue_at(1_700_000_000, Duration::from_secs(60), "worker", None)
            .unwrap();
        assert_eq!(
            store.consume_at(&t1.token, "node-a", 1_700_000_060),
            Err(JoinTokenError::Expired)
        );

        let t2 = store
            .issue_at(1_700_000_000, DEFAULT_JOIN_TOKEN_TTL, "worker", None)
            .unwrap();
        store.revoke(&t2.id).unwrap();
        assert_eq!(
            store.consume_at(&t2.token, "node-a", 1_700_000_010),
            Err(JoinTokenError::Revoked)
        );
    }

    #[test]
    fn join_token_concurrent_consume_allows_exactly_one_winner() {
        let store = Arc::new(JoinTokenStore::in_memory());
        let issued = store.issue(None, "worker", None).unwrap();
        let mut handles = Vec::new();
        for i in 0..8 {
            let s = Arc::clone(&store);
            let tok = issued.token.clone();
            handles.push(std::thread::spawn(move || {
                s.consume(&tok, &format!("node-{i}")).is_ok()
            }));
        }
        let winners = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|&ok| ok)
            .count();
        assert_eq!(
            winners, 1,
            "exactly one concurrent joiner may consume a single-use token"
        );
    }

    #[test]
    fn join_token_store_persists_hashes_with_0600_mode() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("join-tokens.json");
        let store = JoinTokenStore::open(&path).unwrap();
        let issued = store.issue(None, "worker", None).unwrap();

        let disk_raw = fs::read_to_string(&path).unwrap();
        assert!(
            !disk_raw.contains(&issued.token),
            "plaintext token must never be persisted"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let reopened = JoinTokenStore::open(&path).unwrap();
        assert!(reopened.consume(&issued.token, "node-1").is_ok());
        let reopened2 = JoinTokenStore::open(&path).unwrap();
        assert_eq!(
            reopened2.consume(&issued.token, "node-2"),
            Err(JoinTokenError::AlreadyUsed)
        );
    }
}
