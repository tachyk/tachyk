//! Kubernetes Secrets Encryption at Rest (Envelope Encryption & KMS v2).
//!
//! Provides pure-Rust envelope encryption for Kubernetes `Secret` objects (and any
//! configured resource prefixes) before persistence in `tachyk-store` / WAL:
//!
//! - Per-secret random 256-bit DEK + 96-bit random nonce.
//! - AEAD encryption (`AES-256-GCM` or `ChaCha20-Poly1305`) via `aws-lc-rs` with
//!   Associated Data (AAD) bound to the resource key, provider, key ID, and cipher so
//!   ciphertext cannot be transplanted across namespaces or keys.
//! - Versioned envelope header:
//!   `tachyk:enc:v1:<provider>:<key_id>:<cipher>:<b64_wrapped_dek>:<b64_nonce>:<b64_ciphertext>`
//! - Transparent read compatibility for legacy unencrypted secrets during migration
//!   and ordered multi-key decryption fallback during zero-downtime key rotation.
//! - Pluggable `KmsProvider` trait with:
//!   - `LocalKekProvider` (32-byte keys from file/env or Kubernetes `EncryptionConfiguration` YAML/JSON)
//!   - `KmsV2UnixSocketProvider` (Kubernetes KMS v2 compatible JSON-over-UDS client with health check & DEK caching)
//! - Key material is securely zeroized in memory on drop.

use aws_lc_rs::aead::{
    AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::Duration;
use thiserror::Error;

/// Length in bytes of a 256-bit symmetric key (DEK or KEK).
pub const KEY_LEN: usize = 32;

/// Default store key prefix for Kubernetes `Secret` objects.
pub const DEFAULT_SECRETS_PREFIX: &str = "k8s/v1/secrets/";

/// Versioned prefix for every encrypted envelope payload.
pub const ENVELOPE_PREFIX: &str = "tachyk:enc:v1:";

/// Default filename inside `data_dir` for the auto-generated local secrets encryption key.
pub const DEFAULT_AUTO_SECRETS_KEY_FILE: &str = "secrets.key";

/// Default key ID used when loading a standalone key file without an `EncryptionConfiguration`.
pub const DEFAULT_LOCAL_KEY_ID: &str = "key-v1";

/// Errors returned by the Secrets envelope encryption engine and KMS providers.
#[derive(Debug, Error)]
pub enum EncryptionError {
    #[error("key id must not be empty or contain ':'")]
    InvalidKeyId,
    #[error("invalid key material length (expected 32 bytes, got {0})")]
    InvalidKeyLength(usize),
    #[error("invalid key encoding: {0}")]
    InvalidKeyEncoding(String),
    #[error("unknown encryption key id: {0}")]
    UnknownKeyId(String),
    #[error("AEAD authentication failed (tampered ciphertext, wrong key, or AAD mismatch)")]
    AuthenticationFailed,
    #[error("malformed encrypted envelope: {0}")]
    MalformedEnvelope(String),
    #[error("unsupported cipher suite: {0}")]
    UnsupportedCipher(String),
    #[error("plaintext secret read rejected (identity fallback disabled)")]
    PlaintextRejected,
    #[error("no encryption providers configured")]
    NoProvidersConfigured,
    #[error("KMS provider error: {0}")]
    KmsProvider(String),
    #[error("encryption configuration error: {0}")]
    Config(String),
    #[error("cryptographic RNG failure")]
    RngFailure,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Supported AEAD cipher suites for per-secret DEK encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CipherSuite {
    #[default]
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl CipherSuite {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
        }
    }

    pub fn parse(s: &str) -> Result<Self, EncryptionError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes-256-gcm" | "aes256gcm" | "aesgcm" => Ok(Self::Aes256Gcm),
            "chacha20-poly1305" | "chacha20poly1305" => Ok(Self::ChaCha20Poly1305),
            other => Err(EncryptionError::UnsupportedCipher(other.to_string())),
        }
    }

    fn algorithm(self) -> &'static aws_lc_rs::aead::Algorithm {
        match self {
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

/// 256-bit symmetric key material that is securely zeroized in memory on drop.
pub struct SecretKeyBytes(tachyk_wal::secret_memory::SecretMemory);

impl SecretKeyBytes {
    /// Creates a new zeroizing key wrapper and wipes the caller's stack copy.
    pub fn new(mut bytes: [u8; KEY_LEN]) -> Self {
        let out = Self(tachyk_wal::secret_memory::SecretMemory::from_slice(&bytes));
        zeroize_slice(&mut bytes);
        out
    }

    /// Parses a 32-byte key from raw bytes, 64-char hex, or standard/URL-safe base64.
    pub fn from_encoded_bytes(raw: &[u8]) -> Result<Self, EncryptionError> {
        if raw.len() == KEY_LEN {
            let mut buf = [0u8; KEY_LEN];
            buf.copy_from_slice(raw);
            return Ok(Self::new(buf));
        }
        let text = std::str::from_utf8(raw)
            .map_err(|_| EncryptionError::InvalidKeyLength(raw.len()))?
            .trim();
        Self::from_encoded_str(text)
    }

    /// Parses a 32-byte key from base64 or 64-character hex string.
    pub fn from_encoded_str(text: &str) -> Result<Self, EncryptionError> {
        let trimmed = text.trim();
        if trimmed.len() == KEY_LEN * 2 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut buf = [0u8; KEY_LEN];
            for (i, slot) in buf.iter_mut().enumerate() {
                let byte = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
                    .map_err(|e| EncryptionError::InvalidKeyEncoding(e.to_string()))?;
                *slot = byte;
            }
            return Ok(Self::new(buf));
        }
        let mut decoded = B64
            .decode(trimmed)
            .map_err(|e| EncryptionError::InvalidKeyEncoding(e.to_string()))?;
        if decoded.len() != KEY_LEN {
            let len = decoded.len();
            zeroize_slice(&mut decoded);
            return Err(EncryptionError::InvalidKeyLength(len));
        }
        let mut buf = [0u8; KEY_LEN];
        buf.copy_from_slice(&decoded);
        zeroize_slice(&mut decoded);
        Ok(Self::new(buf))
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        self.0
            .as_slice()
            .try_into()
            .expect("SecretKeyBytes storage always holds KEY_LEN bytes")
    }

    /// Backend that stores this key (`memfd-secret`, `mmap`, or `heap`).
    pub fn backend(&self) -> tachyk_wal::secret_memory::SecretMemoryBackend {
        self.0.backend()
    }

    /// Encodes the key as standard base64 for writing to a `0600` key file.
    pub fn to_base64(&self) -> String {
        B64.encode(self.as_bytes())
    }
}

impl Clone for SecretKeyBytes {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl fmt::Debug for SecretKeyBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKeyBytes([REDACTED])")
    }
}

fn zeroize_slice(slice: &mut [u8]) {
    for b in slice {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

fn random_bytes<const N: usize>() -> Result<[u8; N], EncryptionError> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; N];
    rng.fill(&mut buf)
        .map_err(|_| EncryptionError::RngFailure)?;
    Ok(buf)
}

/// Generates a cryptographically secure random 256-bit key.
pub fn generate_random_key() -> Result<SecretKeyBytes, EncryptionError> {
    Ok(SecretKeyBytes::new(random_bytes::<KEY_LEN>()?))
}

/// Writes a 256-bit key as base64 to `path` with strict `0600` Unix permissions.
pub fn write_key_file_0600(path: &Path, key: &SecretKeyBytes) -> Result<(), EncryptionError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let encoded = format!("{}\n", key.to_base64());
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(encoded.as_bytes())?;
        file.sync_all()?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, encoded.as_bytes())?;
    }
    Ok(())
}

/// Loads a 256-bit key from `path` (supports raw 32 bytes, 64-char hex, or base64).
pub fn load_key_file(path: &Path) -> Result<SecretKeyBytes, EncryptionError> {
    let mut raw = fs::read(path)?;
    let res = SecretKeyBytes::from_encoded_bytes(&raw);
    zeroize_slice(&mut raw);
    res
}

fn validate_label(label: &str) -> Result<(), EncryptionError> {
    if label.is_empty()
        || label.contains(':')
        || label.contains('|')
        || label.chars().any(char::is_whitespace)
    {
        return Err(EncryptionError::InvalidKeyId);
    }
    Ok(())
}

fn build_envelope_aad(
    resource_key: &str,
    provider: &str,
    key_id: &str,
    cipher: CipherSuite,
) -> Vec<u8> {
    format!(
        "tachyk:enc:v1|resource={resource_key}|provider={provider}|key_id={key_id}|cipher={}",
        cipher.as_str()
    )
    .into_bytes()
}

/// Parsed metadata header from an encrypted secret envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeHeader {
    pub version: String,
    pub provider: String,
    pub key_id: String,
    pub cipher: CipherSuite,
}

/// Health and active key status reported by a `KmsProvider`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsStatus {
    pub version: String,
    pub healthz: String,
    pub key_id: String,
}

/// Pluggable Key Management Service (KMS) provider interface for envelope encryption.
pub trait KmsProvider: Send + Sync + fmt::Debug {
    /// Short provider identifier embedded in the envelope header (e.g. `"local"`, `"kmsv2"`).
    fn provider_name(&self) -> &str;

    /// Active primary key ID used when wrapping new DEKs.
    fn primary_key_id(&self) -> String;

    /// Wraps a 256-bit DEK under the provider's active primary KEK.
    /// Returns `(key_id, wrapped_dek_bytes)`.
    fn wrap_dek(
        &self,
        dek: &[u8; KEY_LEN],
        aad: &[u8],
    ) -> Result<(String, Vec<u8>), EncryptionError>;

    /// Unwraps a previously wrapped DEK using `key_id` (or ordered fallback keys).
    fn unwrap_dek(
        &self,
        key_id: &str,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<SecretKeyBytes, EncryptionError>;

    /// Performs a liveness/health check on the provider.
    fn health_check(&self) -> Result<KmsStatus, EncryptionError>;

    /// Returns all key IDs known to this provider (primary key first).
    fn key_ids(&self) -> Vec<String>;
}

/// Local in-process KEK provider supporting multiple versioned 256-bit keys.
///
/// The first key in `keys` is the primary key used for encryption. All keys are tried
/// during decryption (exact `key_id` match first, then ordered fallback), enabling
/// zero-downtime key rotation.
pub struct LocalKekProvider {
    name: String,
    cipher: CipherSuite,
    /// Ordered list of `(key_id, key_material)`; index 0 is the primary key.
    keys: Vec<(String, SecretKeyBytes)>,
}

impl fmt::Debug for LocalKekProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&str> = self.keys.iter().map(|(id, _)| id.as_str()).collect();
        f.debug_struct("LocalKekProvider")
            .field("name", &self.name)
            .field("cipher", &self.cipher)
            .field("key_ids", &ids)
            .finish()
    }
}

impl LocalKekProvider {
    /// Creates a `LocalKekProvider` with a single primary key.
    pub fn new(
        key_id: impl Into<String>,
        key: SecretKeyBytes,
        cipher: CipherSuite,
    ) -> Result<Self, EncryptionError> {
        let provider_name = match cipher {
            CipherSuite::Aes256Gcm => "local-aesgcm",
            CipherSuite::ChaCha20Poly1305 => "local-chacha20",
        };
        Self::with_keys(provider_name, vec![(key_id.into(), key)], cipher)
    }

    /// Creates a `LocalKekProvider` with multiple versioned keys (first = primary).
    pub fn with_keys(
        name: impl Into<String>,
        keys: Vec<(String, SecretKeyBytes)>,
        cipher: CipherSuite,
    ) -> Result<Self, EncryptionError> {
        let name = name.into();
        validate_label(&name)?;
        if keys.is_empty() {
            return Err(EncryptionError::NoProvidersConfigured);
        }
        for (id, _) in &keys {
            validate_label(id)?;
        }
        Ok(Self { name, cipher, keys })
    }

    /// Loads a single-key `LocalKekProvider` from a key file on disk.
    pub fn from_key_file(
        path: &Path,
        key_id: impl Into<String>,
        cipher: CipherSuite,
    ) -> Result<Self, EncryptionError> {
        let key = load_key_file(path)?;
        Self::new(key_id, key, cipher)
    }

    fn unwrap_with_key(
        &self,
        key_id: &str,
        kek: &SecretKeyBytes,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<SecretKeyBytes, EncryptionError> {
        if wrapped_dek.len() < NONCE_LEN + 16 {
            return Err(EncryptionError::MalformedEnvelope(
                "wrapped DEK shorter than nonce + AEAD tag".into(),
            ));
        }
        let nonce_bytes: [u8; NONCE_LEN] = wrapped_dek[..NONCE_LEN]
            .try_into()
            .map_err(|_| EncryptionError::MalformedEnvelope("invalid wrapped DEK nonce".into()))?;
        let mut buf = wrapped_dek[NONCE_LEN..].to_vec();
        let unbound = UnboundKey::new(self.cipher.algorithm(), kek.as_bytes())
            .map_err(|_| EncryptionError::AuthenticationFailed)?;
        let aead_key = LessSafeKey::new(unbound);
        let wrap_aad = build_wrap_aad(&self.name, key_id, aad);
        let plaintext = aead_key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(wrap_aad.as_slice()),
                &mut buf,
            )
            .map_err(|_| EncryptionError::AuthenticationFailed)?;
        if plaintext.len() != KEY_LEN {
            let len = plaintext.len();
            zeroize_slice(&mut buf);
            return Err(EncryptionError::InvalidKeyLength(len));
        }
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(plaintext);
        zeroize_slice(&mut buf);
        Ok(SecretKeyBytes::new(out))
    }
}

fn build_wrap_aad(provider: &str, key_id: &str, aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + provider.len() + key_id.len() + aad.len());
    out.extend_from_slice(b"tachyk:wrap:v1|");
    out.extend_from_slice(provider.as_bytes());
    out.push(b'|');
    out.extend_from_slice(key_id.as_bytes());
    out.push(b'|');
    out.extend_from_slice(aad);
    out
}

impl KmsProvider for LocalKekProvider {
    fn provider_name(&self) -> &str {
        &self.name
    }

    fn primary_key_id(&self) -> String {
        self.keys[0].0.clone()
    }

    fn wrap_dek(
        &self,
        dek: &[u8; KEY_LEN],
        aad: &[u8],
    ) -> Result<(String, Vec<u8>), EncryptionError> {
        let (key_id, kek) = &self.keys[0];
        let nonce_bytes = random_bytes::<NONCE_LEN>()?;
        let unbound = UnboundKey::new(self.cipher.algorithm(), kek.as_bytes())
            .map_err(|_| EncryptionError::AuthenticationFailed)?;
        let aead_key = LessSafeKey::new(unbound);
        let wrap_aad = build_wrap_aad(&self.name, key_id, aad);
        let mut in_out = dek.to_vec();
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(wrap_aad.as_slice()),
                &mut in_out,
            )
            .map_err(|_| EncryptionError::AuthenticationFailed)?;
        let mut wrapped = Vec::with_capacity(NONCE_LEN + in_out.len());
        wrapped.extend_from_slice(&nonce_bytes);
        wrapped.extend_from_slice(&in_out);
        Ok((key_id.clone(), wrapped))
    }

    fn unwrap_dek(
        &self,
        key_id: &str,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<SecretKeyBytes, EncryptionError> {
        // 1. Exact key_id match first.
        if let Some((id, kek)) = self.keys.iter().find(|(id, _)| id == key_id) {
            return self.unwrap_with_key(id, kek, wrapped_dek, aad);
        }
        // 2. Ordered fallback across remaining keys in case key aliases are rotated.
        for (id, kek) in &self.keys {
            if let Ok(dek) = self.unwrap_with_key(id, kek, wrapped_dek, aad) {
                return Ok(dek);
            }
        }
        Err(EncryptionError::UnknownKeyId(key_id.to_string()))
    }

    fn health_check(&self) -> Result<KmsStatus, EncryptionError> {
        Ok(KmsStatus {
            version: "v1-local".to_string(),
            healthz: "ok".to_string(),
            key_id: self.primary_key_id(),
        })
    }

    fn key_ids(&self) -> Vec<String> {
        self.keys.iter().map(|(id, _)| id.clone()).collect()
    }
}

/// Configuration for `KmsV2UnixSocketProvider`.
#[derive(Debug, Clone)]
pub struct KmsV2UnixSocketConfig {
    /// Provider name embedded in the envelope header (e.g. `"kmsv2"` or plugin name).
    pub name: String,
    /// Path to the Unix domain socket (with or without `unix://` prefix).
    pub socket_path: PathBuf,
    /// Maximum number of unwrapped DEKs kept in the bounded in-memory cache.
    pub cache_size: usize,
    /// Read/write socket timeout per KMS RPC.
    pub timeout: Duration,
}

impl KmsV2UnixSocketConfig {
    pub fn new(name: impl Into<String>, endpoint: &str) -> Result<Self, EncryptionError> {
        let name = name.into();
        validate_label(&name)?;
        let stripped = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
        if stripped.is_empty() {
            return Err(EncryptionError::Config("empty KMS socket endpoint".into()));
        }
        Ok(Self {
            name,
            socket_path: PathBuf::from(stripped),
            cache_size: 1000,
            timeout: Duration::from_secs(3),
        })
    }
}

struct DekCache {
    capacity: usize,
    order: VecDeque<[u8; 32]>,
    entries: HashMap<[u8; 32], SecretKeyBytes>,
}

impl DekCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::with_capacity(capacity.min(1024)),
            entries: HashMap::with_capacity(capacity.min(1024)),
        }
    }

    fn cache_key(key_id: &str, wrapped_dek: &[u8], aad: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(key_id.as_bytes());
        h.update(b"|");
        h.update(wrapped_dek);
        h.update(b"|");
        h.update(aad);
        h.finalize().into()
    }

    fn get(&self, key: &[u8; 32]) -> Option<SecretKeyBytes> {
        self.entries.get(key).cloned()
    }

    fn insert(&mut self, key: [u8; 32], dek: SecretKeyBytes) {
        if self.capacity == 0 {
            return;
        }
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.entries.entry(key) {
            e.insert(dek);
            return;
        }
        while self.order.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.order.push_back(key);
        self.entries.insert(key, dek);
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum KmsV2RpcRequest {
    Status,
    Encrypt {
        plaintext: String,
        uid: String,
    },
    Decrypt {
        ciphertext: String,
        key_id: String,
        uid: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct KmsV2RpcResponse {
    #[serde(default)]
    ok: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    healthz: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    ciphertext: Option<String>,
    #[serde(default)]
    plaintext: Option<String>,
}

/// Kubernetes KMS v2 compatible Unix Domain Socket provider with health checks
/// and a bounded, zeroizing DEK cache.
pub struct KmsV2UnixSocketProvider {
    config: KmsV2UnixSocketConfig,
    cache: Mutex<DekCache>,
    last_key_id: Mutex<String>,
}

impl fmt::Debug for KmsV2UnixSocketProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KmsV2UnixSocketProvider")
            .field("name", &self.config.name)
            .field("socket_path", &self.config.socket_path)
            .field("cache_size", &self.config.cache_size)
            .finish()
    }
}

impl KmsV2UnixSocketProvider {
    pub fn new(config: KmsV2UnixSocketConfig) -> Result<Self, EncryptionError> {
        validate_label(&config.name)?;
        let cache = Mutex::new(DekCache::new(config.cache_size));
        Ok(Self {
            config,
            cache,
            last_key_id: Mutex::new(String::new()),
        })
    }

    fn rpc(&self, req: &KmsV2RpcRequest) -> Result<KmsV2RpcResponse, EncryptionError> {
        let mut stream = UnixStream::connect(&self.config.socket_path).map_err(|e| {
            EncryptionError::KmsProvider(format!(
                "connect to KMS v2 socket '{}' failed: {e}",
                self.config.socket_path.display()
            ))
        })?;
        let _ = stream.set_read_timeout(Some(self.config.timeout));
        let _ = stream.set_write_timeout(Some(self.config.timeout));

        let mut payload = serde_json::to_vec(req)
            .map_err(|e| EncryptionError::KmsProvider(format!("serialize KMS request: {e}")))?;
        payload.push(b'\n');
        stream
            .write_all(&payload)
            .map_err(|e| EncryptionError::KmsProvider(format!("write KMS request: {e}")))?;
        stream
            .flush()
            .map_err(|e| EncryptionError::KmsProvider(format!("flush KMS request: {e}")))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| EncryptionError::KmsProvider(format!("read KMS response: {e}")))?;
        if n == 0 {
            return Err(EncryptionError::KmsProvider(
                "KMS v2 plugin closed connection without response".into(),
            ));
        }
        let resp: KmsV2RpcResponse = serde_json::from_str(&line)
            .map_err(|e| EncryptionError::KmsProvider(format!("decode KMS response: {e}")))?;
        if !resp.ok {
            return Err(EncryptionError::KmsProvider(
                resp.error
                    .unwrap_or_else(|| "KMS v2 plugin returned error".to_string()),
            ));
        }
        Ok(resp)
    }

    /// Returns the current number of cached DEKs (useful for telemetry and tests).
    pub fn cached_dek_count(&self) -> usize {
        self.cache.lock().entries.len()
    }
}

impl KmsProvider for KmsV2UnixSocketProvider {
    fn provider_name(&self) -> &str {
        &self.config.name
    }

    fn primary_key_id(&self) -> String {
        if let Ok(status) = self.health_check() {
            return status.key_id;
        }
        let cached = self.last_key_id.lock().clone();
        if cached.is_empty() {
            "kmsv2-unknown".to_string()
        } else {
            cached
        }
    }

    fn wrap_dek(
        &self,
        dek: &[u8; KEY_LEN],
        aad: &[u8],
    ) -> Result<(String, Vec<u8>), EncryptionError> {
        let uid = hex_sha256_short(aad);
        let resp = self.rpc(&KmsV2RpcRequest::Encrypt {
            plaintext: B64.encode(dek),
            uid,
        })?;
        let key_id = resp.key_id.filter(|k| !k.is_empty()).ok_or_else(|| {
            EncryptionError::KmsProvider("missing key_id in EncryptResponse".into())
        })?;
        validate_label(&key_id)?;
        let ct_b64 = resp.ciphertext.ok_or_else(|| {
            EncryptionError::KmsProvider("missing ciphertext in EncryptResponse".into())
        })?;
        let wrapped = B64.decode(ct_b64.trim()).map_err(|e| {
            EncryptionError::KmsProvider(format!("invalid KMS ciphertext b64: {e}"))
        })?;
        *self.last_key_id.lock() = key_id.clone();
        let ck = DekCache::cache_key(&key_id, &wrapped, aad);
        self.cache.lock().insert(ck, SecretKeyBytes::new(*dek));
        Ok((key_id, wrapped))
    }

    fn unwrap_dek(
        &self,
        key_id: &str,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<SecretKeyBytes, EncryptionError> {
        let ck = DekCache::cache_key(key_id, wrapped_dek, aad);
        if let Some(hit) = self.cache.lock().get(&ck) {
            return Ok(hit);
        }
        let uid = hex_sha256_short(aad);
        let resp = self.rpc(&KmsV2RpcRequest::Decrypt {
            ciphertext: B64.encode(wrapped_dek),
            key_id: key_id.to_string(),
            uid,
        })?;
        let pt_b64 = resp.plaintext.ok_or_else(|| {
            EncryptionError::KmsProvider("missing plaintext in DecryptResponse".into())
        })?;
        let mut raw = B64
            .decode(pt_b64.trim())
            .map_err(|e| EncryptionError::KmsProvider(format!("invalid KMS plaintext b64: {e}")))?;
        if raw.len() != KEY_LEN {
            let len = raw.len();
            zeroize_slice(&mut raw);
            return Err(EncryptionError::InvalidKeyLength(len));
        }
        let mut buf = [0u8; KEY_LEN];
        buf.copy_from_slice(&raw);
        zeroize_slice(&mut raw);
        let dek = SecretKeyBytes::new(buf);
        self.cache.lock().insert(ck, dek.clone());
        Ok(dek)
    }

    fn health_check(&self) -> Result<KmsStatus, EncryptionError> {
        let resp = self.rpc(&KmsV2RpcRequest::Status)?;
        let version = resp.version.unwrap_or_else(|| "v2".to_string());
        let healthz = resp.healthz.unwrap_or_else(|| "ok".to_string());
        let key_id = resp.key_id.unwrap_or_default();
        if healthz != "ok" {
            return Err(EncryptionError::KmsProvider(format!(
                "KMS v2 plugin unhealthy: healthz={healthz}"
            )));
        }
        if !key_id.is_empty() {
            *self.last_key_id.lock() = key_id.clone();
        }
        Ok(KmsStatus {
            version,
            healthz,
            key_id,
        })
    }

    fn key_ids(&self) -> Vec<String> {
        vec![self.primary_key_id()]
    }
}

fn hex_sha256_short(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Kubernetes `apiserver.config.k8s.io/v1` `EncryptionConfiguration` file schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptionConfigFile {
    #[serde(default = "default_api_version")]
    pub api_version: String,
    #[serde(default = "default_kind")]
    pub kind: String,
    pub resources: Vec<ResourceEncryptionRule>,
}

fn default_api_version() -> String {
    "apiserver.config.k8s.io/v1".to_string()
}

fn default_kind() -> String {
    "EncryptionConfiguration".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceEncryptionRule {
    pub resources: Vec<String>,
    pub providers: Vec<ProviderConfigEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderConfigEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aesgcm: Option<LocalKeysBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chacha20poly1305: Option<LocalKeysBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms: Option<KmsV2ConfigBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalKeysBlock {
    pub keys: Vec<KeyEntryConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyEntryConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KmsV2ConfigBlock {
    #[serde(default = "default_kms_api_version")]
    pub api_version: String,
    pub name: String,
    pub endpoint: String,
    #[serde(default = "default_kms_cache_size")]
    pub cachesize: usize,
    #[serde(default)]
    pub timeout: Option<String>,
}

fn default_kms_api_version() -> String {
    "v2".to_string()
}

fn default_kms_cache_size() -> usize {
    1000
}

fn parse_duration_str(s: &str) -> Result<Duration, EncryptionError> {
    let t = s.trim();
    if let Some(ms) = t.strip_suffix("ms") {
        let v: u64 = ms
            .parse()
            .map_err(|_| EncryptionError::Config(format!("invalid timeout duration: {s}")))?;
        return Ok(Duration::from_millis(v));
    }
    if let Some(secs) = t.strip_suffix('s') {
        let v: u64 = secs
            .parse()
            .map_err(|_| EncryptionError::Config(format!("invalid timeout duration: {s}")))?;
        return Ok(Duration::from_secs(v));
    }
    let v: u64 = t
        .parse()
        .map_err(|_| EncryptionError::Config(format!("invalid timeout duration: {s}")))?;
    Ok(Duration::from_secs(v))
}

fn resource_name_to_prefix(resource: &str) -> String {
    let r = resource.trim();
    match r {
        "secrets" | "v1/secrets" => DEFAULT_SECRETS_PREFIX.to_string(),
        "configmaps" | "v1/configmaps" => "k8s/v1/configmaps/".to_string(),
        other if other.starts_with("k8s/") => {
            if other.ends_with('/') {
                other.to_string()
            } else {
                format!("{other}/")
            }
        }
        other => {
            if other.ends_with('/') {
                other.to_string()
            } else {
                format!("{other}/")
            }
        }
    }
}

/// High-level envelope encryption engine attached to `tachyk-store::Store`.
///
/// Encrypts values for keys matching `resource_prefixes` (default `k8s/v1/secrets/`)
/// using the primary `KmsProvider`, and transparently decrypts using ordered provider
/// and key fallback (with optional legacy plaintext compatibility during migration).
#[derive(Debug)]
pub struct SecretsEncryptor {
    resource_prefixes: Vec<String>,
    providers: Vec<Arc<dyn KmsProvider>>,
    cipher: CipherSuite,
    allow_plaintext_read: bool,
}

impl SecretsEncryptor {
    /// Builds a `SecretsEncryptor` with explicit providers, cipher, and resource prefixes.
    pub fn new(
        providers: Vec<Arc<dyn KmsProvider>>,
        cipher: CipherSuite,
        resource_prefixes: Vec<String>,
        allow_plaintext_read: bool,
    ) -> Result<Self, EncryptionError> {
        if providers.is_empty() {
            return Err(EncryptionError::NoProvidersConfigured);
        }
        let prefixes = if resource_prefixes.is_empty() {
            vec![DEFAULT_SECRETS_PREFIX.to_string()]
        } else {
            resource_prefixes
        };
        Ok(Self {
            resource_prefixes: prefixes,
            providers,
            cipher,
            allow_plaintext_read,
        })
    }

    /// Creates a `SecretsEncryptor` backed by a single local KEK file.
    pub fn from_key_file(
        path: &Path,
        key_id: impl Into<String>,
        cipher: CipherSuite,
    ) -> Result<Self, EncryptionError> {
        let provider = Arc::new(LocalKekProvider::from_key_file(path, key_id, cipher)?);
        Self::new(
            vec![provider],
            cipher,
            vec![DEFAULT_SECRETS_PREFIX.to_string()],
            true,
        )
    }

    /// Loads a `SecretsEncryptor` from a Kubernetes `EncryptionConfiguration` YAML or JSON file.
    pub fn from_config_file(path: &Path) -> Result<Self, EncryptionError> {
        let content = fs::read_to_string(path)?;
        let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
        Self::from_config_str(&content, base_dir)
    }

    /// Parses a Kubernetes `EncryptionConfiguration` YAML or JSON string.
    pub fn from_config_str(content: &str, base_dir: &Path) -> Result<Self, EncryptionError> {
        let cfg: EncryptionConfigFile = if content.trim_start().starts_with('{') {
            serde_json::from_str(content)
                .map_err(|e| EncryptionError::Config(format!("invalid JSON config: {e}")))?
        } else {
            serde_saphyr::from_str(content)
                .map_err(|e| EncryptionError::Config(format!("invalid YAML config: {e}")))?
        };
        if cfg.resources.is_empty() {
            return Err(EncryptionError::Config(
                "EncryptionConfiguration.resources must not be empty".into(),
            ));
        }
        let mut prefixes = Vec::new();
        let mut providers: Vec<Arc<dyn KmsProvider>> = Vec::new();
        let mut cipher = CipherSuite::Aes256Gcm;
        let mut saw_cipher = false;
        let mut allow_plaintext_read = false;

        for rule in cfg.resources {
            for r in rule.resources {
                let p = resource_name_to_prefix(&r);
                if !prefixes.contains(&p) {
                    prefixes.push(p);
                }
            }
            for entry in rule.providers {
                if let Some(block) = entry.aesgcm {
                    let keys = load_keys_block(&block, base_dir)?;
                    if !saw_cipher {
                        cipher = CipherSuite::Aes256Gcm;
                        saw_cipher = true;
                    }
                    providers.push(Arc::new(LocalKekProvider::with_keys(
                        "local-aesgcm",
                        keys,
                        CipherSuite::Aes256Gcm,
                    )?));
                }
                if let Some(block) = entry.chacha20poly1305 {
                    let keys = load_keys_block(&block, base_dir)?;
                    if !saw_cipher {
                        cipher = CipherSuite::ChaCha20Poly1305;
                        saw_cipher = true;
                    }
                    providers.push(Arc::new(LocalKekProvider::with_keys(
                        "local-chacha20",
                        keys,
                        CipherSuite::ChaCha20Poly1305,
                    )?));
                }
                if let Some(kms) = entry.kms {
                    if kms.api_version != "v2" {
                        return Err(EncryptionError::Config(format!(
                            "unsupported KMS apiVersion '{}' (expected 'v2')",
                            kms.api_version
                        )));
                    }
                    let mut kcfg = KmsV2UnixSocketConfig::new(kms.name, &kms.endpoint)?;
                    kcfg.cache_size = kms.cachesize;
                    if let Some(t) = kms.timeout {
                        kcfg.timeout = parse_duration_str(&t)?;
                    }
                    providers.push(Arc::new(KmsV2UnixSocketProvider::new(kcfg)?));
                }
                if entry.identity.is_some() {
                    allow_plaintext_read = true;
                }
            }
        }

        if providers.is_empty() {
            return Err(EncryptionError::NoProvidersConfigured);
        }
        Self::new(providers, cipher, prefixes, allow_plaintext_read)
    }

    /// Resolves a `SecretsEncryptor` from explicit CLI paths or environment variables.
    ///
    /// Precedence:
    /// 1. `config_path` (`--encryption-provider-config`)
    /// 2. `key_file` (`--secrets-encryption-key-file` / `TACHYK_SECRETS_ENCRYPTION_KEY_FILE`)
    pub fn from_cli_opts(
        config_path: Option<&Path>,
        key_file: Option<&Path>,
    ) -> Result<Option<Self>, EncryptionError> {
        if let Some(cfg) = config_path {
            return Ok(Some(Self::from_config_file(cfg)?));
        }
        if let Some(kf) = key_file {
            return Ok(Some(Self::from_key_file(
                kf,
                DEFAULT_LOCAL_KEY_ID,
                CipherSuite::Aes256Gcm,
            )?));
        }
        Ok(None)
    }

    /// Resolves a `SecretsEncryptor` from explicit CLI options, or auto-generates and loads
    /// `<data_dir>/secrets.key` (mode `0600`) by default unless `allow_plaintext` is true.
    ///
    /// Returns `(encryptor, auto_key_path_if_used)`.
    pub fn from_cli_opts_or_default(
        config_path: Option<&Path>,
        key_file: Option<&Path>,
        data_dir: &Path,
        allow_plaintext: bool,
    ) -> Result<(Option<Self>, Option<PathBuf>), EncryptionError> {
        if let Some(enc) = Self::from_cli_opts(config_path, key_file)? {
            return Ok((Some(enc), None));
        }
        if allow_plaintext {
            return Ok((None, None));
        }
        let auto_path = data_dir.join(DEFAULT_AUTO_SECRETS_KEY_FILE);
        if !auto_path.exists() {
            let key = generate_random_key()?;
            write_key_file_0600(&auto_path, &key)?;
        }
        let enc = Self::from_key_file(&auto_path, DEFAULT_LOCAL_KEY_ID, CipherSuite::Aes256Gcm)?;
        Ok((Some(enc), Some(auto_path)))
    }

    /// Returns the configured store key prefixes covered by this encryptor.
    pub fn resource_prefixes(&self) -> &[String] {
        &self.resource_prefixes
    }

    /// Returns `true` if `key` should be encrypted at rest.
    pub fn matches_key(&self, key: &[u8]) -> bool {
        let Ok(s) = std::str::from_utf8(key) else {
            return false;
        };
        self.resource_prefixes.iter().any(|p| s.starts_with(p))
    }

    /// Returns `true` if `stored` carries a `tachyk:enc:v1:` envelope header.
    pub fn is_encrypted(stored: &[u8]) -> bool {
        stored.starts_with(ENVELOPE_PREFIX.as_bytes())
    }

    /// Parses the envelope metadata header without decrypting the payload.
    pub fn parse_header(stored: &[u8]) -> Option<EnvelopeHeader> {
        if !Self::is_encrypted(stored) {
            return None;
        }
        let text = std::str::from_utf8(stored).ok()?;
        let rest = text.strip_prefix(ENVELOPE_PREFIX)?;
        let mut parts = rest.splitn(6, ':');
        let provider = parts.next()?.to_string();
        let key_id = parts.next()?.to_string();
        let cipher = CipherSuite::parse(parts.next()?).ok()?;
        let _wrapped_dek = parts.next()?;
        let _nonce = parts.next()?;
        let _ciphertext = parts.next()?;
        Some(EnvelopeHeader {
            version: "v1".to_string(),
            provider,
            key_id,
            cipher,
        })
    }

    /// Active primary provider name.
    pub fn primary_provider_name(&self) -> &str {
        self.providers[0].provider_name()
    }

    /// Active primary key ID.
    pub fn primary_key_id(&self) -> String {
        self.providers[0].primary_key_id()
    }

    /// Configured AEAD cipher suite for new encryptions.
    pub fn cipher(&self) -> CipherSuite {
        self.cipher
    }

    /// All configured key IDs across all providers (primary first).
    pub fn all_key_ids(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in &self.providers {
            for id in p.key_ids() {
                if !out.contains(&id) {
                    out.push(id);
                }
            }
        }
        out
    }

    /// Checks health of the primary KMS provider.
    pub fn health_check(&self) -> Result<KmsStatus, EncryptionError> {
        self.providers[0].health_check()
    }

    /// Returns `true` if `stored` is plaintext or encrypted under a non-primary provider/key.
    pub fn needs_rotation(&self, stored: &[u8]) -> bool {
        let Some(hdr) = Self::parse_header(stored) else {
            return true;
        };
        hdr.provider != self.primary_provider_name() || hdr.key_id != self.primary_key_id()
    }

    /// Encrypts `plaintext` for `resource_key` into a versioned `tachyk:enc:v1:...` envelope.
    pub fn encrypt(
        &self,
        resource_key: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        let primary = &self.providers[0];
        let provider_name = primary.provider_name();

        // 1. Generate per-secret random 256-bit DEK and 96-bit nonce.
        let dek = generate_random_key()?;
        let nonce_bytes = random_bytes::<NONCE_LEN>()?;

        // 2. Wrap DEK via primary KMS provider (binding resource key in AAD).
        let wrap_context = format!("tachyk:dek:v1|resource={resource_key}");
        let (key_id, wrapped_dek) = primary.wrap_dek(dek.as_bytes(), wrap_context.as_bytes())?;
        validate_label(&key_id)?;

        // 3. Encrypt secret payload with DEK using AEAD + full envelope AAD.
        let aad = build_envelope_aad(resource_key, provider_name, &key_id, self.cipher);
        let unbound = UnboundKey::new(self.cipher.algorithm(), dek.as_bytes())
            .map_err(|_| EncryptionError::AuthenticationFailed)?;
        let aead_key = LessSafeKey::new(unbound);
        let mut ciphertext = plaintext.to_vec();
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad.as_slice()),
                &mut ciphertext,
            )
            .map_err(|_| EncryptionError::AuthenticationFailed)?;

        // 4. Format versioned envelope header + payload.
        let envelope = format!(
            "{ENVELOPE_PREFIX}{provider_name}:{key_id}:{}:{}:{}:{}",
            self.cipher.as_str(),
            B64.encode(&wrapped_dek),
            B64.encode(nonce_bytes),
            B64.encode(&ciphertext),
        );
        Ok(envelope.into_bytes())
    }

    /// Decrypts a stored secret value for `resource_key`.
    ///
    /// - If `stored` is plaintext (no `tachyk:enc:v1:` header), returns it transparently
    ///   when `allow_plaintext_read` is enabled (migration compatibility).
    /// - If `stored` is encrypted, unwraps the DEK using the matching provider (with ordered
    ///   provider fallback) and authenticates + decrypts with AAD bound to `resource_key`.
    pub fn decrypt(&self, resource_key: &str, stored: &[u8]) -> Result<Vec<u8>, EncryptionError> {
        if !Self::is_encrypted(stored) {
            if self.allow_plaintext_read {
                return Ok(stored.to_vec());
            }
            return Err(EncryptionError::PlaintextRejected);
        }

        let text = std::str::from_utf8(stored)
            .map_err(|_| EncryptionError::MalformedEnvelope("non-UTF8 envelope".into()))?;
        let rest = text
            .strip_prefix(ENVELOPE_PREFIX)
            .ok_or_else(|| EncryptionError::MalformedEnvelope("missing prefix".into()))?;
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 6 {
            return Err(EncryptionError::MalformedEnvelope(format!(
                "expected 6 envelope fields, got {}",
                parts.len()
            )));
        }
        let provider_name = parts[0];
        let key_id = parts[1];
        let cipher = CipherSuite::parse(parts[2])?;
        let wrapped_dek = B64
            .decode(parts[3])
            .map_err(|e| EncryptionError::MalformedEnvelope(format!("invalid wrapped_dek: {e}")))?;
        let nonce_raw = B64
            .decode(parts[4])
            .map_err(|e| EncryptionError::MalformedEnvelope(format!("invalid nonce: {e}")))?;
        if nonce_raw.len() != NONCE_LEN {
            return Err(EncryptionError::MalformedEnvelope(format!(
                "invalid nonce length: {}",
                nonce_raw.len()
            )));
        }
        let nonce_bytes: [u8; NONCE_LEN] = nonce_raw
            .try_into()
            .map_err(|_| EncryptionError::MalformedEnvelope("invalid nonce".into()))?;
        let mut ciphertext = B64
            .decode(parts[5])
            .map_err(|e| EncryptionError::MalformedEnvelope(format!("invalid ciphertext: {e}")))?;

        let wrap_context = format!("tachyk:dek:v1|resource={resource_key}");

        // Try matching provider first, then ordered fallback across all configured providers.
        let mut dek: Option<SecretKeyBytes> = None;
        let mut last_err: Option<EncryptionError> = None;

        if let Some(p) = self
            .providers
            .iter()
            .find(|p| p.provider_name() == provider_name)
        {
            match p.unwrap_dek(key_id, &wrapped_dek, wrap_context.as_bytes()) {
                Ok(k) => dek = Some(k),
                Err(e) => last_err = Some(e),
            }
        }
        if dek.is_none() {
            for p in &self.providers {
                if p.provider_name() == provider_name {
                    continue;
                }
                match p.unwrap_dek(key_id, &wrapped_dek, wrap_context.as_bytes()) {
                    Ok(k) => {
                        dek = Some(k);
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
        }

        let dek = match dek {
            Some(k) => k,
            None => {
                return Err(
                    last_err.unwrap_or_else(|| EncryptionError::UnknownKeyId(key_id.to_string()))
                );
            }
        };

        let aad = build_envelope_aad(resource_key, provider_name, key_id, cipher);
        let unbound = UnboundKey::new(cipher.algorithm(), dek.as_bytes())
            .map_err(|_| EncryptionError::AuthenticationFailed)?;
        let aead_key = LessSafeKey::new(unbound);
        let plaintext = aead_key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad.as_slice()),
                &mut ciphertext,
            )
            .map_err(|_| EncryptionError::AuthenticationFailed)?;
        Ok(plaintext.to_vec())
    }
}

fn load_keys_block(
    block: &LocalKeysBlock,
    base_dir: &Path,
) -> Result<Vec<(String, SecretKeyBytes)>, EncryptionError> {
    if block.keys.is_empty() {
        return Err(EncryptionError::Config(
            "keys list must not be empty".into(),
        ));
    }
    let mut out = Vec::with_capacity(block.keys.len());
    for entry in &block.keys {
        validate_label(&entry.name)?;
        let key = match (&entry.secret, &entry.secret_file) {
            (Some(s), None) => SecretKeyBytes::from_encoded_str(s)?,
            (None, Some(rel)) => {
                let full = if rel.is_absolute() {
                    rel.clone()
                } else {
                    base_dir.join(rel)
                };
                load_key_file(&full)?
            }
            (Some(_), Some(_)) => {
                return Err(EncryptionError::Config(format!(
                    "key '{}' specifies both 'secret' and 'secretFile'",
                    entry.name
                )));
            }
            (None, None) => {
                return Err(EncryptionError::Config(format!(
                    "key '{}' must specify either 'secret' or 'secretFile'",
                    entry.name
                )));
            }
        };
        out.push((entry.name.clone(), key));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicBool;
    use tempfile::TempDir;

    fn make_local_encryptor(
        keys: Vec<(&str, [u8; 32])>,
        cipher: CipherSuite,
        allow_plaintext: bool,
    ) -> SecretsEncryptor {
        let converted = keys
            .into_iter()
            .map(|(id, bytes)| (id.to_string(), SecretKeyBytes::new(bytes)))
            .collect();
        let provider = Arc::new(LocalKekProvider::with_keys("local", converted, cipher).unwrap());
        SecretsEncryptor::new(
            vec![provider],
            cipher,
            vec![DEFAULT_SECRETS_PREFIX.to_string()],
            allow_plaintext,
        )
        .unwrap()
    }

    #[test]
    fn aes256_gcm_and_chacha20_roundtrip_hide_plaintext() {
        for cipher in [CipherSuite::Aes256Gcm, CipherSuite::ChaCha20Poly1305] {
            let enc = make_local_encryptor(vec![("key-v1", [0x42; 32])], cipher, true);
            let secret_json = br#"{"kind":"Secret","metadata":{"name":"db-creds"},"data":{"password":"c3VwZXItc2VjcmV0LXB3"}}"#;
            let key = "k8s/v1/secrets/prod/db-creds";

            let ct = enc.encrypt(key, secret_json).unwrap();
            assert!(SecretsEncryptor::is_encrypted(&ct));
            assert!(
                !ct.windows(b"super-secret".len())
                    .any(|w| w == b"super-secret")
            );
            assert!(
                !ct.windows(b"c3VwZXItc2VjcmV0LXB3".len())
                    .any(|w| w == b"c3VwZXItc2VjcmV0LXB3")
            );

            let hdr = SecretsEncryptor::parse_header(&ct).unwrap();
            assert_eq!(hdr.version, "v1");
            assert_eq!(hdr.provider, "local");
            assert_eq!(hdr.key_id, "key-v1");
            assert_eq!(hdr.cipher, cipher);

            let pt = enc.decrypt(key, &ct).unwrap();
            assert_eq!(pt, secret_json);
        }
    }

    #[test]
    fn aad_swap_across_namespaces_and_ciphertext_tampering_fail() {
        let enc = make_local_encryptor(vec![("key-v1", [0x11; 32])], CipherSuite::Aes256Gcm, false);
        let key_a = "k8s/v1/secrets/ns-alpha/api-token";
        let key_b = "k8s/v1/secrets/ns-beta/api-token";
        let payload = br#"{"data":{"token":"dG9rZW4tYWxwaGE="}}"#;

        let ct = enc.encrypt(key_a, payload).unwrap();

        // Cross-namespace transplant must fail authentication cleanly.
        let err = enc.decrypt(key_b, &ct).unwrap_err();
        assert!(matches!(err, EncryptionError::AuthenticationFailed));

        // Tampering with ciphertext body must fail authentication cleanly.
        let mut tampered = ct.clone();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        assert!(enc.decrypt(key_a, &tampered).is_err());
    }

    #[test]
    fn legacy_plaintext_transparent_read_and_strict_rejection() {
        let plain = br#"{"kind":"Secret","metadata":{"name":"legacy"}}"#;
        let enc_compat =
            make_local_encryptor(vec![("key-v1", [0x22; 32])], CipherSuite::Aes256Gcm, true);
        assert_eq!(
            enc_compat
                .decrypt("k8s/v1/secrets/default/legacy", plain)
                .unwrap(),
            plain
        );

        let enc_strict =
            make_local_encryptor(vec![("key-v1", [0x22; 32])], CipherSuite::Aes256Gcm, false);
        assert!(matches!(
            enc_strict.decrypt("k8s/v1/secrets/default/legacy", plain),
            Err(EncryptionError::PlaintextRejected)
        ));
    }

    #[test]
    fn multi_key_rotation_and_retiring_old_key() {
        let enc_v1 =
            make_local_encryptor(vec![("key-v1", [0xAA; 32])], CipherSuite::Aes256Gcm, true);
        let key = "k8s/v1/secrets/default/rotatable";
        let payload = br#"{"data":{"k":"djE="}}"#;
        let ct_v1 = enc_v1.encrypt(key, payload).unwrap();

        // Transition config: key-v2 is primary, key-v1 is fallback.
        let enc_v2_with_v1 = make_local_encryptor(
            vec![("key-v2", [0xBB; 32]), ("key-v1", [0xAA; 32])],
            CipherSuite::Aes256Gcm,
            true,
        );
        assert!(enc_v2_with_v1.needs_rotation(&ct_v1));
        let decrypted = enc_v2_with_v1.decrypt(key, &ct_v1).unwrap();
        assert_eq!(decrypted, payload);

        // Re-encrypt under key-v2.
        let ct_v2 = enc_v2_with_v1.encrypt(key, &decrypted).unwrap();
        assert!(!enc_v2_with_v1.needs_rotation(&ct_v2));

        // Drop key-v1 completely: ct_v2 still decrypts, ct_v1 is rejected.
        let enc_v2_only =
            make_local_encryptor(vec![("key-v2", [0xBB; 32])], CipherSuite::Aes256Gcm, false);
        assert_eq!(enc_v2_only.decrypt(key, &ct_v2).unwrap(), payload);
        assert!(enc_v2_only.decrypt(key, &ct_v1).is_err());
    }

    #[test]
    fn keygen_writes_0600_file_and_encryption_config_yaml_parses() {
        let dir = TempDir::new().unwrap();
        let key_path = dir.path().join("kek.key");
        let k1 = generate_random_key().unwrap();
        write_key_file_0600(&key_path, &k1).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_key_file(&key_path).unwrap();
        assert_eq!(loaded.as_bytes(), k1.as_bytes());

        let k2 = generate_random_key().unwrap();
        let yaml = [
            "apiVersion: apiserver.config.k8s.io/v1",
            "kind: EncryptionConfiguration",
            "resources:",
            "  - resources:",
            "      - secrets",
            "    providers:",
            "      - aesgcm:",
            "          keys:",
            "            - name: key-v2",
            &format!("              secret: {}", k2.to_base64()),
            "            - name: key-v1",
            "              secretFile: kek.key",
            "      - identity: {}",
        ]
        .join("\n");
        let cfg_path = dir.path().join("encryption-config.yaml");
        fs::write(&cfg_path, yaml).unwrap();

        let enc = SecretsEncryptor::from_config_file(&cfg_path).unwrap();
        assert_eq!(enc.primary_key_id(), "key-v2");
        assert_eq!(enc.all_key_ids(), vec!["key-v2", "key-v1"]);
        assert!(enc.matches_key(b"k8s/v1/secrets/default/foo"));
        assert!(!enc.matches_key(b"k8s/v1/configmaps/default/foo"));
    }

    #[test]
    fn kms_v2_unix_socket_provider_roundtrip_health_and_cache() {
        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("kmsv2.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mock_kek = Arc::new(
            LocalKekProvider::new(
                "kms-key-v1",
                SecretKeyBytes::new([0x77; 32]),
                CipherSuite::Aes256Gcm,
            )
            .unwrap(),
        );
        let kek_bg = Arc::clone(&mock_kek);

        let server_thread = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let req: KmsV2RpcRequest = serde_json::from_str(&line).unwrap();
                        let resp = match req {
                            KmsV2RpcRequest::Status => KmsV2RpcResponse {
                                ok: true,
                                error: None,
                                version: Some("v2".into()),
                                healthz: Some("ok".into()),
                                key_id: Some(kek_bg.primary_key_id()),
                                ciphertext: None,
                                plaintext: None,
                            },
                            KmsV2RpcRequest::Encrypt { plaintext, uid } => {
                                let raw = B64.decode(plaintext).unwrap();
                                let arr: [u8; 32] = raw.try_into().unwrap();
                                let (kid, ct) = kek_bg.wrap_dek(&arr, uid.as_bytes()).unwrap();
                                KmsV2RpcResponse {
                                    ok: true,
                                    error: None,
                                    version: None,
                                    healthz: None,
                                    key_id: Some(kid),
                                    ciphertext: Some(B64.encode(ct)),
                                    plaintext: None,
                                }
                            }
                            KmsV2RpcRequest::Decrypt {
                                ciphertext,
                                key_id,
                                uid,
                            } => {
                                let ct = B64.decode(ciphertext).unwrap();
                                let pt = kek_bg.unwrap_dek(&key_id, &ct, uid.as_bytes()).unwrap();
                                KmsV2RpcResponse {
                                    ok: true,
                                    error: None,
                                    version: None,
                                    healthz: None,
                                    key_id: Some(key_id),
                                    ciphertext: None,
                                    plaintext: Some(B64.encode(pt.as_bytes())),
                                }
                            }
                        };
                        let mut out = serde_json::to_vec(&resp).unwrap();
                        out.push(b'\n');
                        let _ = stream.write_all(&out);
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let endpoint = format!("unix://{}", sock_path.display());
        let provider = Arc::new(
            KmsV2UnixSocketProvider::new(KmsV2UnixSocketConfig::new("kmsv2", &endpoint).unwrap())
                .unwrap(),
        );
        let status = provider.health_check().unwrap();
        assert_eq!(status.version, "v2");
        assert_eq!(status.healthz, "ok");
        assert_eq!(status.key_id, "kms-key-v1");

        let enc = SecretsEncryptor::new(
            vec![provider.clone()],
            CipherSuite::Aes256Gcm,
            vec![DEFAULT_SECRETS_PREFIX.to_string()],
            false,
        )
        .unwrap();

        let key = "k8s/v1/secrets/prod/kms-secret";
        let payload = br#"{"data":{"secret":"a21zLXZhbHVl"}}"#;
        let ct = enc.encrypt(key, payload).unwrap();
        assert!(SecretsEncryptor::is_encrypted(&ct));
        assert_eq!(provider.cached_dek_count(), 1);

        // First decrypt hits DEK cache; verify roundtrip.
        assert_eq!(enc.decrypt(key, &ct).unwrap(), payload);

        // Create a fresh provider (cold cache) to prove real UDS Decrypt RPC works.
        let provider_cold = Arc::new(
            KmsV2UnixSocketProvider::new(KmsV2UnixSocketConfig::new("kmsv2", &endpoint).unwrap())
                .unwrap(),
        );
        let enc_cold = SecretsEncryptor::new(
            vec![provider_cold.clone()],
            CipherSuite::Aes256Gcm,
            vec![DEFAULT_SECRETS_PREFIX.to_string()],
            false,
        )
        .unwrap();
        assert_eq!(provider_cold.cached_dek_count(), 0);
        assert_eq!(enc_cold.decrypt(key, &ct).unwrap(), payload);
        assert_eq!(provider_cold.cached_dek_count(), 1);

        stop.store(true, Ordering::Relaxed);
        let _ = server_thread.join();
    }

    #[test]
    fn auto_default_generates_0600_key_and_reuses_it() {
        let dir = tempfile::tempdir().unwrap();
        let (enc1, path1) =
            SecretsEncryptor::from_cli_opts_or_default(None, None, dir.path(), false).unwrap();
        let enc1 = enc1.expect("default encryptor must be enabled");
        let path1 = path1.expect("auto key path must be reported");
        assert!(path1.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path1).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let ct = enc1
            .encrypt("/registry/secrets/default/db", b"s3cr3t")
            .unwrap();
        assert!(SecretsEncryptor::is_encrypted(&ct));

        // Second start reuses the exact same key and decrypts.
        let (enc2, _) =
            SecretsEncryptor::from_cli_opts_or_default(None, None, dir.path(), false).unwrap();
        let pt = enc2
            .unwrap()
            .decrypt("/registry/secrets/default/db", &ct)
            .unwrap();
        assert_eq!(pt, b"s3cr3t");

        // Explicit plaintext opt-out returns None and does not create a key file.
        let dir2 = tempfile::tempdir().unwrap();
        let (enc3, path3) =
            SecretsEncryptor::from_cli_opts_or_default(None, None, dir2.path(), true).unwrap();
        assert!(enc3.is_none());
        assert!(path3.is_none());
        assert!(!dir2.path().join(DEFAULT_AUTO_SECRETS_KEY_FILE).exists());
    }
}
