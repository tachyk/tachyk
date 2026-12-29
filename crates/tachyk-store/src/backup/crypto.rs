//! Client-side AEAD encryption and integrity verification for cluster backup archives.
//!
//! Encrypted backup container format (`TKBK0001`):
//! - `[0..8]`: ASCII magic `TKBK0001`
//! - `[8..12]`: big-endian `u32` JSON header length
//! - `[12..12 + header_len]`: UTF-8 JSON `EncryptedBackupHeader`
//! - `[12 + header_len..]`: AEAD ciphertext + 16-byte authentication tag
//!
//! The entire prefix `magic || header_len_be || header_json` is passed as AEAD
//! Associated Data (AAD), so any modification to the key ID, cipher, nonce, or
//! plaintext SHA-256 metadata fails authentication before extraction.

use aws_lc_rs::aead::{
    AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::atomic::{Ordering, compiler_fence};

use super::BackupError;

/// Binary magic prefix identifying an encrypted tachyk backup container (v1).
pub const ENCRYPTED_BACKUP_MAGIC: &[u8; 8] = b"TKBK0001";

/// Required symmetric key length in bytes (256-bit).
pub const BACKUP_KEY_LEN: usize = 32;

/// Default key identifier when a key file contains only raw/hex/base64 key bytes.
pub const DEFAULT_BACKUP_KEY_ID: &str = "backup-key-v1";

/// Maximum accepted encrypted header JSON size (64 KiB) to guard against corrupt length prefixes.
const MAX_HEADER_LEN: usize = 64 * 1024;

/// Supported AEAD cipher suites for client-side backup encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BackupCipher {
    #[default]
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl BackupCipher {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
        }
    }

    pub fn parse(s: &str) -> Result<Self, BackupError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes-256-gcm" | "aes256gcm" | "aes" => Ok(Self::Aes256Gcm),
            "chacha20-poly1305" | "chacha20poly1305" | "chacha20" => Ok(Self::ChaCha20Poly1305),
            other => Err(BackupError::UnsupportedCipher(other.to_string())),
        }
    }

    fn algorithm(self) -> &'static aws_lc_rs::aead::Algorithm {
        match self {
            Self::Aes256Gcm => &AES_256_GCM,
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
        }
    }
}

/// Zeroizes a mutable byte slice using volatile writes and a compiler fence.
pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a single byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// 256-bit symmetric backup encryption key held in hardened secret memory and zeroized on drop.
pub struct BackupEncryptionKey {
    key_id: String,
    bytes: tachyk_wal::secret_memory::SecretMemory,
}

impl Clone for BackupEncryptionKey {
    fn clone(&self) -> Self {
        Self {
            key_id: self.key_id.clone(),
            bytes: self.bytes.clone(),
        }
    }
}

impl fmt::Debug for BackupEncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackupEncryptionKey")
            .field("key_id", &self.key_id)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl BackupEncryptionKey {
    /// Creates a new key from a key identifier and 32 raw bytes.
    pub fn new(
        key_id: impl Into<String>,
        bytes: [u8; BACKUP_KEY_LEN],
    ) -> Result<Self, BackupError> {
        let key_id = key_id.into();
        if key_id.is_empty() || key_id.len() > 128 || key_id.contains(':') {
            return Err(BackupError::InvalidKey(
                "key_id must be 1..=128 characters and must not contain ':'".into(),
            ));
        }
        let mut bytes = bytes;
        let stored = tachyk_wal::secret_memory::SecretMemory::from_slice(&bytes);
        zeroize_bytes(&mut bytes);
        Ok(Self {
            key_id,
            bytes: stored,
        })
    }

    /// Generates a fresh random 256-bit key using the system CSPRNG.
    pub fn generate(key_id: impl Into<String>) -> Result<Self, BackupError> {
        let mut bytes = [0u8; BACKUP_KEY_LEN];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| BackupError::Crypto("system RNG failed".into()))?;
        Self::new(key_id, bytes)
    }

    /// Loads a 256-bit key from a file.
    ///
    /// Accepted formats:
    /// - Raw 32-byte binary file
    /// - UTF-8 text containing 64 hex characters or standard base64 of 32 bytes
    /// - Optional `<key_id>:<hex_or_base64>` single-line format
    pub fn from_file(path: &Path) -> Result<Self, BackupError> {
        let raw = fs::read(path)?;
        if raw.len() == BACKUP_KEY_LEN {
            let mut arr = [0u8; BACKUP_KEY_LEN];
            arr.copy_from_slice(&raw);
            return Self::new(DEFAULT_BACKUP_KEY_ID, arr);
        }
        let text = std::str::from_utf8(&raw).map_err(|_| {
            BackupError::InvalidKey("key file must be 32 raw bytes or UTF-8".into())
        })?;
        Self::parse_text(text)
    }

    /// Parses a text key representation (`<hex>`, `<base64>`, or `<key_id>:<hex_or_base64>`).
    pub fn parse_text(input: &str) -> Result<Self, BackupError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(BackupError::InvalidKey("key material is empty".into()));
        }
        let (key_id, encoded) = match trimmed.split_once(':') {
            Some((id, rest)) if !id.is_empty() && !rest.is_empty() => (id.trim(), rest.trim()),
            _ => (DEFAULT_BACKUP_KEY_ID, trimmed),
        };
        let bytes = decode_key_material(encoded)?;
        Self::new(key_id, bytes)
    }

    /// Writes this key to `path` in `<key_id>:<base64>` format with mode `0600` on Unix.
    pub fn write_to_file(&self, path: &Path) -> Result<(), BackupError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut encoded = format!("{}:{}\n", self.key_id, B64.encode(self.key_bytes()));
        let write_res = write_secret_file(path, encoded.as_bytes());
        // SAFETY: zeroize the temporary encoded string buffer before dropping.
        zeroize_bytes(unsafe { encoded.as_bytes_mut() });
        write_res
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    fn key_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// Backend that stores this key (`memfd-secret`, `mmap`, or `heap`).
    pub fn backend(&self) -> tachyk_wal::secret_memory::SecretMemoryBackend {
        self.bytes.backend()
    }
}

fn write_secret_file(path: &Path, contents: &[u8]) -> Result<(), BackupError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)?;
        Ok(())
    }
}

fn decode_key_material(encoded: &str) -> Result<[u8; BACKUP_KEY_LEN], BackupError> {
    if encoded.len() == BACKUP_KEY_LEN * 2 && encoded.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; BACKUP_KEY_LEN];
        for (i, chunk) in encoded.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_nibble(chunk[0])?;
            let lo = hex_nibble(chunk[1])?;
            out[i] = (hi << 4) | lo;
        }
        return Ok(out);
    }
    let decoded = B64.decode(encoded.as_bytes()).map_err(|_| {
        BackupError::InvalidKey("key must be 64-char hex or base64 of 32 bytes".into())
    })?;
    if decoded.len() != BACKUP_KEY_LEN {
        return Err(BackupError::InvalidKey(format!(
            "expected {} key bytes, got {}",
            BACKUP_KEY_LEN,
            decoded.len()
        )));
    }
    let mut out = [0u8; BACKUP_KEY_LEN];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, BackupError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(BackupError::InvalidKey(
            "invalid hex character in key".into(),
        )),
    }
}

/// Authenticated metadata header stored in encrypted backup containers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBackupHeader {
    pub version: u32,
    pub cipher: BackupCipher,
    pub key_id: String,
    pub nonce_b64: String,
    pub plaintext_sha256: String,
    pub plaintext_len: u64,
}

/// Returns `true` if `data` starts with the encrypted backup container magic.
pub fn is_encrypted_backup(data: &[u8]) -> bool {
    data.len() >= ENCRYPTED_BACKUP_MAGIC.len()
        && &data[..ENCRYPTED_BACKUP_MAGIC.len()] == ENCRYPTED_BACKUP_MAGIC
}

/// Computes lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

/// Encodes raw bytes as lowercase hexadecimal.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encrypts a backup archive payload using AEAD with a fresh random 96-bit nonce.
pub fn encrypt_backup_payload(
    plaintext: &[u8],
    key: &BackupEncryptionKey,
    cipher: BackupCipher,
) -> Result<Vec<u8>, BackupError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| BackupError::Crypto("system RNG failed".into()))?;

    let header = EncryptedBackupHeader {
        version: 1,
        cipher,
        key_id: key.key_id.clone(),
        nonce_b64: B64.encode(nonce_bytes),
        plaintext_sha256: sha256_hex(plaintext),
        plaintext_len: plaintext.len() as u64,
    };
    let header_json =
        serde_json::to_vec(&header).map_err(|e| BackupError::Serialization(e.to_string()))?;
    let header_len = u32::try_from(header_json.len())
        .map_err(|_| BackupError::Crypto("encrypted header exceeds u32".into()))?;

    let mut out = Vec::with_capacity(
        ENCRYPTED_BACKUP_MAGIC.len() + 4 + header_json.len() + plaintext.len() + 16,
    );
    out.extend_from_slice(ENCRYPTED_BACKUP_MAGIC);
    out.extend_from_slice(&header_len.to_be_bytes());
    out.extend_from_slice(&header_json);

    let aad_len = out.len();
    let unbound = UnboundKey::new(cipher.algorithm(), key.key_bytes())
        .map_err(|_| BackupError::Crypto("failed to initialize AEAD key".into()))?;
    let less_safe = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut in_out = plaintext.to_vec();
    less_safe
        .seal_in_place_append_tag(nonce, Aad::from(&out[..aad_len]), &mut in_out)
        .map_err(|_| BackupError::Crypto("AEAD seal failed".into()))?;

    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Decrypts and authenticates an encrypted backup container, verifying both the AEAD tag
/// and the embedded SHA-256 plaintext digest.
pub fn decrypt_backup_payload(
    container: &[u8],
    key: &BackupEncryptionKey,
) -> Result<(Vec<u8>, EncryptedBackupHeader), BackupError> {
    if !is_encrypted_backup(container) {
        return Err(BackupError::MalformedContainer(
            "missing TKBK0001 encrypted backup magic".into(),
        ));
    }
    let min_prefix = ENCRYPTED_BACKUP_MAGIC.len() + 4;
    if container.len() < min_prefix {
        return Err(BackupError::MalformedContainer(
            "truncated encrypted backup header length".into(),
        ));
    }
    let hdr_len =
        u32::from_be_bytes([container[8], container[9], container[10], container[11]]) as usize;
    if hdr_len == 0 || hdr_len > MAX_HEADER_LEN || container.len() < min_prefix + hdr_len {
        return Err(BackupError::MalformedContainer(
            "invalid or truncated encrypted backup header".into(),
        ));
    }
    let aad_end = min_prefix + hdr_len;
    let header: EncryptedBackupHeader = serde_json::from_slice(&container[min_prefix..aad_end])
        .map_err(|e| BackupError::MalformedContainer(format!("invalid header JSON: {e}")))?;
    if header.version != 1 {
        return Err(BackupError::MalformedContainer(format!(
            "unsupported encrypted backup version {}",
            header.version
        )));
    }
    let nonce_vec = B64
        .decode(header.nonce_b64.as_bytes())
        .map_err(|_| BackupError::MalformedContainer("invalid base64 nonce".into()))?;
    if nonce_vec.len() != NONCE_LEN {
        return Err(BackupError::MalformedContainer(format!(
            "expected {NONCE_LEN}-byte nonce, got {}",
            nonce_vec.len()
        )));
    }
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&nonce_vec);

    let unbound = UnboundKey::new(header.cipher.algorithm(), key.key_bytes())
        .map_err(|_| BackupError::Crypto("failed to initialize AEAD key".into()))?;
    let less_safe = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let mut ciphertext = container[aad_end..].to_vec();
    let plaintext_slice = less_safe
        .open_in_place(nonce, Aad::from(&container[..aad_end]), &mut ciphertext)
        .map_err(|_| BackupError::AuthenticationFailed)?;
    let plaintext = plaintext_slice.to_vec();

    if plaintext.len() as u64 != header.plaintext_len {
        return Err(BackupError::IntegrityMismatch(format!(
            "plaintext length mismatch: expected {}, got {}",
            header.plaintext_len,
            plaintext.len()
        )));
    }
    let actual_sha = sha256_hex(&plaintext);
    if actual_sha != header.plaintext_sha256 {
        return Err(BackupError::IntegrityMismatch(format!(
            "plaintext SHA-256 mismatch: expected {}, got {actual_sha}",
            header.plaintext_sha256
        )));
    }
    Ok((plaintext, header))
}
