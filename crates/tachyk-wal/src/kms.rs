//! Pluggable KMS / envelope key-wrapping interface for encryption-at-rest.
//!
//! Data Encryption Keys (DEKs) are generated per WAL segment and per snapshot,
//! then wrapped by the active Key Encryption Key (KEK) managed by a `KmsProvider`.
//! External backends (Vault Transit, cloud KMS, PKCS#11 HSM) implement `KmsProvider`.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};

const TAG_LEN: usize = 16;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{Ordering, compiler_fence};
use thiserror::Error;

/// Length in bytes of an AES-256 Data Encryption Key or Key Encryption Key.
pub const KEY_LEN: usize = 32;

const WRAP_AAD_DOMAIN: &[u8] = b"tachyk-kms-wrap-v1";

#[derive(Debug, Error)]
pub enum KmsError {
    #[error("key id must not be empty")]
    EmptyKeyId,
    #[error("unknown KEK key id: {0}")]
    UnknownKeyId(String),
    #[error("cannot retire active KEK: {0}")]
    CannotRetireActiveKey(String),
    #[error("invalid key length")]
    InvalidKeyLength,
    #[error("cryptographic operation failed: {0}")]
    CryptoFailure(&'static str),
    #[error("external KMS provider error: {0}")]
    Provider(String),
}

enum KeyStorage {
    #[cfg(target_os = "linux")]
    Mmap {
        ptr: *mut u8,
        len: usize,
        locked: bool,
        dontdump: bool,
    },
    Heap(Box<[u8; KEY_LEN]>),
}

// SAFETY: `KeyStorage::Mmap` exclusively owns its private anonymous `mmap` page
// and never aliases it with another instance.
unsafe impl Send for KeyStorage {}
// SAFETY: Shared references only read the immutable key bytes inside the owned page.
unsafe impl Sync for KeyStorage {}

/// 256-bit symmetric key material backed by hardened memory (`MADV_DONTDUMP` +
/// best-effort `mlock` on Linux) and securely zeroized on drop.
pub struct ZeroizingKey(KeyStorage);

impl ZeroizingKey {
    /// Allocates hardened storage for `bytes`, applies `MADV_DONTDUMP` and best-effort
    /// `mlock` on Linux (degrading gracefully when `RLIMIT_MEMLOCK` refuses locking),
    /// and wipes the caller's stack copy.
    pub fn new(mut bytes: [u8; KEY_LEN]) -> Self {
        let storage = Self::alloc_hardened(&bytes);
        Self::zeroize_slice(&mut bytes);
        Self(storage)
    }

    #[cfg(target_os = "linux")]
    fn alloc_hardened(bytes: &[u8; KEY_LEN]) -> KeyStorage {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let len = if page_size > 0 {
            (page_size as usize).max(KEY_LEN)
        } else {
            4096
        };
        // SAFETY: Anonymous private RW mapping of a single page with no file descriptor.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED || raw.is_null() {
            return KeyStorage::Heap(Box::new(*bytes));
        }
        let ptr = raw.cast::<u8>();
        // SAFETY: `ptr` is page-aligned and valid for `len` bytes.
        let dontdump = unsafe { libc::madvise(raw, len, libc::MADV_DONTDUMP) == 0 };
        // Best-effort mlock: never fail or panic under restricted RLIMIT_MEMLOCK.
        let locked = unsafe { libc::mlock(raw, len) == 0 };
        // SAFETY: `len >= KEY_LEN` and `ptr` does not overlap `bytes`.
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, KEY_LEN);
        }
        KeyStorage::Mmap {
            ptr,
            len,
            locked,
            dontdump,
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn alloc_hardened(bytes: &[u8; KEY_LEN]) -> KeyStorage {
        KeyStorage::Heap(Box::new(*bytes))
    }

    fn zeroize_slice(slice: &mut [u8]) {
        for b in slice {
            // SAFETY: `b` is a valid, aligned mutable reference to a u8.
            unsafe {
                std::ptr::write_volatile(b, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        match &self.0 {
            #[cfg(target_os = "linux")]
            KeyStorage::Mmap { ptr, .. } => {
                // SAFETY: `ptr` is valid for at least `KEY_LEN` initialized bytes for the lifetime of `self`.
                unsafe { &*(*ptr).cast::<[u8; KEY_LEN]>() }
            }
            KeyStorage::Heap(buf) => buf,
        }
    }

    /// Returns `true` if the underlying key page is pinned in RAM via `mlock(2)`.
    pub fn is_mlocked(&self) -> bool {
        match &self.0 {
            #[cfg(target_os = "linux")]
            KeyStorage::Mmap { locked, .. } => *locked,
            KeyStorage::Heap(_) => false,
        }
    }

    /// Returns `true` if the underlying key page is excluded from core dumps via `MADV_DONTDUMP`.
    pub fn is_dontdump(&self) -> bool {
        match &self.0 {
            #[cfg(target_os = "linux")]
            KeyStorage::Mmap { dontdump, .. } => *dontdump,
            KeyStorage::Heap(_) => false,
        }
    }
}

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        match &mut self.0 {
            #[cfg(target_os = "linux")]
            KeyStorage::Mmap {
                ptr, len, locked, ..
            } => {
                // SAFETY: `ptr` is valid and writable for `KEY_LEN` bytes.
                let slice = unsafe { std::slice::from_raw_parts_mut(*ptr, KEY_LEN) };
                Self::zeroize_slice(slice);
                if *locked {
                    // SAFETY: `ptr` was locked with `mlock(ptr, len)`.
                    unsafe {
                        let _ = libc::munlock((*ptr).cast::<libc::c_void>(), *len);
                    }
                }
                // SAFETY: `ptr` was allocated by `mmap` with length `len`.
                unsafe {
                    let _ = libc::munmap((*ptr).cast::<libc::c_void>(), *len);
                }
            }
            KeyStorage::Heap(buf) => {
                Self::zeroize_slice(buf.as_mut_slice());
            }
        }
    }
}

impl fmt::Debug for ZeroizingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingKey(<redacted>)")
    }
}

/// A Data Encryption Key wrapped by a specific Key Encryption Key (`key_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedDek {
    pub key_id: String,
    pub ciphertext: Vec<u8>,
}

/// Pluggable Key Management Service interface for envelope encryption.
///
/// Implementations may wrap/unwrap DEKs locally (`LocalKekProvider`) or delegate
/// to external KMS/HSM services (HashiCorp Vault Transit, AWS/GCP KMS, PKCS#11).
pub trait KmsProvider: Send + Sync + fmt::Debug {
    /// Returns the identifier of the currently active KEK used for new wraps.
    fn key_id(&self) -> String;

    /// Wraps a 256-bit plaintext DEK under the active KEK.
    fn wrap_dek(&self, dek: &[u8; KEY_LEN]) -> Result<WrappedDek, KmsError>;

    /// Unwraps a previously wrapped DEK using the KEK identified by `wrapped.key_id`.
    fn unwrap_dek(&self, wrapped: &WrappedDek) -> Result<ZeroizingKey, KmsError>;
}

/// Generates `N` cryptographically secure random bytes using `aws-lc-rs`.
pub fn generate_random_bytes<const N: usize>() -> Result<[u8; N], KmsError> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; N];
    rng.fill(&mut buf)
        .map_err(|_| KmsError::CryptoFailure("CSPRNG failure"))?;
    Ok(buf)
}

struct KeyRingState {
    active_key_id: String,
    keys: HashMap<String, ZeroizingKey>,
}

/// Built-in AES-256-GCM key-wrapping provider with multi-KEK rotation support.
///
/// Old KEKs remain in the keyring after rotation so existing WAL segments and
/// snapshots decrypt seamlessly until compacted/re-keyed under the new active KEK.
pub struct LocalKekProvider {
    ring: RwLock<KeyRingState>,
}

impl fmt::Debug for LocalKekProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = self.ring.read();
        f.debug_struct("LocalKekProvider")
            .field("active_key_id", &g.active_key_id)
            .field("loaded_keys", &g.keys.len())
            .finish()
    }
}

impl LocalKekProvider {
    /// Creates a provider with a single active KEK.
    pub fn new(key_id: impl Into<String>, kek: [u8; KEY_LEN]) -> Result<Self, KmsError> {
        let key_id = key_id.into();
        if key_id.is_empty() {
            return Err(KmsError::EmptyKeyId);
        }
        let mut keys = HashMap::new();
        keys.insert(key_id.clone(), ZeroizingKey::new(kek));
        Ok(Self {
            ring: RwLock::new(KeyRingState {
                active_key_id: key_id,
                keys,
            }),
        })
    }

    /// Generates a new provider with a fresh random 256-bit KEK.
    pub fn generate(key_id: impl Into<String>) -> Result<Self, KmsError> {
        let kek = generate_random_bytes::<KEY_LEN>()?;
        Self::new(key_id, kek)
    }

    /// Creates a provider pre-populated with multiple KEKs for rotation/recovery.
    pub fn with_keyring(
        active_key_id: impl Into<String>,
        entries: impl IntoIterator<Item = (String, [u8; KEY_LEN])>,
    ) -> Result<Self, KmsError> {
        let active_key_id = active_key_id.into();
        if active_key_id.is_empty() {
            return Err(KmsError::EmptyKeyId);
        }
        let mut keys = HashMap::new();
        for (id, bytes) in entries {
            if id.is_empty() {
                return Err(KmsError::EmptyKeyId);
            }
            keys.insert(id, ZeroizingKey::new(bytes));
        }
        if !keys.contains_key(&active_key_id) {
            return Err(KmsError::UnknownKeyId(active_key_id));
        }
        Ok(Self {
            ring: RwLock::new(KeyRingState {
                active_key_id,
                keys,
            }),
        })
    }

    /// Adds `new_key_id` to the keyring and promotes it to the active KEK.
    /// Previous KEKs remain available for unwrapping older WAL segments and snapshots.
    pub fn rotate_key(
        &self,
        new_key_id: impl Into<String>,
        new_kek: [u8; KEY_LEN],
    ) -> Result<(), KmsError> {
        let new_key_id = new_key_id.into();
        if new_key_id.is_empty() {
            return Err(KmsError::EmptyKeyId);
        }
        let mut g = self.ring.write();
        g.keys
            .insert(new_key_id.clone(), ZeroizingKey::new(new_kek));
        g.active_key_id = new_key_id;
        Ok(())
    }

    /// Removes a non-active KEK from the keyring once no on-disk artifacts reference it.
    pub fn retire_key(&self, key_id: &str) -> Result<(), KmsError> {
        let mut g = self.ring.write();
        if g.active_key_id == key_id {
            return Err(KmsError::CannotRetireActiveKey(key_id.to_string()));
        }
        if g.keys.remove(key_id).is_none() {
            return Err(KmsError::UnknownKeyId(key_id.to_string()));
        }
        Ok(())
    }

    /// Returns all key IDs currently loaded in the keyring.
    pub fn known_key_ids(&self) -> Vec<String> {
        let g = self.ring.read();
        let mut ids: Vec<String> = g.keys.keys().cloned().collect();
        ids.sort();
        ids
    }
}

fn build_wrap_aad(key_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WRAP_AAD_DOMAIN.len() + 2 + key_id.len());
    aad.extend_from_slice(WRAP_AAD_DOMAIN);
    aad.extend_from_slice(&(key_id.len() as u16).to_le_bytes());
    aad.extend_from_slice(key_id.as_bytes());
    aad
}

impl KmsProvider for LocalKekProvider {
    fn key_id(&self) -> String {
        self.ring.read().active_key_id.clone()
    }

    fn wrap_dek(&self, dek: &[u8; KEY_LEN]) -> Result<WrappedDek, KmsError> {
        let (key_id, aead_key) = {
            let g = self.ring.read();
            let kek = g
                .keys
                .get(&g.active_key_id)
                .ok_or_else(|| KmsError::UnknownKeyId(g.active_key_id.clone()))?;
            let unbound = UnboundKey::new(&AES_256_GCM, kek.as_bytes())
                .map_err(|_| KmsError::CryptoFailure("invalid KEK"))?;
            (g.active_key_id.clone(), LessSafeKey::new(unbound))
        };

        let nonce_bytes = generate_random_bytes::<NONCE_LEN>()?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let aad = build_wrap_aad(&key_id);

        let mut in_out = Vec::with_capacity(KEY_LEN + TAG_LEN);
        in_out.extend_from_slice(dek);
        aead_key
            .seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| KmsError::CryptoFailure("AES-256-GCM key wrap failed"))?;

        let mut ciphertext = Vec::with_capacity(NONCE_LEN + in_out.len());
        ciphertext.extend_from_slice(&nonce_bytes);
        ciphertext.extend_from_slice(&in_out);

        Ok(WrappedDek { key_id, ciphertext })
    }

    fn unwrap_dek(&self, wrapped: &WrappedDek) -> Result<ZeroizingKey, KmsError> {
        if wrapped.ciphertext.len() != NONCE_LEN + KEY_LEN + TAG_LEN {
            return Err(KmsError::CryptoFailure("malformed wrapped DEK length"));
        }

        let aead_key = {
            let g = self.ring.read();
            let kek = g
                .keys
                .get(&wrapped.key_id)
                .ok_or_else(|| KmsError::UnknownKeyId(wrapped.key_id.clone()))?;
            let unbound = UnboundKey::new(&AES_256_GCM, kek.as_bytes())
                .map_err(|_| KmsError::CryptoFailure("invalid KEK"))?;
            LessSafeKey::new(unbound)
        };

        let nonce_bytes: [u8; NONCE_LEN] = wrapped.ciphertext[..NONCE_LEN]
            .try_into()
            .map_err(|_| KmsError::CryptoFailure("invalid wrap nonce"))?;
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let aad = build_wrap_aad(&wrapped.key_id);

        let mut in_out = wrapped.ciphertext[NONCE_LEN..].to_vec();
        let plaintext = aead_key
            .open_in_place(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| KmsError::CryptoFailure("AES-256-GCM key unwrap authentication failed"))?;

        let dek_bytes: [u8; KEY_LEN] = plaintext
            .try_into()
            .map_err(|_| KmsError::InvalidKeyLength)?;
        Ok(ZeroizingKey::new(dek_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_unwrap_and_rotate_keyring() {
        let kms = LocalKekProvider::new("kek-v1", [0x11; KEY_LEN]).unwrap();
        let dek1 = [0xAA; KEY_LEN];
        let wrapped1 = kms.wrap_dek(&dek1).unwrap();
        assert_eq!(wrapped1.key_id, "kek-v1");
        assert_ne!(&wrapped1.ciphertext[NONCE_LEN..NONCE_LEN + KEY_LEN], &dek1);
        assert_eq!(kms.unwrap_dek(&wrapped1).unwrap().as_bytes(), &dek1);

        // Rotate to kek-v2: old wrapped DEK must still unwrap, new DEK uses kek-v2.
        kms.rotate_key("kek-v2", [0x22; KEY_LEN]).unwrap();
        assert_eq!(kms.key_id(), "kek-v2");
        assert_eq!(kms.unwrap_dek(&wrapped1).unwrap().as_bytes(), &dek1);

        let dek2 = [0xBB; KEY_LEN];
        let wrapped2 = kms.wrap_dek(&dek2).unwrap();
        assert_eq!(wrapped2.key_id, "kek-v2");
        assert_eq!(kms.unwrap_dek(&wrapped2).unwrap().as_bytes(), &dek2);

        // Retiring active key must fail; retiring old key succeeds and blocks old unwrap.
        assert!(kms.retire_key("kek-v2").is_err());
        kms.retire_key("kek-v1").unwrap();
        assert!(matches!(
            kms.unwrap_dek(&wrapped1),
            Err(KmsError::UnknownKeyId(_))
        ));
        assert_eq!(kms.unwrap_dek(&wrapped2).unwrap().as_bytes(), &dek2);
    }

    #[test]
    fn tampered_wrapped_dek_or_key_id_rejected() {
        let kms = LocalKekProvider::new("kek-1", [0x33; KEY_LEN]).unwrap();
        let dek = [0xCC; KEY_LEN];
        let mut wrapped = kms.wrap_dek(&dek).unwrap();

        // Flip a bit in ciphertext
        wrapped.ciphertext[NONCE_LEN + 5] ^= 0x01;
        assert!(kms.unwrap_dek(&wrapped).is_err());

        // Restore ciphertext, swap key_id to another valid KEK -> AAD + key mismatch rejected
        wrapped.ciphertext[NONCE_LEN + 5] ^= 0x01;
        kms.rotate_key("kek-2", [0x33; KEY_LEN]).unwrap(); // even with same key bytes, AAD binds key_id!
        wrapped.key_id = "kek-2".to_string();
        assert!(kms.unwrap_dek(&wrapped).is_err());
    }

    #[test]
    fn zeroizing_key_hardens_memory_and_redacts_debug() {
        let raw = [0x5Au8; KEY_LEN];
        let key = ZeroizingKey::new(raw);
        assert_eq!(key.as_bytes(), &raw);
        assert_eq!(format!("{key:?}"), "ZeroizingKey(<redacted>)");
        #[cfg(target_os = "linux")]
        assert!(key.is_dontdump());
        let _ = key.is_mlocked();
    }
}
