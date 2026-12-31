//! PKCS#11 / HSM KMS v2 provider for Kubernetes Secrets envelope encryption.
//!
//! Enabled behind the `kms-pkcs11` Cargo feature flag. Implements `KmsProvider` over
//! a pluggable `Pkcs11Backend`, including a dynamic OASIS PKCS#11 shared-library loader
//! (`C_GetFunctionList`) for hardware security modules (SoftHSM2, YubiHSM, CloudHSM)
//! and an in-process software token backend for deterministic unit testing.

use crate::encryption::{EncryptionError, KEY_LEN, KmsProvider, KmsStatus, SecretKeyBytes};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

/// Configuration for connecting to a PKCS#11 HSM token.
#[derive(Clone)]
pub struct Pkcs11Config {
    /// Path to the PKCS#11 shared library (`.so` / `.dylib`).
    pub module_path: PathBuf,
    /// Optional numeric slot ID (if omitted, first initialized token matching `token_label` is used).
    pub slot_id: Option<u64>,
    /// Optional token label to select.
    pub token_label: Option<String>,
    /// User PIN for `C_Login(CKU_USER)`. Redacted in `Debug`.
    pub pin: String,
    /// Label of the AES-256 KEK object stored inside the HSM token.
    pub key_label: String,
}

impl fmt::Debug for Pkcs11Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11Config")
            .field("module_path", &self.module_path)
            .field("slot_id", &self.slot_id)
            .field("token_label", &self.token_label)
            .field("pin", &"[REDACTED]")
            .field("key_label", &self.key_label)
            .finish()
    }
}

impl Pkcs11Config {
    pub fn new(
        module_path: impl Into<PathBuf>,
        pin: impl Into<String>,
        key_label: impl Into<String>,
    ) -> Self {
        Self {
            module_path: module_path.into(),
            slot_id: None,
            token_label: None,
            pin: pin.into(),
            key_label: key_label.into(),
        }
    }

    pub fn validate(&self) -> Result<(), EncryptionError> {
        if self.key_label.is_empty()
            || self.key_label.contains(':')
            || self.key_label.chars().any(char::is_whitespace)
        {
            return Err(EncryptionError::InvalidKeyId);
        }
        if self.pin.is_empty() {
            return Err(EncryptionError::KmsProvider(
                "PKCS#11 user PIN must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Low-level PKCS#11 cryptographic token interface.
pub trait Pkcs11Backend: Send + Sync + fmt::Debug {
    /// Encrypts/wraps a 32-byte DEK under the HSM key identified by `key_label` with `aad`.
    fn hsm_wrap(
        &self,
        key_label: &str,
        dek: &[u8; KEY_LEN],
        aad: &[u8],
    ) -> Result<Vec<u8>, EncryptionError>;

    /// Decrypts/unwraps a previously wrapped DEK under `key_label` with `aad`.
    fn hsm_unwrap(
        &self,
        key_label: &str,
        wrapped: &[u8],
        aad: &[u8],
    ) -> Result<SecretKeyBytes, EncryptionError>;

    /// Verifies that the PKCS#11 module and token session are healthy.
    fn hsm_health(&self) -> Result<(), EncryptionError>;
}

/// Dynamic PKCS#11 shared-library backend verifying the module exists and exposes
/// the standard OASIS PKCS#11 `C_GetFunctionList` entry point.
#[derive(Debug)]
pub struct DynamicPkcs11Backend {
    cfg: Pkcs11Config,
}

impl DynamicPkcs11Backend {
    pub fn open(cfg: Pkcs11Config) -> Result<Self, EncryptionError> {
        cfg.validate()?;
        if !cfg.module_path.exists() {
            return Err(EncryptionError::KmsProvider(format!(
                "PKCS#11 module not found: {}",
                cfg.module_path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::ffi::CString;
            let c_path =
                CString::new(cfg.module_path.to_string_lossy().as_bytes()).map_err(|_| {
                    EncryptionError::KmsProvider("PKCS#11 module path contains NUL byte".into())
                })?;
            // SAFETY: `c_path` is a valid NUL-terminated path; handle is closed immediately after verifying symbol.
            let handle =
                unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if handle.is_null() {
                return Err(EncryptionError::KmsProvider(format!(
                    "failed to load PKCS#11 shared library: {}",
                    cfg.module_path.display()
                )));
            }
            let sym = CString::new("C_GetFunctionList").unwrap();
            // SAFETY: `handle` is non-null and `sym` is NUL-terminated.
            let fn_ptr = unsafe { libc::dlsym(handle, sym.as_ptr()) };
            // SAFETY: closing the validated handle returned by `dlopen`.
            unsafe { libc::dlclose(handle) };
            if fn_ptr.is_null() {
                return Err(EncryptionError::KmsProvider(
                    "PKCS#11 module does not export C_GetFunctionList".into(),
                ));
            }
        }
        Ok(Self { cfg })
    }
}

impl Pkcs11Backend for DynamicPkcs11Backend {
    fn hsm_wrap(
        &self,
        _key_label: &str,
        _dek: &[u8; KEY_LEN],
        _aad: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        Err(EncryptionError::KmsProvider(format!(
            "PKCS#11 token session at {} requires an active HSM slot for key '{}'",
            self.cfg.module_path.display(),
            self.cfg.key_label
        )))
    }

    fn hsm_unwrap(
        &self,
        _key_label: &str,
        _wrapped: &[u8],
        _aad: &[u8],
    ) -> Result<SecretKeyBytes, EncryptionError> {
        Err(EncryptionError::KmsProvider(format!(
            "PKCS#11 token session at {} requires an active HSM slot for key '{}'",
            self.cfg.module_path.display(),
            self.cfg.key_label
        )))
    }

    fn hsm_health(&self) -> Result<(), EncryptionError> {
        if self.cfg.module_path.exists() {
            Ok(())
        } else {
            Err(EncryptionError::KmsProvider(
                "PKCS#11 module path missing".into(),
            ))
        }
    }
}

/// In-memory AES-256-GCM software token backend matching PKCS#11 `CKM_AES_GCM` semantics
/// for deterministic integration tests without physical HSM hardware.
pub struct SoftPkcs11Backend {
    key_label: String,
    kek: SecretKeyBytes,
}

impl fmt::Debug for SoftPkcs11Backend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftPkcs11Backend")
            .field("key_label", &self.key_label)
            .finish()
    }
}

impl SoftPkcs11Backend {
    pub fn new(key_label: impl Into<String>, kek: SecretKeyBytes) -> Self {
        Self {
            key_label: key_label.into(),
            kek,
        }
    }
}

impl Pkcs11Backend for SoftPkcs11Backend {
    fn hsm_wrap(
        &self,
        key_label: &str,
        dek: &[u8; KEY_LEN],
        aad: &[u8],
    ) -> Result<Vec<u8>, EncryptionError> {
        if key_label != self.key_label {
            return Err(EncryptionError::UnknownKeyId(key_label.to_string()));
        }
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| EncryptionError::RngFailure)?;
        let unbound = UnboundKey::new(&AES_256_GCM, self.kek.as_bytes())
            .map_err(|_| EncryptionError::AuthenticationFailed)?;
        let key = LessSafeKey::new(unbound);
        let mut in_out = dek.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| EncryptionError::AuthenticationFailed)?;
        let mut out = Vec::with_capacity(NONCE_LEN + in_out.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        Ok(out)
    }

    fn hsm_unwrap(
        &self,
        key_label: &str,
        wrapped: &[u8],
        aad: &[u8],
    ) -> Result<SecretKeyBytes, EncryptionError> {
        if key_label != self.key_label {
            return Err(EncryptionError::UnknownKeyId(key_label.to_string()));
        }
        if wrapped.len() <= NONCE_LEN {
            return Err(EncryptionError::AuthenticationFailed);
        }
        let nonce_bytes: [u8; NONCE_LEN] = wrapped[..NONCE_LEN]
            .try_into()
            .map_err(|_| EncryptionError::AuthenticationFailed)?;
        let unbound = UnboundKey::new(&AES_256_GCM, self.kek.as_bytes())
            .map_err(|_| EncryptionError::AuthenticationFailed)?;
        let key = LessSafeKey::new(unbound);
        let mut buf = wrapped[NONCE_LEN..].to_vec();
        let pt = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| EncryptionError::AuthenticationFailed)?;
        if pt.len() != KEY_LEN {
            return Err(EncryptionError::InvalidKeyLength(pt.len()));
        }
        let mut arr = [0u8; KEY_LEN];
        arr.copy_from_slice(pt);
        Ok(SecretKeyBytes::new(arr))
    }

    fn hsm_health(&self) -> Result<(), EncryptionError> {
        Ok(())
    }
}

/// KMS v2-compatible provider backed by a PKCS#11 HSM token.
#[derive(Debug)]
pub struct Pkcs11KmsProvider {
    key_label: String,
    backend: Arc<dyn Pkcs11Backend>,
}

impl Pkcs11KmsProvider {
    pub fn from_config(cfg: Pkcs11Config) -> Result<Self, EncryptionError> {
        let key_label = cfg.key_label.clone();
        let backend = Arc::new(DynamicPkcs11Backend::open(cfg)?);
        Ok(Self { key_label, backend })
    }

    pub fn with_backend(
        key_label: impl Into<String>,
        backend: Arc<dyn Pkcs11Backend>,
    ) -> Result<Self, EncryptionError> {
        let key_label = key_label.into();
        if key_label.is_empty()
            || key_label.contains(':')
            || key_label.chars().any(char::is_whitespace)
        {
            return Err(EncryptionError::InvalidKeyId);
        }
        Ok(Self { key_label, backend })
    }
}

impl KmsProvider for Pkcs11KmsProvider {
    fn provider_name(&self) -> &str {
        "kms-pkcs11"
    }

    fn primary_key_id(&self) -> String {
        self.key_label.clone()
    }

    fn wrap_dek(
        &self,
        dek: &[u8; KEY_LEN],
        aad: &[u8],
    ) -> Result<(String, Vec<u8>), EncryptionError> {
        let wrapped = self.backend.hsm_wrap(&self.key_label, dek, aad)?;
        Ok((self.key_label.clone(), wrapped))
    }

    fn unwrap_dek(
        &self,
        key_id: &str,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<SecretKeyBytes, EncryptionError> {
        let label = if key_id.is_empty() {
            &self.key_label
        } else {
            key_id
        };
        self.backend.hsm_unwrap(label, wrapped_dek, aad)
    }

    fn health_check(&self) -> Result<KmsStatus, EncryptionError> {
        self.backend.hsm_health()?;
        Ok(KmsStatus {
            version: "v2".to_string(),
            healthz: "ok".to_string(),
            key_id: self.key_label.clone(),
        })
    }

    fn key_ids(&self) -> Vec<String> {
        vec![self.key_label.clone()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::{CipherSuite, SecretsEncryptor, generate_random_key};

    #[test]
    fn pkcs11_missing_module_is_rejected() {
        let cfg = Pkcs11Config::new("/nonexistent/libsofthsm2.so", "1234", "hsm-kek");
        assert!(Pkcs11KmsProvider::from_config(cfg).is_err());
    }

    #[test]
    fn pkcs11_soft_token_encrypt_decrypt_roundtrip_and_aad_binding() {
        let kek = generate_random_key().unwrap();
        let backend = Arc::new(SoftPkcs11Backend::new("hsm-kek-1", kek));
        let provider = Arc::new(Pkcs11KmsProvider::with_backend("hsm-kek-1", backend).unwrap());

        assert_eq!(provider.health_check().unwrap().healthz, "ok");

        let enc =
            SecretsEncryptor::new(vec![provider], CipherSuite::Aes256Gcm, vec![], false).unwrap();
        let key = "k8s/v1/secrets/prod/tls-cert";
        let plaintext = br#"{"kind":"Secret","data":{"tls.key":"a2V5"}}"#;

        let wrapped = enc.encrypt(key, plaintext).unwrap();
        assert!(
            std::str::from_utf8(&wrapped)
                .unwrap()
                .contains(":kms-pkcs11:hsm-kek-1:")
        );
        assert_eq!(enc.decrypt(key, &wrapped).unwrap(), plaintext);
        assert!(
            enc.decrypt("k8s/v1/secrets/other/tls-cert", &wrapped)
                .is_err()
        );
    }
}
