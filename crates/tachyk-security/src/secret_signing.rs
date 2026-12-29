//! TLS private keys whose long-lived copy lives in hardened secret memory (roadmap 3.4).
//!
//! rustls keeps a parsed `aws-lc` key pair for the lifetime of a `CertifiedKey`.
//! [`load_private_key`] instead keeps only the DER encoding inside [`SecretMemory`]
//! (`memfd_secret(2)` pages when available, otherwise the `mlock`ed `MADV_DONTDUMP`
//! anonymous mapping) and rebuilds the provider key for each handshake signature.
//! The rebuilt key and its temporary DER copy are dropped and wiped right after signing.

use rustls::SignatureScheme;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer, pem::PemObject};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer};
use rustls::sign::{CertifiedKey, Signer, SigningKey};
use std::fmt;
use std::sync::Arc;
use tachyk_wal::secret_memory::SecretMemory;
use zeroize::Zeroize as _;

#[derive(Clone, Copy)]
enum DerKind {
    Pkcs1,
    Sec1,
    Pkcs8,
}

struct SecretSigningKey {
    der: SecretMemory,
    kind: DerKind,
    provider: Arc<CryptoProvider>,
    algorithm: rustls::SignatureAlgorithm,
    spki: Option<Vec<u8>>,
}

/// Addresses of long-lived DER copies of live secret-memory signing keys, for tests.
static LIVE_KEYS: std::sync::Mutex<Vec<(usize, tachyk_wal::secret_memory::SecretMemoryBackend)>> =
    std::sync::Mutex::new(Vec::new());

impl Drop for SecretSigningKey {
    fn drop(&mut self) {
        let addr = self.der.expose_addr();
        if let Ok(mut live) = LIVE_KEYS.lock() {
            live.retain(|(a, _)| *a != addr);
        }
    }
}

/// Returns the storage backend and address of every live TLS signing key whose
/// long-lived copy is held in secret memory.
#[doc(hidden)]
pub fn live_secret_signing_keys() -> Vec<(tachyk_wal::secret_memory::SecretMemoryBackend, usize)> {
    LIVE_KEYS
        .lock()
        .map(|live| live.iter().map(|(a, b)| (*b, *a)).collect())
        .unwrap_or_default()
}

impl fmt::Debug for SecretSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretSigningKey")
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

impl SecretSigningKey {
    fn rebuild(&self) -> Result<Arc<dyn SigningKey>, rustls::Error> {
        let bytes = self.der.as_slice().to_vec();
        let mut der = match self.kind {
            DerKind::Pkcs1 => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(bytes)),
            DerKind::Sec1 => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(bytes)),
            DerKind::Pkcs8 => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(bytes)),
        };
        let loaded = self.provider.key_provider.load_private_key(der.clone_key());
        der.zeroize();
        loaded
    }
}

struct SecretSigner {
    inner: Box<dyn Signer>,
}

impl fmt::Debug for SecretSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretSigner")
    }
}

impl Signer for SecretSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.inner.sign(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.inner.scheme()
    }
}

impl SigningKey for SecretSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let key = self.rebuild().ok()?;
        let inner = key.choose_scheme(offered)?;
        Some(Box::new(SecretSigner { inner }))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.spki
            .as_deref()
            .map(|b| SubjectPublicKeyInfoDer::from(b.to_vec()))
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.algorithm
    }
}

/// Loads a TLS private key, keeping its long-lived copy in hardened secret memory.
pub fn load_private_key(
    provider: &CryptoProvider,
    mut key_der: PrivateKeyDer<'static>,
) -> Result<Arc<dyn SigningKey>, rustls::Error> {
    let parsed = provider
        .key_provider
        .load_private_key(key_der.clone_key())?;
    let kind = match &key_der {
        PrivateKeyDer::Pkcs1(_) => DerKind::Pkcs1,
        PrivateKeyDer::Sec1(_) => DerKind::Sec1,
        _ => DerKind::Pkcs8,
    };
    let der = SecretMemory::from_slice(key_der.secret_der());
    let spki = parsed.public_key().map(|s| s.as_ref().to_vec());
    let algorithm = parsed.algorithm();
    key_der.zeroize();
    drop(parsed);
    if let Ok(mut live) = LIVE_KEYS.lock() {
        live.push((der.expose_addr(), der.backend()));
    }
    Ok(Arc::new(SecretSigningKey {
        der,
        kind,
        provider: Arc::new(provider.clone()),
        algorithm,
        spki,
    }))
}

/// Parses a PEM private key and loads it through [`load_private_key`].
pub fn load_private_key_pem(
    provider: &CryptoProvider,
    pem: &[u8],
) -> Result<Arc<dyn SigningKey>, rustls::Error> {
    let key = PrivateKeyDer::from_pem_slice(pem)
        .map_err(|_| rustls::Error::General("invalid private key PEM".into()))?;
    load_private_key(provider, key)
}

/// Builds a [`CertifiedKey`] from a certificate chain and a DER private key.
///
/// Behaves like [`CertifiedKey::from_der`] (including the key/certificate match check),
/// except that the long-lived private key copy is kept in hardened secret memory.
pub fn certified_key(
    provider: &CryptoProvider,
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
) -> Result<CertifiedKey, rustls::Error> {
    let signing_key = load_private_key(provider, key_der)?;
    let certified_key = CertifiedKey::new(cert_chain, signing_key);
    match certified_key.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => {
            Ok(certified_key)
        }
        Err(err) => Err(err),
    }
}

/// Renders the `tachyk_secret_memory_*` Prometheus series.
pub fn render_secret_memory_metrics() -> String {
    tachyk_wal::secret_memory::render_prometheus_metrics()
}
