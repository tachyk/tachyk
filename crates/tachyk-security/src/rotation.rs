//! Automatic mTLS certificate rotation with zero-downtime hot-reload.
//!
//! `ReloadableCertResolver` implements both `rustls::server::ResolvesServerCert`
//! and `rustls::client::ResolvesClientCert` backed by a read-mostly `RwLock<CertState>`.
//! Active connections are never dropped when certificates rotate; only new TLS
//! handshakes read the swapped `Arc<CertifiedKey>` (zero overhead on the request hot path).

use crate::certs::{SecurityError, aws_lc_rs_provider, build_ca_params};
use parking_lot::RwLock;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, WebPkiServerVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName as RustlsDistinguishedName,
    Error as RustlsError, RootCertStore, ServerConfig, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Optional automatic CA re-signing configuration for `CertRotator`.

/// Builds a serving-certificate renewal config when the cluster CA private key is
/// readable. Subject alternative names are copied from the current leaf so renewal
/// does not drop operator-added DNS names or IP addresses.
pub fn serving_auto_renew_if_ca_available(
    cert_path: &Path,
    ca_dirs: &[PathBuf],
) -> Option<AutoRenewConfig> {
    let ca_dir = ca_dirs.iter().find(|dir| dir.join("ca.key").is_file())?;
    let pem = fs::read(cert_path).ok()?;
    let der = CertificateDer::pem_slice_iter(&pem)
        .next()?
        .ok()?;
    let (dns_sans, ip_sans) = extract_sans_from_der(der.as_ref());
    let mut cfg = AutoRenewConfig::for_serving(ca_dir, "kube-apiserver", dns_sans, ip_sans);
    // The serving certificate is also presented on Raft peer connections.
    cfg.client_auth = true;
    Some(cfg)
}

fn extract_sans_from_der(der: &[u8]) -> (Vec<String>, Vec<IpAddr>) {
    let mut dns = Vec::new();
    let mut ips = Vec::new();
    let oid = [0x06, 0x03, 0x55, 0x1d, 0x11];
    let Some(pos) = der.windows(oid.len()).position(|w| w == oid) else {
        return (dns, ips);
    };
    let mut i = pos + oid.len();
    if der.get(i) == Some(&0x01) {
        let Some((len, hdr)) = parse_der_len(&der[i + 1..]) else {
            return (dns, ips);
        };
        i += 1 + hdr + len;
    }
    if der.get(i) != Some(&0x04) {
        return (dns, ips);
    }
    let Some((oct_len, hdr)) = parse_der_len(&der[i + 1..]) else {
        return (dns, ips);
    };
    i += 1 + hdr;
    let end = (i + oct_len).min(der.len());
    if der.get(i) != Some(&0x30) {
        return (dns, ips);
    }
    let Some((_, seq_hdr)) = parse_der_len(&der[i + 1..]) else {
        return (dns, ips);
    };
    i += 1 + seq_hdr;
    while i < end {
        let tag = der[i];
        let Some((len, hdr)) = parse_der_len(&der[i + 1..]) else {
            break;
        };
        let start = i + 1 + hdr;
        let stop = start + len;
        if stop > der.len() {
            break;
        }
        let body = &der[start..stop];
        if tag == 0x82 {
            if let Ok(name) = std::str::from_utf8(body) {
                dns.push(name.to_string());
            }
        } else if tag == 0x87 {
            if body.len() == 4 {
                ips.push(IpAddr::V4(std::net::Ipv4Addr::new(
                    body[0], body[1], body[2], body[3],
                )));
            } else if body.len() == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(body);
                ips.push(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
            }
        }
        i = stop;
    }
    (dns, ips)
}

#[derive(Debug, Clone)]
pub struct AutoRenewConfig {
    /// Directory containing `ca.crt` and `ca.key`.
    pub ca_dir: PathBuf,
    /// Subject Common Name for renewed leaf certificates.
    pub common_name: String,
    /// Optional Organizational Unit (mapped to RBAC role for client certs).
    pub role: Option<String>,
    /// DNS Subject Alternative Names.
    pub dns_sans: Vec<String>,
    /// IP Subject Alternative Names.
    pub ip_sans: Vec<IpAddr>,
    /// Lifetime of each newly issued leaf certificate.
    pub validity: Duration,
    /// Renew automatically when remaining validity drops below this threshold.
    pub renew_before: Duration,
    /// Include `ServerAuth` extended key usage.
    pub server_auth: bool,
    /// Include `ClientAuth` extended key usage.
    pub client_auth: bool,
}

/// Default short-lived serving certificate TTL (7 days).
pub const DEFAULT_SERVING_CERT_TTL: Duration = Duration::from_secs(7 * 86_400);
/// Default renewal lead time for serving certificates (2 days before expiry).
pub const DEFAULT_SERVING_CERT_RENEW_BEFORE: Duration = Duration::from_secs(2 * 86_400);
/// Default short-lived node certificate TTL (24 hours).
pub const DEFAULT_NODE_CERT_TTL: Duration = Duration::from_secs(24 * 3600);
/// Default renewal lead time for node certificates (6 hours before expiry).
pub const DEFAULT_NODE_CERT_RENEW_BEFORE: Duration = Duration::from_secs(6 * 3600);
/// Default short-lived client certificate TTL (24 hours).
pub const DEFAULT_CLIENT_CERT_TTL: Duration = Duration::from_secs(24 * 3600);
/// Default renewal lead time for client certificates (6 hours before expiry).
pub const DEFAULT_CLIENT_CERT_RENEW_BEFORE: Duration = Duration::from_secs(6 * 3600);

impl AutoRenewConfig {
    /// Short-lived serving certificate preset (7-day TTL, auto-renews 2 days before expiry).
    pub fn for_serving(
        ca_dir: impl Into<PathBuf>,
        common_name: impl Into<String>,
        dns_sans: Vec<String>,
        ip_sans: Vec<IpAddr>,
    ) -> Self {
        Self {
            ca_dir: ca_dir.into(),
            common_name: common_name.into(),
            role: None,
            dns_sans,
            ip_sans,
            validity: DEFAULT_SERVING_CERT_TTL,
            renew_before: DEFAULT_SERVING_CERT_RENEW_BEFORE,
            server_auth: true,
            client_auth: false,
        }
    }

    /// Short-lived node certificate preset (24-hour TTL, auto-renews 6 hours before expiry).
    pub fn for_node(
        ca_dir: impl Into<PathBuf>,
        node_name: impl Into<String>,
        ip_sans: Vec<IpAddr>,
    ) -> Self {
        let name = node_name.into();
        Self {
            ca_dir: ca_dir.into(),
            common_name: format!("system:node:{name}"),
            role: Some("system:nodes".to_string()),
            dns_sans: vec![name],
            ip_sans,
            validity: DEFAULT_NODE_CERT_TTL,
            renew_before: DEFAULT_NODE_CERT_RENEW_BEFORE,
            server_auth: true,
            client_auth: true,
        }
    }

    /// Short-lived client certificate preset (24-hour TTL, auto-renews 6 hours before expiry).
    pub fn for_client(
        ca_dir: impl Into<PathBuf>,
        subject: impl Into<String>,
        role: Option<String>,
    ) -> Self {
        Self {
            ca_dir: ca_dir.into(),
            common_name: subject.into(),
            role,
            dns_sans: Vec::new(),
            ip_sans: Vec::new(),
            validity: DEFAULT_CLIENT_CERT_TTL,
            renew_before: DEFAULT_CLIENT_CERT_RENEW_BEFORE,
            server_auth: false,
            client_auth: true,
        }
    }
}

trait TrustBundleReloader: Send + Sync {
    fn reload_bundle(&self) -> Result<bool, SecurityError>;
    fn bundle_generation(&self) -> u64;
    fn bundle_fingerprints(&self) -> Vec<String>;
    fn ca_path(&self) -> &Path;
}

struct ClientVerifierState {
    verifier: Arc<dyn ClientCertVerifier>,
    file_hash: [u8; 32],
    cert_fingerprints: Vec<String>,
    generation: u64,
}

/// Hot-reloadable `rustls` client certificate verifier backed by a PEM CA bundle on disk.
///
/// Supports both strict mTLS (`allow_unauthenticated = false`) and optional mTLS
/// (`allow_unauthenticated = true`). Swapping the trust bundle atomically takes effect
/// on every subsequent TLS handshake without dropping active connections.
pub struct ReloadableClientCertVerifier {
    ca_path: PathBuf,
    allow_unauthenticated: bool,
    provider: Arc<rustls::crypto::CryptoProvider>,
    state: RwLock<ClientVerifierState>,
}

impl std::fmt::Debug for ReloadableClientCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = self.state.read();
        f.debug_struct("ReloadableClientCertVerifier")
            .field("ca_path", &self.ca_path)
            .field("allow_unauthenticated", &self.allow_unauthenticated)
            .field("generation", &g.generation)
            .field("cert_count", &g.cert_fingerprints.len())
            .finish()
    }
}

impl ReloadableClientCertVerifier {
    /// Loads the initial CA trust bundle from `ca_path`.
    pub fn from_file(
        ca_path: &Path,
        allow_unauthenticated: bool,
    ) -> Result<Arc<Self>, SecurityError> {
        let provider = aws_lc_rs_provider();
        let bytes = fs::read(ca_path)?;
        let initial = build_client_verifier_state(&bytes, &provider, allow_unauthenticated, 1)?;
        Ok(Arc::new(Self {
            ca_path: ca_path.to_path_buf(),
            allow_unauthenticated,
            provider,
            state: RwLock::new(initial),
        }))
    }

    /// Monotonic bundle generation counter (starts at 1, increments on each swap).
    pub fn generation(&self) -> u64 {
        self.state.read().generation
    }

    /// SHA-256 hex fingerprints of all CA certificates currently in the trust bundle.
    pub fn bundle_fingerprints(&self) -> Vec<String> {
        self.state.read().cert_fingerprints.clone()
    }

    /// Checks disk for an updated CA bundle and atomically swaps the verifier if changed.
    pub fn reload_now(&self) -> Result<bool, SecurityError> {
        let bytes = fs::read(&self.ca_path)?;
        let file_hash = sha256_bytes(&bytes);
        if self.state.read().file_hash == file_hash {
            return Ok(false);
        }
        let next_gen = self.state.read().generation + 1;
        let next = build_client_verifier_state(
            &bytes,
            &self.provider,
            self.allow_unauthenticated,
            next_gen,
        )?;
        let mut w = self.state.write();
        if w.file_hash == file_hash {
            return Ok(false);
        }
        *w = ClientVerifierState {
            generation: w.generation + 1,
            ..next
        };
        Ok(true)
    }
}

impl TrustBundleReloader for ReloadableClientCertVerifier {
    fn reload_bundle(&self) -> Result<bool, SecurityError> {
        self.reload_now()
    }

    fn bundle_generation(&self) -> u64 {
        self.generation()
    }

    fn bundle_fingerprints(&self) -> Vec<String> {
        self.bundle_fingerprints()
    }

    fn ca_path(&self) -> &Path {
        &self.ca_path
    }
}

impl ClientCertVerifier for ReloadableClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        !self.allow_unauthenticated
    }

    fn root_hint_subjects(&self) -> &[RustlsDistinguishedName] {
        // TLS 1.3 allows omitting certificate_authorities hints so clients always
        // present their configured certificate during CA bundle overlap.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let v = Arc::clone(&self.state.read().verifier);
        v.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        let v = Arc::clone(&self.state.read().verifier);
        v.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        let v = Arc::clone(&self.state.read().verifier);
        v.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let v = Arc::clone(&self.state.read().verifier);
        v.supported_verify_schemes()
    }
}

struct ServerVerifierState {
    verifier: Arc<dyn ServerCertVerifier>,
    file_hash: [u8; 32],
    cert_fingerprints: Vec<String>,
    generation: u64,
}

/// Hot-reloadable `rustls` server certificate verifier backed by a PEM CA bundle on disk.
///
/// Clients (agents, Raft peers, CLI tools) using this verifier automatically accept
/// certificates signed by a newly introduced CA during two-phase CA rotation and reject
/// the retired CA once phase 2 completes.
pub struct ReloadableServerCertVerifier {
    ca_path: PathBuf,
    provider: Arc<rustls::crypto::CryptoProvider>,
    state: RwLock<ServerVerifierState>,
}

impl std::fmt::Debug for ReloadableServerCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = self.state.read();
        f.debug_struct("ReloadableServerCertVerifier")
            .field("ca_path", &self.ca_path)
            .field("generation", &g.generation)
            .field("cert_count", &g.cert_fingerprints.len())
            .finish()
    }
}

impl ReloadableServerCertVerifier {
    /// Loads the initial CA trust bundle from `ca_path`.
    pub fn from_file(ca_path: &Path) -> Result<Arc<Self>, SecurityError> {
        let provider = aws_lc_rs_provider();
        let bytes = fs::read(ca_path)?;
        let initial = build_server_verifier_state(&bytes, &provider, 1)?;
        Ok(Arc::new(Self {
            ca_path: ca_path.to_path_buf(),
            provider,
            state: RwLock::new(initial),
        }))
    }

    /// Monotonic bundle generation counter (starts at 1, increments on each swap).
    pub fn generation(&self) -> u64 {
        self.state.read().generation
    }

    /// SHA-256 hex fingerprints of all CA certificates currently in the trust bundle.
    pub fn bundle_fingerprints(&self) -> Vec<String> {
        self.state.read().cert_fingerprints.clone()
    }

    /// Checks disk for an updated CA bundle and atomically swaps the verifier if changed.
    pub fn reload_now(&self) -> Result<bool, SecurityError> {
        let bytes = fs::read(&self.ca_path)?;
        let file_hash = sha256_bytes(&bytes);
        if self.state.read().file_hash == file_hash {
            return Ok(false);
        }
        let next_gen = self.state.read().generation + 1;
        let next = build_server_verifier_state(&bytes, &self.provider, next_gen)?;
        let mut w = self.state.write();
        if w.file_hash == file_hash {
            return Ok(false);
        }
        *w = ServerVerifierState {
            generation: w.generation + 1,
            ..next
        };
        Ok(true)
    }
}

impl TrustBundleReloader for ReloadableServerCertVerifier {
    fn reload_bundle(&self) -> Result<bool, SecurityError> {
        self.reload_now()
    }

    fn bundle_generation(&self) -> u64 {
        self.generation()
    }

    fn bundle_fingerprints(&self) -> Vec<String> {
        self.bundle_fingerprints()
    }

    fn ca_path(&self) -> &Path {
        &self.ca_path
    }
}

impl ServerCertVerifier for ReloadableServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let v = Arc::clone(&self.state.read().verifier);
        v.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        let v = Arc::clone(&self.state.read().verifier);
        v.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        let v = Arc::clone(&self.state.read().verifier);
        v.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let v = Arc::clone(&self.state.read().verifier);
        v.supported_verify_schemes()
    }
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

fn der_sha256_hex(der: &[u8]) -> String {
    let digest = sha256_bytes(der);
    let mut s = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn parse_ca_bundle_bytes(bytes: &[u8]) -> Result<(RootCertStore, Vec<String>), SecurityError> {
    let certs = CertificateDer::pem_slice_iter(bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SecurityError::Pem(e.to_string()))?;
    if certs.is_empty() {
        return Err(SecurityError::MissingCert);
    }
    let mut roots = RootCertStore::empty();
    let mut fps = Vec::with_capacity(certs.len());
    for c in certs {
        fps.push(der_sha256_hex(c.as_ref()));
        roots.add(c)?;
    }
    Ok((roots, fps))
}

fn build_client_verifier_state(
    bytes: &[u8],
    provider: &Arc<rustls::crypto::CryptoProvider>,
    allow_unauthenticated: bool,
    generation: u64,
) -> Result<ClientVerifierState, SecurityError> {
    let file_hash = sha256_bytes(bytes);
    let (roots, cert_fingerprints) = parse_ca_bundle_bytes(bytes)?;
    let builder =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider));
    let verifier = if allow_unauthenticated {
        builder
            .allow_unauthenticated()
            .build()
            .map_err(|e| SecurityError::Verifier(e.to_string()))?
    } else {
        builder
            .build()
            .map_err(|e| SecurityError::Verifier(e.to_string()))?
    };
    Ok(ClientVerifierState {
        verifier,
        file_hash,
        cert_fingerprints,
        generation,
    })
}

fn build_server_verifier_state(
    bytes: &[u8],
    provider: &Arc<rustls::crypto::CryptoProvider>,
    generation: u64,
) -> Result<ServerVerifierState, SecurityError> {
    let file_hash = sha256_bytes(bytes);
    let (roots, cert_fingerprints) = parse_ca_bundle_bytes(bytes)?;
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider))
            .build()
            .map_err(|e| SecurityError::Verifier(e.to_string()))?;
    Ok(ServerVerifierState {
        verifier,
        file_hash,
        cert_fingerprints,
        generation,
    })
}

struct CertState {
    certified_key: Arc<CertifiedKey>,
    leaf_der: Vec<u8>,
    fingerprint: [u8; 32],
    generation: u64,
    expires_at: Option<SystemTime>,
}

/// Lock-free-read certificate resolver supporting atomic hot-reload from disk
/// or automatic re-signing from the cluster CA.
pub struct ReloadableCertResolver {
    cert_path: PathBuf,
    key_path: PathBuf,
    provider: Arc<rustls::crypto::CryptoProvider>,
    state: RwLock<CertState>,
    trust_reloader: RwLock<Option<Arc<dyn TrustBundleReloader>>>,
}

impl std::fmt::Debug for ReloadableCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = self.state.read();
        f.debug_struct("ReloadableCertResolver")
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("generation", &g.generation)
            .field("expires_at", &g.expires_at)
            .finish()
    }
}

impl ReloadableCertResolver {
    /// Loads the initial certificate chain and private key from disk.
    pub fn from_files(cert_path: &Path, key_path: &Path) -> Result<Arc<Self>, SecurityError> {
        let provider = aws_lc_rs_provider();
        let initial = load_cert_state(cert_path, key_path, &provider, 1)?;
        Ok(Arc::new(Self {
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
            provider,
            state: RwLock::new(initial),
            trust_reloader: RwLock::new(None),
        }))
    }

    /// Returns the monotonic generation counter (starts at 1, increments on every swap).
    #[inline]
    pub fn generation(&self) -> u64 {
        self.state.read().generation
    }

    /// Returns the raw DER bytes of the currently active leaf certificate.
    pub fn leaf_cert_der(&self) -> Vec<u8> {
        self.state.read().leaf_der.clone()
    }

    /// Returns the SHA-256 fingerprint of the active PEM cert + key pair.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.state.read().fingerprint
    }

    /// Returns the parsed `notAfter` expiry timestamp of the active leaf cert, if available.
    pub fn expires_at(&self) -> Option<SystemTime> {
        self.state.read().expires_at
    }

    /// Returns true if the active leaf certificate expires within `renew_before`.
    pub fn needs_renewal(&self, renew_before: Duration) -> bool {
        let Some(exp) = self.state.read().expires_at else {
            return false;
        };
        let now = SystemTime::now();
        match exp.duration_since(now) {
            Ok(remaining) => remaining <= renew_before,
            Err(_) => true, // already expired
        }
    }

    fn attach_trust_reloader(&self, reloader: Arc<dyn TrustBundleReloader>) {
        *self.trust_reloader.write() = Some(reloader);
    }

    /// Returns the monotonic generation counter of the attached CA trust bundle, or 0 if none.
    pub fn ca_generation(&self) -> u64 {
        self.trust_reloader
            .read()
            .as_ref()
            .map_or(0, |r| r.bundle_generation())
    }

    /// Returns SHA-256 hex fingerprints of all CAs currently trusted by the attached verifier.
    pub fn ca_bundle_fingerprints(&self) -> Vec<String> {
        self.trust_reloader
            .read()
            .as_ref()
            .map_or_else(Vec::new, |r| r.bundle_fingerprints())
    }

    /// Returns the path of the watched leaf certificate file.
    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    /// Returns the path of the watched CA trust bundle file, if attached.
    pub fn ca_path(&self) -> Option<PathBuf> {
        self.trust_reloader
            .read()
            .as_ref()
            .map(|r| r.ca_path().to_path_buf())
    }

    /// Checks disk for updated cert/key bytes and any attached CA trust bundle,
    /// atomically swapping whichever changed.
    ///
    /// Returns `Ok(true)` if the leaf cert/key or CA bundle was reloaded, `Ok(false)` if unchanged.
    /// On parse or I/O error (e.g. partial write), previously active material remains untouched.
    pub fn reload_now(&self) -> Result<bool, SecurityError> {
        let mut changed = false;

        // Reload CA trust bundle first so newly signed leafs are immediately trusted.
        if let Some(reloader) = self.trust_reloader.read().as_ref().cloned()
            && reloader.reload_bundle()?
        {
            changed = true;
        }

        let cert_bytes = fs::read(&self.cert_path)?;
        let key_bytes = fs::read(&self.key_path)?;
        let fp = compute_fingerprint(&cert_bytes, &key_bytes);

        let leaf_unchanged = self.state.read().fingerprint == fp;
        if !leaf_unchanged {
            let next_gen = self.state.read().generation + 1;
            let next = parse_cert_state(&cert_bytes, &key_bytes, &self.provider, next_gen, fp)?;
            let mut w = self.state.write();
            if w.fingerprint != fp {
                *w = CertState {
                    generation: w.generation + 1,
                    ..next
                };
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Re-signs a fresh leaf certificate from the cluster CA configured in `renew`,
    /// atomically replaces the cert/key files on disk, and swaps the active in-memory
    /// `CertifiedKey` immediately.
    pub fn renew_from_ca(&self, renew: &AutoRenewConfig) -> Result<bool, SecurityError> {
        let ca_key_pem = fs::read_to_string(renew.ca_dir.join("ca.key"))?;
        let ca_key = KeyPair::from_pem(&ca_key_pem)?;
        let ca_params = build_ca_params();

        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, &renew.common_name);
        if let Some(ref role) = renew.role {
            dn.push(DnType::OrganizationalUnitName, role);
        }
        params.distinguished_name = dn;

        let mut sans = Vec::with_capacity(renew.dns_sans.len() + renew.ip_sans.len());
        for dns in &renew.dns_sans {
            sans.push(SanType::DnsName(dns.as_str().try_into()?));
        }
        for &ip in &renew.ip_sans {
            sans.push(SanType::IpAddress(ip));
        }
        params.subject_alt_names = sans;

        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        let mut ekus = Vec::new();
        if renew.server_auth {
            ekus.push(ExtendedKeyUsagePurpose::ServerAuth);
        }
        if renew.client_auth {
            ekus.push(ExtendedKeyUsagePurpose::ClientAuth);
        }
        params.extended_key_usages = ekus;

        let now = SystemTime::now();
        if let Some(nb) = now.checked_sub(Duration::from_secs(60)) {
            params.not_before = nb.into();
        }
        if let Some(na) = now.checked_add(renew.validity) {
            params.not_after = na.into();
        }

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let leaf_cert = params.signed_by(&leaf_key, &Issuer::from_params(&ca_params, &ca_key))?;

        let before = self.fingerprint();
        atomic_write(&self.cert_path, leaf_cert.pem().as_bytes())?;
        atomic_write(&self.key_path, leaf_key.serialize_pem().as_bytes())?;
        self.reload_now()?;
        // A concurrent `CertRotator` poll may load the freshly written files before
        // `reload_now` runs here. In that case `reload_now` reports `false` even though
        // the active certificate changed, so compare against the pre-renewal fingerprint.
        Ok(self.fingerprint() != before)
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    #[inline]
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.state.read().certified_key))
    }
}

impl ResolvesClientCert for ReloadableCertResolver {
    #[inline]
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.state.read().certified_key))
    }

    #[inline]
    fn has_certs(&self) -> bool {
        true
    }
}

/// Background certificate rotation handle. Stops cleanly when dropped.
pub struct CertRotator {
    stop: Arc<AtomicBool>,
    wake: Arc<(Mutex<bool>, Condvar)>,
    reload_count: Arc<AtomicU64>,
    error_count: Arc<AtomicU64>,
    handle: Option<JoinHandle<()>>,
}

/// Callback invoked whenever [`CertRotator`] swaps a leaf certificate or CA trust bundle.
pub type ReloadCallback = Arc<dyn Fn(&ReloadableCertResolver) + Send + Sync>;

impl CertRotator {
    /// Spawns a lightweight background thread polling `resolver` every `poll_interval`.
    /// When `auto_renew` is provided, certificates approaching expiry are automatically
    /// re-signed from the configured CA before swapping.
    pub fn spawn(
        resolver: Arc<ReloadableCertResolver>,
        poll_interval: Duration,
        auto_renew: Option<AutoRenewConfig>,
    ) -> Self {
        Self::spawn_with_callback(resolver, poll_interval, auto_renew, None)
    }

    /// Spawns a background certificate and CA trust-bundle watcher that also invokes
    /// `on_reload` whenever a leaf certificate or CA bundle is swapped.
    pub fn spawn_with_callback(
        resolver: Arc<ReloadableCertResolver>,
        poll_interval: Duration,
        auto_renew: Option<AutoRenewConfig>,
        on_reload: Option<ReloadCallback>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let reload_count = Arc::new(AtomicU64::new(0));
        let error_count = Arc::new(AtomicU64::new(0));

        let stop_bg = Arc::clone(&stop);
        let wake_bg = Arc::clone(&wake);
        let reloads_bg = Arc::clone(&reload_count);
        let errors_bg = Arc::clone(&error_count);

        let handle = thread::Builder::new()
            .name("tachyk-cert-rotator".into())
            .spawn(move || {
                let (lock, cvar) = &*wake_bg;
                while !stop_bg.load(Ordering::Acquire) {
                    let res = if let Some(ref renew) = auto_renew
                        && resolver.needs_renewal(renew.renew_before)
                    {
                        resolver.renew_from_ca(renew)
                    } else {
                        resolver.reload_now()
                    };
                    match res {
                        Ok(true) => {
                            reloads_bg.fetch_add(1, Ordering::Relaxed);
                            if let Some(ref cb) = on_reload {
                                cb(&resolver);
                            }
                        }
                        Ok(false) => {}
                        Err(_) => {
                            errors_bg.fetch_add(1, Ordering::Relaxed);
                        }
                    }

                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if *guard || stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = cvar.wait_timeout(guard, poll_interval);
                }
            })
            .expect("spawn tachyk-cert-rotator thread");

        Self {
            stop,
            wake,
            reload_count,
            error_count,
            handle: Some(handle),
        }
    }

    /// Number of successful certificate swaps performed by this rotator.
    pub fn reload_count(&self) -> u64 {
        self.reload_count.load(Ordering::Relaxed)
    }

    /// Number of failed reload/renewal attempts (active certificate remained intact).
    pub fn error_count(&self) -> u64 {
        self.error_count.load(Ordering::Relaxed)
    }

    /// Stops the background watcher thread and waits for it to exit.
    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        let (lock, cvar) = &*self.wake;
        if let Ok(mut g) = lock.lock() {
            *g = true;
            cvar.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for CertRotator {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Builds a strict TLS 1.3 mTLS `ServerConfig` backed by a hot-reloadable leaf certificate
/// resolver and a hot-reloadable client CA trust bundle verifier.
pub fn build_reloadable_server_tls_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>), SecurityError> {
    build_reloadable_server_tls_config_inner(cert_path, key_path, client_ca_path, false)
}

/// Builds a TLS 1.3 `ServerConfig` with optional client certificate verification backed by a
/// hot-reloadable leaf certificate resolver and a hot-reloadable client CA trust bundle verifier.
pub fn build_reloadable_optional_mtls_server_tls_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>), SecurityError> {
    build_reloadable_server_tls_config_inner(cert_path, key_path, client_ca_path, true)
}

fn build_reloadable_server_tls_config_inner(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: &Path,
    allow_unauthenticated: bool,
) -> Result<(Arc<ServerConfig>, Arc<ReloadableCertResolver>), SecurityError> {
    let resolver = ReloadableCertResolver::from_files(cert_path, key_path)?;
    let verifier = ReloadableClientCertVerifier::from_file(client_ca_path, allow_unauthenticated)?;
    resolver.attach_trust_reloader(Arc::clone(&verifier) as Arc<dyn TrustBundleReloader>);

    let provider = aws_lc_rs_provider();
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier as Arc<dyn ClientCertVerifier>)
        .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);
    // Disable TLS 1.3 session tickets so rotated server/client certs and CA bundles
    // take effect immediately on every new handshake without stale resumed identities.
    cfg.send_tls13_tickets = 0;
    Ok((Arc::new(cfg), resolver))
}

/// Builds a strict TLS 1.3 mTLS `ClientConfig` backed by a hot-reloadable client certificate
/// resolver and a hot-reloadable server CA trust bundle verifier.
pub fn build_reloadable_client_tls_config(
    ca_path: &Path,
    client_cert_path: &Path,
    client_key_path: &Path,
) -> Result<(Arc<ClientConfig>, Arc<ReloadableCertResolver>), SecurityError> {
    let resolver = ReloadableCertResolver::from_files(client_cert_path, client_key_path)?;
    let verifier = ReloadableServerCertVerifier::from_file(ca_path)?;
    resolver.attach_trust_reloader(Arc::clone(&verifier) as Arc<dyn TrustBundleReloader>);

    let provider = aws_lc_rs_provider();
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier as Arc<dyn ServerCertVerifier>)
        .with_client_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesClientCert>);
    // Disable client session resumption so rotated client identities and CA bundles
    // are always presented on new connections.
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok((Arc::new(cfg), resolver))
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), SecurityError> {
    let tmp = path.with_extension("tmp.rotate");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn compute_fingerprint(cert_bytes: &[u8], key_bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(cert_bytes);
    h.update([0u8]);
    h.update(key_bytes);
    h.finalize().into()
}

fn load_cert_state(
    cert_path: &Path,
    key_path: &Path,
    provider: &rustls::crypto::CryptoProvider,
    generation: u64,
) -> Result<CertState, SecurityError> {
    let cert_bytes = fs::read(cert_path)?;
    let key_bytes = fs::read(key_path)?;
    let fp = compute_fingerprint(&cert_bytes, &key_bytes);
    parse_cert_state(&cert_bytes, &key_bytes, provider, generation, fp)
}

fn parse_cert_state(
    cert_bytes: &[u8],
    key_bytes: &[u8],
    provider: &rustls::crypto::CryptoProvider,
    generation: u64,
    fingerprint: [u8; 32],
) -> Result<CertState, SecurityError> {
    let certs = CertificateDer::pem_slice_iter(cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SecurityError::Pem(e.to_string()))?;
    if certs.is_empty() {
        return Err(SecurityError::MissingCert);
    }
    let key_der = match PrivateKeyDer::from_pem_slice(key_bytes) {
        Ok(key) => key,
        Err(rustls::pki_types::pem::Error::NoItemsFound) => return Err(SecurityError::MissingKey),
        Err(e) => return Err(SecurityError::Pem(e.to_string())),
    };

    let signing_key = crate::secret_signing::load_private_key(provider, key_der)?;
    let leaf_der = certs[0].as_ref().to_vec();
    let expires_at = extract_not_after_from_der(&leaf_der);
    let ck = CertifiedKey::new(certs, signing_key);
    ck.keys_match()?;

    Ok(CertState {
        certified_key: Arc::new(ck),
        leaf_der,
        fingerprint,
        generation,
        expires_at,
    })
}

/// Extracts the X.509 `notAfter` timestamp from a DER-encoded certificate by locating
/// the `Validity` SEQUENCE containing two consecutive ASN.1 time values
/// (UTCTime `0x17` or GeneralizedTime `0x18`).
fn extract_not_after_from_der(der: &[u8]) -> Option<SystemTime> {
    let mut i = 0usize;
    while i + 4 < der.len() {
        if der[i] == 0x30
            && let Some((seq_len, hdr_len)) = parse_der_len(&der[i + 1..])
        {
            let start = i + 1 + hdr_len;
            if start + seq_len <= der.len() && (26..=40).contains(&seq_len) {
                let inner = &der[start..start + seq_len];
                if matches!(inner.first(), Some(0x17 | 0x18))
                    && let Some((t1_len, t1_hdr)) = parse_der_len(&inner[1..])
                {
                    let second_pos = 1 + t1_hdr + t1_len;
                    if second_pos + 2 < inner.len()
                        && matches!(inner[second_pos], 0x17 | 0x18)
                        && let Some((t2_len, t2_hdr)) = parse_der_len(&inner[second_pos + 1..])
                    {
                        let tag = inner[second_pos];
                        let t2_start = second_pos + 1 + t2_hdr;
                        if t2_start + t2_len <= inner.len()
                            && let Ok(s) = std::str::from_utf8(&inner[t2_start..t2_start + t2_len])
                            && let Some(ts) = parse_asn1_time(tag, s)
                        {
                            return Some(ts);
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn parse_der_len(buf: &[u8]) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    if first < 0x80 {
        Some((first as usize, 1))
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || buf.len() < 1 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &buf[1..1 + count] {
            len = (len << 8) | (b as usize);
        }
        Some((len, 1 + count))
    }
}

fn parse_asn1_time(tag: u8, s: &str) -> Option<SystemTime> {
    let b = s.as_bytes();
    let (year, rest) = if tag == 0x17 {
        // YYMMDDHHMMSSZ
        if b.len() != 13 || b[12] != b'Z' {
            return None;
        }
        let yy: i64 = s[0..2].parse().ok()?;
        let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        (y, &s[2..12])
    } else {
        // YYYYMMDDHHMMSSZ
        if b.len() != 15 || b[14] != b'Z' {
            return None;
        }
        let y: i64 = s[0..4].parse().ok()?;
        (y, &s[4..14])
    };
    let month: u32 = rest[0..2].parse().ok()?;
    let day: u32 = rest[2..4].parse().ok()?;
    let hour: u64 = rest[4..6].parse().ok()?;
    let min: u64 = rest[6..8].parse().ok()?;
    let sec: u64 = rest[8..10].parse().ok()?;

    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    let secs = (days as u64) * 86_400 + hour * 3600 + min * 60 + sec;
    Some(UNIX_EPOCH + Duration::from_secs(secs))
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = m as u64;
    let d = d as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::init_cluster_certs;
    use std::net::Ipv4Addr;

    #[test]
    fn reload_detects_change_and_survives_corrupt_files() {
        let dir = tempfile::tempdir().unwrap();
        init_cluster_certs(dir.path()).unwrap();

        let cert = dir.path().join("server.crt");
        let key = dir.path().join("server.key");
        let resolver = ReloadableCertResolver::from_files(&cert, &key).unwrap();
        assert_eq!(resolver.generation(), 1);
        assert!(resolver.expires_at().is_some());
        assert!(!resolver.reload_now().unwrap());

        let original_der = resolver.leaf_cert_der();

        // Corrupt key on disk -> reload must fail and keep original cert active.
        let saved_key = fs::read(&key).unwrap();
        fs::write(&key, b"not-a-valid-pem").unwrap();
        assert!(resolver.reload_now().is_err());
        assert_eq!(resolver.generation(), 1);
        assert_eq!(resolver.leaf_cert_der(), original_der);

        // Restore key, then renew from CA -> generation increments and DER changes.
        fs::write(&key, saved_key).unwrap();
        let renew = AutoRenewConfig {
            ca_dir: dir.path().to_path_buf(),
            common_name: "tachyk-server".into(),
            role: None,
            dns_sans: vec!["localhost".into()],
            ip_sans: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            validity: Duration::from_secs(3600),
            renew_before: Duration::from_secs(600),
            server_auth: true,
            client_auth: false,
        };
        assert!(resolver.renew_from_ca(&renew).unwrap());
        assert_eq!(resolver.generation(), 2);
        assert_ne!(resolver.leaf_cert_der(), original_der);
    }

    #[test]
    fn rotator_auto_renews_short_lived_cert() {
        let dir = tempfile::tempdir().unwrap();
        init_cluster_certs(dir.path()).unwrap();

        let cert = dir.path().join("server.crt");
        let key = dir.path().join("server.key");
        let resolver = ReloadableCertResolver::from_files(&cert, &key).unwrap();

        // Issue a short-lived 60s leaf cert, then spawn rotator with 120s renew_before
        // and 3600s target validity so it triggers exactly one automatic CA renewal.
        let short_lived = AutoRenewConfig {
            ca_dir: dir.path().to_path_buf(),
            common_name: "tachyk-server".into(),
            role: None,
            dns_sans: vec!["localhost".into()],
            ip_sans: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            validity: Duration::from_secs(60),
            renew_before: Duration::from_secs(120),
            server_auth: true,
            client_auth: false,
        };
        assert!(resolver.renew_from_ca(&short_lived).unwrap());
        assert_eq!(resolver.generation(), 2);
        assert!(resolver.needs_renewal(Duration::from_secs(120)));

        let renew = AutoRenewConfig {
            validity: Duration::from_secs(3600),
            ..short_lived
        };
        let rotator = CertRotator::spawn(
            Arc::clone(&resolver),
            Duration::from_millis(25),
            Some(renew),
        );

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while resolver.generation() < 3 && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            resolver.generation(),
            3,
            "rotator should have renewed short-lived cert"
        );
        assert!(!resolver.needs_renewal(Duration::from_secs(120)));
        assert!(rotator.reload_count() >= 1);
        assert_eq!(rotator.error_count(), 0);
        rotator.stop();
    }

    #[test]
    fn renew_from_ca_reports_change_while_rotator_polls() {
        let dir = tempfile::tempdir().unwrap();
        init_cluster_certs(dir.path()).unwrap();

        let cert = dir.path().join("server.crt");
        let key = dir.path().join("server.key");
        let resolver = ReloadableCertResolver::from_files(&cert, &key).unwrap();
        // Poll aggressively so the background thread races renew_from_ca to load
        // the newly written certificate files.
        let rotator = CertRotator::spawn(Arc::clone(&resolver), Duration::from_millis(1), None);

        let renew = AutoRenewConfig {
            ca_dir: dir.path().to_path_buf(),
            common_name: "tachyk-server".into(),
            role: None,
            dns_sans: vec!["localhost".into()],
            ip_sans: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            validity: Duration::from_secs(3600),
            renew_before: Duration::from_secs(600),
            server_auth: true,
            client_auth: true,
        };
        for _ in 0..40 {
            let previous = resolver.leaf_cert_der();
            assert!(
                resolver.renew_from_ca(&renew).unwrap(),
                "renew_from_ca must report the certificate change even if the rotator loaded it first"
            );
            assert_ne!(resolver.leaf_cert_der(), previous);
        }
        // The poller may briefly observe a cert/key pair mid-replacement and keep the
        // previous certificate; the next poll recovers, so transient errors are allowed.
        rotator.stop();
    }
}
