//! Built-in SPIFFE Workload Identity CA, X.509-SVID & JWT-SVID issuance,
//! trust bundle distribution, TLS 1.3 pod-to-pod mTLS verifiers, and atomic
//! projected-volume rotation.

use crate::certs::SecurityError;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as AwsKeyPair,
    UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use parking_lot::RwLock;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName as RustlsDn,
    Error as RustlsError, RootCertStore, ServerConfig, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Default SPIFFE trust domain for built-in cluster workload identity.
pub const DEFAULT_SPIFFE_TRUST_DOMAIN: &str = "cluster.local";

/// Default SVID lifetime (1 hour).
pub const DEFAULT_SPIFFE_SVID_TTL_SECS: u64 = 3600;

/// Standard container mount path for projected SPIFFE workload credentials.
pub const SPIFFE_MOUNT_PATH: &str = "/var/run/secrets/spiffe.io";

/// Pod annotation opting a single workload into automatic SPIFFE SVID projection.
pub const SPIFFE_ANNOTATION_KEY: &str = "tachyk.dev/spiffe-identity";

/// Auto-injected projected volume name for SPIFFE workload identities.
pub const AUTO_SPIFFE_VOLUME_NAME: &str = "spiffe-svid";

/// Errors produced by SPIFFE workload identity operations.
#[derive(Debug, Error)]
pub enum SpiffeError {
    #[error("invalid SPIFFE trust domain '{0}'")]
    InvalidTrustDomain(String),
    #[error("invalid SPIFFE path segment '{0}'")]
    InvalidPathSegment(String),
    #[error("invalid SPIFFE ID '{0}'")]
    InvalidSpiffeId(String),
    #[error("invalid SPIFFE duration '{0}'")]
    InvalidDuration(String),
    #[error("cryptographic error: {0}")]
    Crypto(String),
    #[error("JWT-SVID verification failed: {0}")]
    JwtVerification(String),
    #[error("security error: {0}")]
    Security(#[from] SecurityError),
    #[error("certificate generation error: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] RustlsError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Configuration for the built-in SPIFFE CA and pod-to-pod mTLS projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpiffeConfig {
    pub trust_domain: String,
    pub svid_ttl: Duration,
    pub enable_pod_mtls: bool,
}

impl Default for SpiffeConfig {
    fn default() -> Self {
        Self {
            trust_domain: DEFAULT_SPIFFE_TRUST_DOMAIN.to_string(),
            svid_ttl: Duration::from_secs(DEFAULT_SPIFFE_SVID_TTL_SECS),
            enable_pod_mtls: false,
        }
    }
}

/// Parses a human-readable duration string (e.g. `30s`, `15m`, `1h`, `24h`, `7d`).
pub fn parse_spiffe_duration(raw: &str) -> Result<Duration, SpiffeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SpiffeError::InvalidDuration(raw.to_string()));
    }
    let (num_str, multiplier) = if let Some(v) = trimmed.strip_suffix("ms") {
        let ms: u64 = v
            .parse()
            .map_err(|_| SpiffeError::InvalidDuration(raw.to_string()))?;
        if ms == 0 {
            return Err(SpiffeError::InvalidDuration(raw.to_string()));
        }
        return Ok(Duration::from_millis(ms));
    } else if let Some(v) = trimmed.strip_suffix('s') {
        (v, 1u64)
    } else if let Some(v) = trimmed.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = trimmed.strip_suffix('h') {
        (v, 3600u64)
    } else if let Some(v) = trimmed.strip_suffix('d') {
        (v, 86400u64)
    } else {
        (trimmed, 1u64)
    };
    let n: u64 = num_str
        .parse()
        .map_err(|_| SpiffeError::InvalidDuration(raw.to_string()))?;
    let secs = n
        .checked_mul(multiplier)
        .filter(|&s| s > 0)
        .ok_or_else(|| SpiffeError::InvalidDuration(raw.to_string()))?;
    Ok(Duration::from_secs(secs))
}

/// Validates a SPIFFE trust domain per the SPIFFE specification.
pub fn validate_trust_domain(td: &str) -> Result<(), SpiffeError> {
    if td.is_empty() || td.len() > 255 {
        return Err(SpiffeError::InvalidTrustDomain(td.to_string()));
    }
    if td.starts_with('.') || td.ends_with('.') {
        return Err(SpiffeError::InvalidTrustDomain(td.to_string()));
    }
    if !td
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(SpiffeError::InvalidTrustDomain(td.to_string()));
    }
    Ok(())
}

fn validate_segment(seg: &str) -> Result<(), SpiffeError> {
    if seg.is_empty() || seg == "." || seg == ".." || seg.len() > 253 {
        return Err(SpiffeError::InvalidPathSegment(seg.to_string()));
    }
    if !seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(SpiffeError::InvalidPathSegment(seg.to_string()));
    }
    Ok(())
}

/// Parsed Kubernetes workload SPIFFE ID:
/// `spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SpiffeId {
    trust_domain: String,
    namespace: String,
    service_account: String,
    uri: String,
}

impl SpiffeId {
    /// Constructs a validated workload SPIFFE ID.
    pub fn for_workload(
        trust_domain: &str,
        namespace: &str,
        service_account: &str,
    ) -> Result<Self, SpiffeError> {
        validate_trust_domain(trust_domain)?;
        validate_segment(namespace)?;
        validate_segment(service_account)?;
        let uri = format!("spiffe://{trust_domain}/ns/{namespace}/sa/{service_account}");
        Ok(Self {
            trust_domain: trust_domain.to_string(),
            namespace: namespace.to_string(),
            service_account: service_account.to_string(),
            uri,
        })
    }

    /// Parses a workload SPIFFE ID URI.
    pub fn parse(uri: &str) -> Result<Self, SpiffeError> {
        let rest = uri
            .strip_prefix("spiffe://")
            .ok_or_else(|| SpiffeError::InvalidSpiffeId(uri.to_string()))?;
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 5 || parts[1] != "ns" || parts[3] != "sa" {
            return Err(SpiffeError::InvalidSpiffeId(uri.to_string()));
        }
        Self::for_workload(parts[0], parts[2], parts[4])
    }

    pub fn uri(&self) -> &str {
        &self.uri
    }

    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn service_account(&self) -> &str {
        &self.service_account
    }
}

impl fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.uri)
    }
}

/// Issued X.509-SVID containing certificate chain PEM and private key PEM.
///
/// The `Debug` implementation intentionally redacts the private key so it
/// cannot be leaked into logs or traces.
#[derive(Clone)]
pub struct X509Svid {
    pub spiffe_id: SpiffeId,
    pub cert_pem: String,
    pub private_key_pem: String,
    pub cert_der: Vec<u8>,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub fingerprint_sha256: String,
}

impl fmt::Debug for X509Svid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X509Svid")
            .field("spiffe_id", &self.spiffe_id)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("private_key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Claims embedded in a SPIFFE JWT-SVID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtSvidClaims {
    pub sub: String,
    pub iss: String,
    pub aud: Vec<String>,
    pub iat: u64,
    pub exp: u64,
}

/// Issued JWT-SVID containing the compact ES256 token and parsed claims.
///
/// The `Debug` implementation intentionally redacts the raw token string so it
/// cannot be leaked into logs or traces.
#[derive(Clone)]
pub struct JwtSvid {
    pub spiffe_id: SpiffeId,
    pub token: String,
    pub claims: JwtSvidClaims,
}

impl fmt::Debug for JwtSvid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtSvid")
            .field("spiffe_id", &self.spiffe_id)
            .field("claims", &self.claims)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Cluster SPIFFE Trust Bundle (PEM root CA + SPIFFE JWKS JSON document).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpiffeTrustBundle {
    pub trust_domain: String,
    pub bundle_pem: String,
    pub jwks: Value,
    pub spiffe_refresh_hint: u64,
}

impl SpiffeTrustBundle {
    /// Serializes the SPIFFE Trust Bundle in standard SPIFFE JSON bundle format
    /// (suitable for `/.well-known/spiffe-bundle` and `/api/v1/spiffe/bundle`).
    pub fn to_spiffe_bundle_json(&self) -> Value {
        let keys = self
            .jwks
            .get("keys")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        json!({
            "trust_domain": self.trust_domain,
            "spiffe_refresh_hint": self.spiffe_refresh_hint,
            "keys": keys,
            "bundle_pem": self.bundle_pem,
        })
    }
}

/// Cumulative Prometheus counters for SPIFFE SVID issuance and rotation.
#[derive(Debug, Default)]
pub struct SpiffeMetrics {
    pub svids_issued_total: AtomicU64,
    pub svids_rotated_total: AtomicU64,
}

impl SpiffeMetrics {
    pub fn record_issued(&self) {
        self.svids_issued_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_rotated(&self) {
        self.svids_rotated_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn issued_count(&self) -> u64 {
        self.svids_issued_total.load(Ordering::Relaxed)
    }

    pub fn rotated_count(&self) -> u64 {
        self.svids_rotated_total.load(Ordering::Relaxed)
    }

    /// Renders Prometheus text exposition format for SPIFFE metrics.
    pub fn render_prometheus(&self) -> String {
        let issued = self.issued_count();
        let rotated = self.rotated_count();
        format!(
            "# HELP tachyk_spiffe_svids_issued_total Total SPIFFE workload SVIDs issued by the built-in CA.
             # TYPE tachyk_spiffe_svids_issued_total counter
             tachyk_spiffe_svids_issued_total {issued}
             # HELP tachyk_spiffe_svids_rotated_total Total projected SPIFFE workload SVID rotations completed.
             # TYPE tachyk_spiffe_svids_rotated_total counter
             tachyk_spiffe_svids_rotated_total {rotated}
"
        )
    }
}

/// Built-in pure-Rust SPIFFE Trust Domain Certificate Authority and JWT-SVID signer.
pub struct SpiffeCa {
    trust_domain: String,
    default_ttl: Duration,
    trust_anchor_pem: String,
    trust_anchor_der: Vec<u8>,
    ca_key_pem: tachyk_wal::secret_memory::SecretString,
    jwt_pkcs8: tachyk_wal::secret_memory::SecretMemory,
    jwt_public_key_bytes: Vec<u8>,
    jwt_kid: String,
    x509_kid: String,
    rng: SystemRandom,
    metrics: Arc<SpiffeMetrics>,
}

impl fmt::Debug for SpiffeCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpiffeCa")
            .field("trust_domain", &self.trust_domain)
            .field("default_ttl", &self.default_ttl)
            .field("jwt_kid", &self.jwt_kid)
            .field("x509_kid", &self.x509_kid)
            .field("ca_key_pem", &"[REDACTED]")
            .finish()
    }
}

impl SpiffeCa {
    /// Generates a new in-memory SPIFFE Trust Domain CA and ES256 JWT-SVID signing key.
    pub fn new(
        trust_domain: impl Into<String>,
        default_ttl: Duration,
    ) -> Result<Self, SpiffeError> {
        let trust_domain = trust_domain.into();
        validate_trust_domain(&trust_domain)?;
        if default_ttl.is_zero() {
            return Err(SpiffeError::InvalidDuration("0s".to_string()));
        }

        let ca_params = build_spiffe_ca_params(&trust_domain)?;
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let trust_anchor_pem = ca_cert.pem();
        let trust_anchor_der = ca_cert.der().to_vec();
        let ca_key_pem = ca_key.serialize_pem();

        let rng = SystemRandom::new();
        let jwt_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|e| SpiffeError::Crypto(format!("failed to generate JWT-SVID key: {e}")))?;
        Self::from_parts(
            trust_domain,
            default_ttl,
            trust_anchor_pem,
            trust_anchor_der,
            ca_key_pem,
            jwt_pkcs8.as_ref(),
            rng,
        )
    }

    /// Loads an existing SPIFFE CA from `dir`, or initializes and persists a new one
    /// with strict `0600` permissions on private key files.
    pub fn load_or_init(
        dir: &Path,
        trust_domain: impl Into<String>,
        default_ttl: Duration,
    ) -> Result<Self, SpiffeError> {
        let trust_domain = trust_domain.into();
        validate_trust_domain(&trust_domain)?;
        if default_ttl.is_zero() {
            return Err(SpiffeError::InvalidDuration("0s".to_string()));
        }

        fs::create_dir_all(dir)?;
        let ca_cert_path = dir.join("spiffe-ca.crt");
        let ca_key_path = dir.join("spiffe-ca.key");
        let jwt_key_path = dir.join("spiffe-jwt.key");

        if ca_cert_path.exists() && ca_key_path.exists() && jwt_key_path.exists() {
            let trust_anchor_pem = fs::read_to_string(&ca_cert_path)?;
            let ca_key_pem = fs::read_to_string(&ca_key_path)?;
            let jwt_key_b64 = fs::read_to_string(&jwt_key_path)?;
            let jwt_pkcs8 = BASE64_STD
                .decode(jwt_key_b64.trim())
                .map_err(|e| SpiffeError::Crypto(format!("invalid persisted JWT key: {e}")))?;
            let trust_anchor_der = CertificateDer::from_pem_slice(trust_anchor_pem.as_bytes())
                .map_err(|e| SpiffeError::Crypto(format!("invalid persisted CA cert: {e}")))?
                .to_vec();
            return Self::from_parts(
                trust_domain,
                default_ttl,
                trust_anchor_pem,
                trust_anchor_der,
                ca_key_pem,
                &jwt_pkcs8,
                SystemRandom::new(),
            );
        }

        let ca_params = build_spiffe_ca_params(&trust_domain)?;
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let trust_anchor_pem = ca_cert.pem();
        let trust_anchor_der = ca_cert.der().to_vec();
        let ca_key_pem = ca_key.serialize_pem();

        let rng = SystemRandom::new();
        let jwt_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|e| SpiffeError::Crypto(format!("failed to generate JWT-SVID key: {e}")))?;

        write_file_with_mode(&ca_cert_path, trust_anchor_pem.as_bytes(), 0o644)?;
        write_file_with_mode(&ca_key_path, ca_key_pem.as_bytes(), 0o600)?;
        write_file_with_mode(
            &jwt_key_path,
            BASE64_STD.encode(jwt_pkcs8.as_ref()).as_bytes(),
            0o600,
        )?;

        Self::from_parts(
            trust_domain,
            default_ttl,
            trust_anchor_pem,
            trust_anchor_der,
            ca_key_pem,
            jwt_pkcs8.as_ref(),
            rng,
        )
    }

    fn from_parts(
        trust_domain: String,
        default_ttl: Duration,
        trust_anchor_pem: String,
        trust_anchor_der: Vec<u8>,
        ca_key_pem: String,
        jwt_pkcs8: &[u8],
        rng: SystemRandom,
    ) -> Result<Self, SpiffeError> {
        let jwt_key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, jwt_pkcs8)
            .map_err(|e| SpiffeError::Crypto(format!("invalid JWT-SVID PKCS#8 key: {e}")))?;
        let jwt_public_key_bytes = jwt_key_pair.public_key().as_ref().to_vec();
        drop(jwt_key_pair);
        let jwt_pkcs8 = tachyk_wal::secret_memory::SecretMemory::from_slice(jwt_pkcs8);
        let jwt_kid = URL_SAFE_NO_PAD.encode(digest(&SHA256, &jwt_public_key_bytes).as_ref());
        let x509_kid = URL_SAFE_NO_PAD.encode(digest(&SHA256, &trust_anchor_der).as_ref());

        Ok(Self {
            trust_domain,
            default_ttl,
            trust_anchor_pem,
            trust_anchor_der,
            ca_key_pem: tachyk_wal::secret_memory::SecretString::from(ca_key_pem),
            jwt_pkcs8,
            jwt_public_key_bytes,
            jwt_kid,
            x509_kid,
            rng,
            metrics: Arc::new(SpiffeMetrics::default()),
        })
    }

    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    pub fn default_ttl(&self) -> Duration {
        self.default_ttl
    }

    pub fn metrics(&self) -> &Arc<SpiffeMetrics> {
        &self.metrics
    }

    pub fn render_prometheus_metrics(&self) -> String {
        self.metrics.render_prometheus()
    }

    /// Returns the cluster SPIFFE trust bundle (root CA PEM + SPIFFE JWKS JSON).
    pub fn trust_bundle(&self) -> SpiffeTrustBundle {
        let (x_b64, y_b64) =
            if self.jwt_public_key_bytes.len() == 65 && self.jwt_public_key_bytes[0] == 0x04 {
                (
                    URL_SAFE_NO_PAD.encode(&self.jwt_public_key_bytes[1..33]),
                    URL_SAFE_NO_PAD.encode(&self.jwt_public_key_bytes[33..65]),
                )
            } else {
                (String::new(), String::new())
            };

        let x5c_b64 = BASE64_STD.encode(&self.trust_anchor_der);
        let refresh_hint = (self.default_ttl.as_secs() / 2).max(60);

        let jwks = json!({
            "keys": [
                {
                    "kty": "EC",
                    "crv": "P-256",
                    "alg": "ES256",
                    "use": "jwt-svid",
                    "kid": self.jwt_kid,
                    "x": x_b64,
                    "y": y_b64,
                },
                {
                    "kty": "EC",
                    "crv": "P-256",
                    "use": "x509-svid",
                    "kid": self.x509_kid,
                    "x5c": [x5c_b64],
                }
            ]
        });

        SpiffeTrustBundle {
            trust_domain: self.trust_domain.clone(),
            bundle_pem: self.trust_anchor_pem.clone(),
            jwks,
            spiffe_refresh_hint: refresh_hint,
        }
    }

    /// Issues a short-lived ECDSA P-256 X.509-SVID with URI SAN
    /// `spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>`.
    pub fn issue_x509_svid(
        &self,
        namespace: &str,
        service_account: &str,
        ttl_override: Option<Duration>,
    ) -> Result<X509Svid, SpiffeError> {
        let spiffe_id = SpiffeId::for_workload(&self.trust_domain, namespace, service_account)?;
        let ttl = ttl_override.unwrap_or(self.default_ttl);
        if ttl.is_zero() {
            return Err(SpiffeError::InvalidDuration("0s".to_string()));
        }

        let now = SystemTime::now();
        let not_before = now.checked_sub(Duration::from_secs(5)).unwrap_or(now);
        let expires_at = now + ttl;

        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.is_ca = IsCa::NoCa;
        params.subject_alt_names = vec![SanType::URI(spiffe_id.uri().try_into()?)];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.not_before = not_before.into();
        params.not_after = expires_at.into();

        let ca_params = build_spiffe_ca_params(&self.trust_domain)?;
        let ca_key = KeyPair::from_pem(&self.ca_key_pem)?;
        let issuer = Issuer::from_params(&ca_params, &ca_key);
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let leaf_cert = params.signed_by(&leaf_key, &issuer)?;

        let cert_der = leaf_cert.der().to_vec();
        let fp = hex_encode(digest(&SHA256, &cert_der).as_ref());

        self.metrics.record_issued();

        Ok(X509Svid {
            spiffe_id,
            cert_pem: leaf_cert.pem(),
            private_key_pem: leaf_key.serialize_pem(),
            cert_der,
            issued_at: now,
            expires_at,
            fingerprint_sha256: fp,
        })
    }

    /// Issues a short-lived ES256-signed SPIFFE JWT-SVID with `sub`, `aud`, `exp`, `iat`, `iss`.
    pub fn issue_jwt_svid(
        &self,
        namespace: &str,
        service_account: &str,
        audiences: &[String],
        ttl_override: Option<Duration>,
    ) -> Result<JwtSvid, SpiffeError> {
        let spiffe_id = SpiffeId::for_workload(&self.trust_domain, namespace, service_account)?;
        let ttl = ttl_override.unwrap_or(self.default_ttl);
        if ttl.is_zero() {
            return Err(SpiffeError::InvalidDuration("0s".to_string()));
        }

        let iat = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let exp = iat.saturating_add(ttl.as_secs().max(1));
        let aud = if audiences.is_empty() {
            vec![format!("spiffe://{}", self.trust_domain)]
        } else {
            audiences.to_vec()
        };

        let claims = JwtSvidClaims {
            sub: spiffe_id.uri().to_string(),
            iss: format!("spiffe://{}", self.trust_domain),
            aud,
            iat,
            exp,
        };

        let header = json!({
            "alg": "ES256",
            "kid": self.jwt_kid,
            "typ": "JWT",
        });

        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims)?);
        let signing_input = format!("{header_b64}.{payload_b64}");
        let jwt_key_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, self.jwt_pkcs8.as_slice())
                .map_err(|e| SpiffeError::Crypto(format!("invalid JWT-SVID PKCS#8 key: {e}")))?;
        let sig = jwt_key_pair
            .sign(&self.rng, signing_input.as_bytes())
            .map_err(|e| SpiffeError::Crypto(format!("JWT-SVID signing failed: {e}")))?;
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        let token = format!("{signing_input}.{sig_b64}");

        Ok(JwtSvid {
            spiffe_id,
            token,
            claims,
        })
    }
}

/// Verifies a compact ES256 SPIFFE JWT-SVID against a `SpiffeTrustBundle`'s JWKS.
pub fn verify_jwt_svid_against_bundle(
    token: &str,
    bundle: &SpiffeTrustBundle,
    expected_audience: &str,
) -> Result<JwtSvidClaims, SpiffeError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(SpiffeError::JwtVerification(
            "JWT-SVID must contain 3 dot-separated segments".to_string(),
        ));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|e| SpiffeError::JwtVerification(format!("invalid header base64: {e}")))?;
    let header: Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| SpiffeError::JwtVerification(format!("invalid header JSON: {e}")))?;

    if header.get("alg").and_then(Value::as_str) != Some("ES256") {
        return Err(SpiffeError::JwtVerification(
            "unsupported JWT-SVID algorithm (expected ES256)".to_string(),
        ));
    }
    let kid = header.get("kid").and_then(Value::as_str).ok_or_else(|| {
        SpiffeError::JwtVerification("missing kid in JWT-SVID header".to_string())
    })?;

    let keys = bundle
        .jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            SpiffeError::JwtVerification("trust bundle missing JWKS keys".to_string())
        })?;

    let jwk = keys
        .iter()
        .find(|k| {
            k.get("kid").and_then(Value::as_str) == Some(kid)
                && k.get("kty").and_then(Value::as_str) == Some("EC")
                && k.get("crv").and_then(Value::as_str) == Some("P-256")
                && matches!(
                    k.get("use").and_then(Value::as_str),
                    Some("jwt-svid" | "sig") | None
                )
        })
        .ok_or_else(|| {
            SpiffeError::JwtVerification(format!("no matching P-256 JWK found for kid '{kid}'"))
        })?;

    let x_b64 = jwk
        .get("x")
        .and_then(Value::as_str)
        .ok_or_else(|| SpiffeError::JwtVerification("JWK missing x coordinate".to_string()))?;
    let y_b64 = jwk
        .get("y")
        .and_then(Value::as_str)
        .ok_or_else(|| SpiffeError::JwtVerification("JWK missing y coordinate".to_string()))?;

    let x = URL_SAFE_NO_PAD
        .decode(x_b64)
        .map_err(|e| SpiffeError::JwtVerification(format!("invalid JWK x: {e}")))?;
    let y = URL_SAFE_NO_PAD
        .decode(y_b64)
        .map_err(|e| SpiffeError::JwtVerification(format!("invalid JWK y: {e}")))?;
    if x.len() != 32 || y.len() != 32 {
        return Err(SpiffeError::JwtVerification(
            "invalid P-256 coordinate length in JWK".to_string(),
        ));
    }

    let mut sec1_pub = Vec::with_capacity(65);
    sec1_pub.push(0x04);
    sec1_pub.extend_from_slice(&x);
    sec1_pub.extend_from_slice(&y);

    let sig = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| SpiffeError::JwtVerification(format!("invalid signature base64: {e}")))?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &sec1_pub)
        .verify(signing_input.as_bytes(), &sig)
        .map_err(|_| SpiffeError::JwtVerification("ECDSA P-256 signature invalid".to_string()))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| SpiffeError::JwtVerification(format!("invalid payload base64: {e}")))?;
    let claims: JwtSvidClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| SpiffeError::JwtVerification(format!("invalid claims JSON: {e}")))?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if claims.exp <= now {
        return Err(SpiffeError::JwtVerification(
            "JWT-SVID is expired".to_string(),
        ));
    }
    if !claims.aud.iter().any(|a| a == expected_audience) {
        return Err(SpiffeError::JwtVerification(format!(
            "JWT-SVID audience does not contain '{expected_audience}'"
        )));
    }
    let expected_iss = format!("spiffe://{}", bundle.trust_domain);
    if claims.iss != expected_iss {
        return Err(SpiffeError::JwtVerification(format!(
            "JWT-SVID issuer '{}' does not match trust domain '{expected_iss}'",
            claims.iss
        )));
    }
    let sub_id = SpiffeId::parse(&claims.sub)?;
    if sub_id.trust_domain() != bundle.trust_domain {
        return Err(SpiffeError::JwtVerification(format!(
            "JWT-SVID subject trust domain '{}' does not match '{}'",
            sub_id.trust_domain(),
            bundle.trust_domain
        )));
    }

    Ok(claims)
}

/// Extracts the SPIFFE workload ID from the X.509 v3 SubjectAltName URI extension in DER bytes.
pub fn extract_spiffe_id_from_der(cert_der: &[u8]) -> Option<SpiffeId> {
    let (_, cert_body) = read_der_tlv(cert_der, 0x30)?;
    let (_, tbs_body) = read_der_tlv(cert_body, 0x30)?;
    let mut rest = tbs_body;

    // Optional version [0] EXPLICIT
    if rest.first() == Some(&0xA0) {
        let (next, _) = read_der_tlv(rest, 0xA0)?;
        rest = next;
    }
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo (6 elements)
    for _ in 0..6 {
        let (next, _, _) = read_der_any(rest)?;
        rest = next;
    }
    // Optional issuerUniqueID [1], subjectUniqueID [2]
    while let Some(&tag) = rest.first() {
        if tag == 0x81 || tag == 0x82 || tag == 0xA1 || tag == 0xA2 {
            let (next, _, _) = read_der_any(rest)?;
            rest = next;
        } else {
            break;
        }
    }
    // Extensions [3] EXPLICIT -> SEQUENCE OF Extension
    let (_, ext_wrapper) = read_der_tlv(rest, 0xA3)?;
    let (_, mut exts) = read_der_tlv(ext_wrapper, 0x30)?;

    // OID 2.5.29.17 (id-ce-subjectAltName) = 0x55 0x1D 0x11
    const SAN_OID: &[u8] = &[0x55, 0x1D, 0x11];

    while !exts.is_empty() {
        let (next_exts, ext_body) = read_der_tlv(exts, 0x30)?;
        exts = next_exts;

        let (after_oid, oid_bytes) = read_der_tlv(ext_body, 0x06)?;
        if oid_bytes != SAN_OID {
            continue;
        }
        // Optional critical BOOLEAN (0x01)
        let after_crit = if after_oid.first() == Some(&0x01) {
            let (n, _) = read_der_tlv(after_oid, 0x01)?;
            n
        } else {
            after_oid
        };
        // extnValue OCTET STRING (0x04)
        let (_, san_octets) = read_der_tlv(after_crit, 0x04)?;
        let (_, mut names) = read_der_tlv(san_octets, 0x30)?;
        while !names.is_empty() {
            let (next_names, tag, val) = read_der_any(names)?;
            names = next_names;
            // GeneralName uniformResourceIdentifier [6] IMPLICIT IA5String -> tag 0x86
            if tag == 0x86
                && let Ok(uri) = std::str::from_utf8(val)
                && let Ok(spiffe_id) = SpiffeId::parse(uri)
            {
                return Some(spiffe_id);
            }
        }
    }
    None
}

/// Extracts and validates the peer's SPIFFE ID from a verified TLS certificate chain.
pub fn verify_peer_spiffe_id(
    peer_certs: &[CertificateDer<'_>],
    expected_trust_domain: &str,
) -> Result<SpiffeId, SpiffeError> {
    let leaf = peer_certs
        .first()
        .ok_or_else(|| SpiffeError::InvalidSpiffeId("peer presented no certificate".to_string()))?;
    let id = extract_spiffe_id_from_der(leaf.as_ref()).ok_or_else(|| {
        SpiffeError::InvalidSpiffeId("peer certificate missing SPIFFE URI SAN".to_string())
    })?;
    if id.trust_domain() != expected_trust_domain {
        return Err(SpiffeError::InvalidTrustDomain(
            id.trust_domain().to_string(),
        ));
    }
    Ok(id)
}

#[derive(Debug)]
struct SpiffeClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    expected_trust_domain: String,
    expected_peer_id: Option<SpiffeId>,
}

impl ClientCertVerifier for SpiffeClientCertVerifier {
    fn root_hint_subjects(&self) -> &[RustlsDn] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, RustlsError> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let peer_id = extract_spiffe_id_from_der(end_entity.as_ref()).ok_or(
            RustlsError::InvalidCertificate(CertificateError::NotValidForName),
        )?;
        if peer_id.trust_domain() != self.expected_trust_domain {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        }
        if let Some(expected) = &self.expected_peer_id
            && &peer_id != expected
        {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug)]
struct SpiffeServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    expected_trust_domain: String,
    expected_peer_id: Option<SpiffeId>,
}

impl ServerCertVerifier for SpiffeServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // WebPkiServerVerifier validates the full trust-anchor chain, cryptographic
        // signatures, validity window, and ServerAuth EKU before checking the DNS SAN.
        // SPIFFE X.509-SVIDs carry a URI SAN instead of a DNS SAN, so NotValidForName
        // is expected from the DNS check and replaced by SPIFFE URI SAN validation below.
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(_)
            | Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
            )) => {}
            Err(other) => return Err(other),
        }

        let peer_id = extract_spiffe_id_from_der(end_entity.as_ref()).ok_or(
            RustlsError::InvalidCertificate(CertificateError::NotValidForName),
        )?;
        if peer_id.trust_domain() != self.expected_trust_domain {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        }
        if let Some(expected) = &self.expected_peer_id
            && &peer_id != expected
        {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Builds a TLS 1.3 mutual-TLS `ServerConfig` authenticating client pods via SPIFFE X.509-SVIDs.
pub fn build_spiffe_mtls_server_config(
    cert_pem: &str,
    key_pem: &str,
    bundle_pem: &str,
    expected_trust_domain: &str,
    expected_peer_id: Option<SpiffeId>,
) -> Result<Arc<ServerConfig>, SpiffeError> {
    validate_trust_domain(expected_trust_domain)?;
    let roots = load_root_store(bundle_pem)?;
    let (certs, key) = load_cert_and_key(cert_pem, key_pem)?;

    let provider = crate::fips::active_crypto_provider();
    let webpki_client =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|e| SecurityError::Verifier(e.to_string()))?;
    let verifier = Arc::new(SpiffeClientCertVerifier {
        inner: webpki_client,
        expected_trust_domain: expected_trust_domain.to_string(),
        expected_peer_id,
    });

    let cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            crate::secret_signing::certified_key(&provider, certs, key)?,
        )));
    Ok(Arc::new(cfg))
}

/// Builds a TLS 1.3 mutual-TLS `ClientConfig` authenticating the server pod via SPIFFE X.509-SVID.
pub fn build_spiffe_mtls_client_config(
    cert_pem: &str,
    key_pem: &str,
    bundle_pem: &str,
    expected_trust_domain: &str,
    expected_peer_id: Option<SpiffeId>,
) -> Result<Arc<ClientConfig>, SpiffeError> {
    validate_trust_domain(expected_trust_domain)?;
    let roots = load_root_store(bundle_pem)?;
    let (certs, key) = load_cert_and_key(cert_pem, key_pem)?;

    let provider = crate::fips::active_crypto_provider();
    let webpki_server =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|e| SecurityError::Verifier(e.to_string()))?;
    let verifier = Arc::new(SpiffeServerCertVerifier {
        inner: webpki_server,
        expected_trust_domain: expected_trust_domain.to_string(),
        expected_peer_id,
    });

    let cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
            crate::secret_signing::certified_key(&provider, certs, key)?,
        )));
    Ok(Arc::new(cfg))
}

/// Active projected SPIFFE SVID mount on disk (`svid.crt`, `svid.key`, `bundle.crt`, `svid.jwt`).
#[derive(Debug, Clone)]
pub struct ProjectedSvidMount {
    pub mount_dir: PathBuf,
    pub spiffe_id: SpiffeId,
    pub namespace: String,
    pub service_account: String,
    pub ttl: Duration,
    pub generation: u64,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
    pub rotate_at: SystemTime,
}

impl ProjectedSvidMount {
    /// Returns true when the projected SVID has reached its pre-half-TTL rotation window.
    pub fn is_rotation_due(&self, now: SystemTime) -> bool {
        now >= self.rotate_at
    }
}

/// Manages projected SPIFFE SVID mounts on disk with strict `0600` key permissions
/// and atomic symlink/rename rotation before half-TTL expiry.
pub struct SpiffeMountManager {
    ca: Arc<SpiffeCa>,
    mounts: RwLock<BTreeMap<PathBuf, ProjectedSvidMount>>,
}

impl SpiffeMountManager {
    pub fn new(ca: Arc<SpiffeCa>) -> Self {
        Self {
            ca,
            mounts: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn ca(&self) -> &Arc<SpiffeCa> {
        &self.ca
    }

    /// Projects `svid.crt`, `svid.key` (0600), `bundle.crt`, and `svid.jwt` (0600)
    /// into `mount_dir` using atomic generation directory + `..data` symlink swap.
    pub fn project_pod_svid(
        &self,
        mount_dir: &Path,
        namespace: &str,
        service_account: &str,
        ttl_override: Option<Duration>,
    ) -> Result<ProjectedSvidMount, SpiffeError> {
        let ttl = ttl_override.unwrap_or_else(|| self.ca.default_ttl());
        let x509 = self
            .ca
            .issue_x509_svid(namespace, service_account, Some(ttl))?;
        let jwt = self
            .ca
            .issue_jwt_svid(namespace, service_account, &[], Some(ttl))?;
        let bundle = self.ca.trust_bundle();

        let generation = 1u64;
        write_atomic_svid_generation(
            mount_dir,
            generation,
            &x509.cert_pem,
            &x509.private_key_pem,
            &bundle.bundle_pem,
            &jwt.token,
        )?;

        // Rotate strictly before half-TTL expiry (45% of TTL).
        let rotate_after = ttl.mul_f64(0.45);
        let entry = ProjectedSvidMount {
            mount_dir: mount_dir.to_path_buf(),
            spiffe_id: x509.spiffe_id,
            namespace: namespace.to_string(),
            service_account: service_account.to_string(),
            ttl,
            generation,
            issued_at: x509.issued_at,
            expires_at: x509.expires_at,
            rotate_at: x509.issued_at + rotate_after,
        };
        self.mounts
            .write()
            .insert(mount_dir.to_path_buf(), entry.clone());
        Ok(entry)
    }

    /// Rotates every tracked mount whose SVID has reached its pre-half-TTL rotation window.
    /// Returns the number of mounts rotated.
    pub fn rotate_due_mounts(&self) -> Result<usize, SpiffeError> {
        let now = SystemTime::now();
        let due_dirs: Vec<PathBuf> = self
            .mounts
            .read()
            .values()
            .filter(|m| m.is_rotation_due(now))
            .map(|m| m.mount_dir.clone())
            .collect();

        let mut rotated = 0usize;
        for dir in due_dirs {
            self.rotate_mount(&dir)?;
            rotated += 1;
        }
        Ok(rotated)
    }

    /// Forces an atomic SVID rotation for a specific tracked mount directory.
    pub fn rotate_mount(&self, mount_dir: &Path) -> Result<ProjectedSvidMount, SpiffeError> {
        let current = self.mounts.read().get(mount_dir).cloned().ok_or_else(|| {
            SpiffeError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "no projected SPIFFE mount registered at {}",
                    mount_dir.display()
                ),
            ))
        })?;

        let x509 = self.ca.issue_x509_svid(
            &current.namespace,
            &current.service_account,
            Some(current.ttl),
        )?;
        let jwt = self.ca.issue_jwt_svid(
            &current.namespace,
            &current.service_account,
            &[],
            Some(current.ttl),
        )?;
        let bundle = self.ca.trust_bundle();

        let next_gen = current.generation.saturating_add(1);
        write_atomic_svid_generation(
            mount_dir,
            next_gen,
            &x509.cert_pem,
            &x509.private_key_pem,
            &bundle.bundle_pem,
            &jwt.token,
        )?;
        let prev_gen_dir = mount_dir.join(format!("..svid-gen-{}", current.generation));
        let _ = fs::remove_dir_all(prev_gen_dir);

        self.ca.metrics().record_rotated();

        let rotate_after = current.ttl.mul_f64(0.45);
        let updated = ProjectedSvidMount {
            mount_dir: current.mount_dir,
            spiffe_id: x509.spiffe_id,
            namespace: current.namespace,
            service_account: current.service_account,
            ttl: current.ttl,
            generation: next_gen,
            issued_at: x509.issued_at,
            expires_at: x509.expires_at,
            rotate_at: x509.issued_at + rotate_after,
        };
        self.mounts
            .write()
            .insert(mount_dir.to_path_buf(), updated.clone());
        Ok(updated)
    }

    /// Unregisters a projected SVID mount (e.g. when a pod terminates).
    pub fn remove_pod_svid(&self, mount_dir: &Path) -> Option<ProjectedSvidMount> {
        self.mounts.write().remove(mount_dir)
    }

    /// Returns a snapshot of all tracked projected SVID mounts.
    pub fn list_mounts(&self) -> Vec<ProjectedSvidMount> {
        self.mounts.read().values().cloned().collect()
    }
}

fn write_atomic_svid_generation(
    mount_dir: &Path,
    generation: u64,
    cert_pem: &str,
    key_pem: &str,
    bundle_pem: &str,
    jwt_token: &str,
) -> Result<(), SpiffeError> {
    fs::create_dir_all(mount_dir)?;
    let gen_name = format!("..svid-gen-{generation}");
    let gen_dir = mount_dir.join(&gen_name);
    if gen_dir.exists() {
        fs::remove_dir_all(&gen_dir)?;
    }
    fs::create_dir_all(&gen_dir)?;

    write_file_with_mode(&gen_dir.join("svid.crt"), cert_pem.as_bytes(), 0o644)?;
    write_file_with_mode(&gen_dir.join("svid.key"), key_pem.as_bytes(), 0o600)?;
    write_file_with_mode(&gen_dir.join("bundle.crt"), bundle_pem.as_bytes(), 0o644)?;
    write_file_with_mode(&gen_dir.join("svid.jwt"), jwt_token.as_bytes(), 0o600)?;

    // Atomically swap ..data -> ..svid-gen-<generation> via symlink + rename.
    let tmp_link = mount_dir.join(format!("..data_tmp_{generation}"));
    let data_link = mount_dir.join("..data");
    if tmp_link.symlink_metadata().is_ok() {
        let _ = fs::remove_file(&tmp_link);
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&gen_name, &tmp_link)?;
        fs::rename(&tmp_link, &data_link)?;

        for fname in ["svid.crt", "svid.key", "bundle.crt", "svid.jwt"] {
            let link_path = mount_dir.join(fname);
            let target = PathBuf::from("..data").join(fname);
            let needs_link = match fs::read_link(&link_path) {
                Ok(existing) => existing != target,
                Err(_) => true,
            };
            if needs_link {
                let tmp_file_link = mount_dir.join(format!(".{fname}.tmp.{generation}"));
                if tmp_file_link.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&tmp_file_link);
                }
                std::os::unix::fs::symlink(&target, &tmp_file_link)?;
                fs::rename(&tmp_file_link, &link_path)?;
            }
        }
    }
    #[cfg(not(unix))]
    {
        for (fname, content, mode) in [
            ("svid.crt", cert_pem.as_bytes(), 0o644),
            ("svid.key", key_pem.as_bytes(), 0o600),
            ("bundle.crt", bundle_pem.as_bytes(), 0o644),
            ("svid.jwt", jwt_token.as_bytes(), 0o600),
        ] {
            let tmp = mount_dir.join(format!(".{fname}.tmp.{generation}"));
            write_file_with_mode(&tmp, content, mode)?;
            fs::rename(&tmp, mount_dir.join(fname))?;
        }
    }

    Ok(())
}

fn write_file_with_mode(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    }
}

fn build_spiffe_ca_params(trust_domain: &str) -> Result<CertificateParams, SpiffeError> {
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("tachyk-spiffe-ca ({trust_domain})"),
    );
    dn.push(DnType::OrganizationName, trust_domain);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.subject_alt_names = vec![SanType::URI(format!("spiffe://{trust_domain}").try_into()?)];
    Ok(params)
}

fn load_root_store(bundle_pem: &str) -> Result<RootCertStore, SpiffeError> {
    let certs = CertificateDer::pem_slice_iter(bundle_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SecurityError::Pem(e.to_string()))?;
    if certs.is_empty() {
        return Err(SecurityError::MissingCert.into());
    }
    let mut roots = RootCertStore::empty();
    for c in certs {
        roots.add(c)?;
    }
    Ok(roots)
}

fn load_cert_and_key(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), SpiffeError> {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| SecurityError::Pem(e.to_string()))?;
    if certs.is_empty() {
        return Err(SecurityError::MissingCert.into());
    }
    let key = match PrivateKeyDer::from_pem_slice(key_pem.as_bytes()) {
        Ok(k) => k,
        Err(rustls::pki_types::pem::Error::NoItemsFound) => {
            return Err(SecurityError::MissingKey.into());
        }
        Err(e) => return Err(SecurityError::Pem(e.to_string()).into()),
    };
    Ok((certs, key))
}

fn read_der_any(input: &[u8]) -> Option<(&[u8], u8, &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (header_len, value_len) = if len_byte & 0x80 == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_bytes, len)
    };
    let end = header_len.checked_add(value_len)?;
    if end > input.len() {
        return None;
    }
    Some((&input[end..], tag, &input[header_len..end]))
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (rest, tag, val) = read_der_any(input)?;
    if tag != expected_tag {
        return None;
    }
    Some((rest, val))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spiffe_id_parse_and_validate() {
        let id = SpiffeId::for_workload("cluster.local", "payments", "checkout-api").unwrap();
        assert_eq!(
            id.uri(),
            "spiffe://cluster.local/ns/payments/sa/checkout-api"
        );
        assert_eq!(SpiffeId::parse(id.uri()).unwrap(), id);

        assert!(SpiffeId::for_workload("UPPER.local", "default", "web").is_err());
        assert!(SpiffeId::for_workload("cluster.local", "../bad", "web").is_err());
        assert!(SpiffeId::parse("https://cluster.local/ns/default/sa/web").is_err());
    }

    #[test]
    fn parse_spiffe_duration_units() {
        assert_eq!(
            parse_spiffe_duration("30s").unwrap(),
            Duration::from_secs(30)
        );
        assert_eq!(
            parse_spiffe_duration("15m").unwrap(),
            Duration::from_secs(900)
        );
        assert_eq!(
            parse_spiffe_duration("1h").unwrap(),
            Duration::from_secs(3600)
        );
        assert_eq!(
            parse_spiffe_duration("2d").unwrap(),
            Duration::from_secs(172_800)
        );
        assert!(parse_spiffe_duration("0s").is_err());
        assert!(parse_spiffe_duration("abc").is_err());
    }
}
