//! Pure-Rust RFC 8555 ACME v2 client, challenge manager, and cluster-replicated SNI certificate store.
//!
//! Features:
//! - ECDSA P-256 account and leaf key generation via `aws-lc-rs` and `rcgen`.
//! - RFC 7515 / RFC 8555 ES256 JWS flattened JSON signing with automatic `Replay-Nonce` management
//!   and `badNonce` retry.
//! - `HTTP-01` challenge responder (wired into the built-in Gateway HTTP listener at
//!   `/.well-known/acme-challenge/<token>`), `TLS-ALPN-01` (`acme-tls/1` ALPN certificate with
//!   critical `id-pe-acmeIdentifier` extension), and pluggable `DNS-01` provider trait.
//! - Cluster-replicated certificate and account storage in `tachyk_store::Store` with optional
//!   AES-256-GCM envelope encryption and distributed renewal lease locking so HA replicas share
//!   certificates without hitting ACME rate limits.
//! - Zero-downtime hot-swapping `SniCertResolver` implementing `rustls::server::ResolvesServerCert`,
//!   also loading Kubernetes TLS `Secret`s referenced by `Gateway` listeners.

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use parking_lot::RwLock;
use rcgen::{CertificateParams, CustomExtension, KeyPair as RcgenKeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tachyk_store::Store;
use thiserror::Error;

/// Let's Encrypt production ACME v2 directory URL.
pub const LETS_ENCRYPT_PRODUCTION_DIRECTORY: &str =
    "https://acme-v02.api.letsencrypt.org/directory";
/// Let's Encrypt staging ACME v2 directory URL.
pub const LETS_ENCRYPT_STAGING_DIRECTORY: &str =
    "https://acme-staging-v02.api.letsencrypt.org/directory";

/// Store prefix for cluster-replicated ACME certificates.
pub const ACME_CERTS_PREFIX: &[u8] = b"tachyk/acme/certs/";
/// Store prefix for cluster-replicated ACME accounts.
pub const ACME_ACCOUNTS_PREFIX: &[u8] = b"tachyk/acme/accounts/";
/// Store prefix for distributed HA ACME issuance/renewal leases.
pub const ACME_LEASES_PREFIX: &[u8] = b"tachyk/acme/leases/";
/// Store prefix for Kubernetes v1 Secrets (for `Gateway` `certificateRefs`).
pub const K8S_SECRETS_PREFIX: &[u8] = b"k8s/v1/secrets/";

/// ALPN protocol identifier for RFC 8737 `TLS-ALPN-01` validation.
pub const ACME_TLS_ALPN_PROTOCOL: &[u8] = b"acme-tls/1";

/// Default renewal lead time before certificate expiration (30 days).
pub const DEFAULT_RENEW_BEFORE_SECS: u64 = 30 * 24 * 3600;
/// Default distributed issuance lease duration (120 seconds).
pub const DEFAULT_LEASE_TTL_SECS: u64 = 120;

#[derive(Debug, Error)]
pub enum AcmeError {
    #[error("http transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("certificate error: {0}")]
    Cert(String),
    #[error("store error: {0}")]
    Store(String),
    #[error("acme server error ({status}): {detail}")]
    Server { status: u16, detail: String },
    #[error("missing acme response header: {0}")]
    MissingHeader(&'static str),
    #[error("unsupported or missing challenge: {0}")]
    Challenge(String),
    #[error("acme order timed out before becoming valid")]
    Timeout,
}

/// Supported ACME v2 challenge types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AcmeChallengeType {
    Http01,
    TlsAlpn01,
    Dns01,
}

/// Pluggable DNS-01 provider hook for TXT record provisioning (`_acme-challenge.<domain>`).
pub trait Dns01Provider: Send + Sync + std::fmt::Debug {
    fn present<'a>(
        &'a self,
        domain: &'a str,
        txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), AcmeError>> + Send + 'a>>;

    fn cleanup<'a>(
        &'a self,
        domain: &'a str,
        txt_value: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), AcmeError>> + Send + 'a>>;
}

/// Configuration for the pure-Rust ACME v2 client and background renewal manager.
#[derive(Debug, Clone)]
pub struct AcmeConfig {
    pub directory_url: String,
    pub email: Option<String>,
    pub challenge_type: AcmeChallengeType,
    pub renew_before_secs: u64,
    pub poll_interval: Duration,
    pub max_poll_attempts: usize,
    /// Optional 32-byte AES-256-GCM key for encrypting ACME private keys in `tachyk-store`.
    pub encryption_key: Option<[u8; 32]>,
    /// Optional custom PEM CA bundle for connecting to private / test ACME directories.
    pub custom_ca_pem: Option<String>,
    /// Unique identifier for this node when acquiring HA renewal leases.
    pub node_id: String,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            directory_url: LETS_ENCRYPT_PRODUCTION_DIRECTORY.to_string(),
            email: None,
            challenge_type: AcmeChallengeType::Http01,
            renew_before_secs: DEFAULT_RENEW_BEFORE_SECS,
            poll_interval: Duration::from_millis(250),
            max_poll_attempts: 40,
            encryption_key: None,
            custom_ca_pem: None,
            node_id: "node-0".to_string(),
        }
    }
}

/// Cluster-replicated certificate record persisted in `tachyk-store`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCertificate {
    pub domains: Vec<String>,
    pub cert_pem: String,
    pub key_pem: String,
    pub issued_at_unix: u64,
    pub not_after_unix: u64,
    pub issuer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredAccount {
    kid: String,
    pkcs8_b64: String,
    directory_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EncryptedEnvelope {
    enc: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RenewalLease {
    holder: String,
    expires_at_unix: u64,
}

/// In-memory store for active `HTTP-01` tokens and `TLS-ALPN-01` challenge certificates.
#[derive(Debug, Default)]
pub struct ChallengeStore {
    http01: RwLock<HashMap<String, String>>,
    tls_alpn01: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl ChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_http01(&self, token: impl Into<String>, key_auth: impl Into<String>) {
        self.http01.write().insert(token.into(), key_auth.into());
    }

    pub fn get_http01(&self, token: &str) -> Option<String> {
        self.http01.read().get(token).cloned()
    }

    pub fn remove_http01(&self, token: &str) {
        self.http01.write().remove(token);
    }

    pub fn set_tls_alpn01(&self, domain: impl Into<String>, cert: Arc<CertifiedKey>) {
        self.tls_alpn01
            .write()
            .insert(domain.into().to_ascii_lowercase(), cert);
    }

    pub fn get_tls_alpn01(&self, domain: &str) -> Option<Arc<CertifiedKey>> {
        self.tls_alpn01
            .read()
            .get(&domain.to_ascii_lowercase())
            .cloned()
    }

    pub fn remove_tls_alpn01(&self, domain: &str) {
        self.tls_alpn01.write().remove(&domain.to_ascii_lowercase());
    }
}

/// Hot-reloadable SNI certificate resolver supporting exact/wildcard domains,
/// `TLS-ALPN-01` challenge certificates (`acme-tls/1`), and Kubernetes TLS Secrets.
#[derive(Debug)]
pub struct SniCertResolver {
    certs: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    expiries: RwLock<HashMap<String, u64>>,
    fallback: RwLock<Option<Arc<CertifiedKey>>>,
    challenges: Arc<ChallengeStore>,
}

impl SniCertResolver {
    pub fn new(challenges: Arc<ChallengeStore>) -> Self {
        Self {
            certs: RwLock::new(HashMap::new()),
            expiries: RwLock::new(HashMap::new()),
            fallback: RwLock::new(None),
            challenges,
        }
    }

    pub fn challenges(&self) -> Arc<ChallengeStore> {
        Arc::clone(&self.challenges)
    }

    /// Installs or hot-replaces the TLS certificate for `domain` from PEM strings.
    pub fn upsert_pem(
        &self,
        domain: &str,
        cert_pem: &str,
        key_pem: &str,
        not_after_unix: Option<u64>,
    ) -> Result<(), AcmeError> {
        let certified = certified_key_from_pem(cert_pem, key_pem)?;
        let key_name = domain.trim().to_ascii_lowercase();
        let expiry = not_after_unix.or_else(|| parse_leaf_not_after_from_pem(cert_pem));
        self.certs.write().insert(key_name.clone(), certified);
        if let Some(exp) = expiry {
            self.expiries.write().insert(key_name, exp);
        }
        Ok(())
    }

    /// Sets an optional fallback certificate used when no SNI matches.
    pub fn set_fallback_pem(&self, cert_pem: &str, key_pem: &str) -> Result<(), AcmeError> {
        let certified = certified_key_from_pem(cert_pem, key_pem)?;
        *self.fallback.write() = Some(certified);
        Ok(())
    }

    /// Returns a snapshot of `(domain, not_after_unix)` for Prometheus metrics.
    pub fn cert_expiries(&self) -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = self
            .expiries
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Renders `tachyk_acme_cert_expiry_seconds` in Prometheus exposition format.
    pub fn render_prometheus(&self) -> String {
        let now = unix_now();
        let mut out = String::new();
        out.push_str("# HELP tachyk_acme_cert_expiry_seconds Remaining lifetime in seconds until TLS certificate expiration.
");
        out.push_str(
            "# TYPE tachyk_acme_cert_expiry_seconds gauge
",
        );
        for (domain, not_after) in self.cert_expiries() {
            let remaining = not_after as i64 - now as i64;
            let _ = writeln!(
                out,
                "tachyk_acme_cert_expiry_seconds{{domain=\"{domain}\"}} {remaining}"
            );
        }
        out
    }

    /// Loads all cluster-replicated ACME certificates and Kubernetes TLS `Secret`s from `store`.
    pub fn load_from_store(&self, store: &Store, encryption_key: Option<&[u8; 32]>) -> usize {
        let mut loaded = 0usize;

        for entry in store.list_prefix(ACME_CERTS_PREFIX) {
            if let Ok(rec) = decode_record::<StoredCertificate>(&entry.value, encryption_key) {
                for domain in &rec.domains {
                    if self
                        .upsert_pem(
                            domain,
                            &rec.cert_pem,
                            &rec.key_pem,
                            Some(rec.not_after_unix),
                        )
                        .is_ok()
                    {
                        loaded += 1;
                    }
                }
            }
        }

        // Also load Kubernetes TLS secrets (type: kubernetes.io/tls) with tls.crt + tls.key.
        for entry in store.list_prefix(K8S_SECRETS_PREFIX) {
            let Ok(v) = serde_json::from_slice::<Value>(&entry.value) else {
                continue;
            };
            let Some(data) = v.get("data").and_then(Value::as_object) else {
                continue;
            };
            let (Some(crt_b64), Some(key_b64)) = (
                data.get("tls.crt").and_then(Value::as_str),
                data.get("tls.key").and_then(Value::as_str),
            ) else {
                continue;
            };
            let (Ok(crt_bytes), Ok(key_bytes)) = (
                base64::engine::general_purpose::STANDARD.decode(crt_b64),
                base64::engine::general_purpose::STANDARD.decode(key_b64),
            ) else {
                continue;
            };
            let (Ok(cert_pem), Ok(key_pem)) =
                (String::from_utf8(crt_bytes), String::from_utf8(key_bytes))
            else {
                continue;
            };
            let host_hint = v
                .pointer("/metadata/annotations/tachyk.dev~1hostname")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| {
                    v.pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .map(String::from)
                });
            if let Some(host) = host_hint
                && self.upsert_pem(&host, &cert_pem, &key_pem, None).is_ok()
            {
                loaded += 1;
            }
        }

        loaded
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name().map(str::to_ascii_lowercase);

        // RFC 8737: serve TLS-ALPN-01 challenge cert when client offers acme-tls/1.
        if let Some(mut alpns) = client_hello.alpn()
            && alpns.any(|p| p == ACME_TLS_ALPN_PROTOCOL)
            && let Some(ref host) = sni
            && let Some(cert) = self.challenges.get_tls_alpn01(host)
        {
            return Some(cert);
        }

        let map = self.certs.read();
        if let Some(ref host) = sni {
            if let Some(cert) = map.get(host) {
                return Some(Arc::clone(cert));
            }
            if let Some((_, parent)) = host.split_once('.') {
                let wildcard = format!("*.{parent}");
                if let Some(cert) = map.get(&wildcard) {
                    return Some(Arc::clone(cert));
                }
            }
        }
        self.fallback.read().clone()
    }
}

/// Converts PEM certificate chain + PEM private key into a `rustls::sign::CertifiedKey`.
pub fn certified_key_from_pem(
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<CertifiedKey>, AcmeError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| AcmeError::Cert(format!("invalid certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(AcmeError::Cert("no certificates found in PEM".to_string()));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| AcmeError::Cert(format!("invalid private key PEM: {e}")))?;
    let provider = tachyk_security::fips::active_crypto_provider();
    let signing_key = tachyk_security::secret_signing::load_private_key(&provider, key)
        .map_err(|e| AcmeError::Crypto(format!("unsupported private key: {e}")))?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

/// Generates a self-signed RFC 8737 `TLS-ALPN-01` challenge certificate for `domain` and `key_auth`.
pub fn build_tls_alpn01_cert(domain: &str, key_auth: &str) -> Result<Arc<CertifiedKey>, AcmeError> {
    let digest = Sha256::digest(key_auth.as_bytes());
    let mut octets = Vec::with_capacity(34);
    octets.push(0x04); // ASN.1 OCTET STRING tag
    octets.push(32); // SHA-256 length
    octets.extend_from_slice(&digest);

    let mut params = CertificateParams::new(vec![domain.to_string()])
        .map_err(|e| AcmeError::Cert(e.to_string()))?;
    let mut ext = CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 31], octets);
    ext.set_criticality(true);
    params.custom_extensions.push(ext);

    let key_pair = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| AcmeError::Cert(e.to_string()))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| AcmeError::Cert(e.to_string()))?;
    certified_key_from_pem(&cert.pem(), &key_pair.serialize_pem())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcmeDirectory {
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account_url: String,
    new_order: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AcmeOrderResponse {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    #[serde(rename = "certificate")]
    certificate_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AcmeAuthzResponse {
    status: String,
    identifier: AcmeIdentifier,
    #[serde(default)]
    challenges: Vec<AcmeChallenge>,
}

#[derive(Debug, Clone, Deserialize)]
struct AcmeIdentifier {
    value: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AcmeChallenge {
    #[serde(rename = "type")]
    challenge_type: String,
    url: String,
    token: String,
    status: String,
}

/// Pure-Rust RFC 8555 ACME v2 client backed by `tachyk-store` and `SniCertResolver`.
pub struct AcmeClient {
    config: AcmeConfig,
    http: reqwest::Client,
    store: Arc<Store>,
    resolver: Arc<SniCertResolver>,
    dns_provider: Option<Arc<dyn Dns01Provider>>,
    rng: SystemRandom,
}

impl AcmeClient {
    pub fn new(
        config: AcmeConfig,
        store: Arc<Store>,
        resolver: Arc<SniCertResolver>,
        dns_provider: Option<Arc<dyn Dns01Provider>>,
    ) -> Result<Self, AcmeError> {
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .timeout(Duration::from_secs(30));
        if let Some(ref ca_pem) = config.custom_ca_pem {
            let cert = reqwest::Certificate::from_pem(ca_pem.as_bytes())?;
            builder = builder.add_root_certificate(cert);
        }
        let http = builder.build()?;
        Ok(Self {
            config,
            http,
            store,
            resolver,
            dns_provider,
            rng: SystemRandom::new(),
        })
    }

    /// Ensures a valid, non-expiring certificate exists for `domains` (reusing a cluster-replicated
    /// cert from `tachyk-store` when fresh, or issuing/renewing via ACME v2 otherwise).
    pub async fn ensure_certificate(
        &self,
        domains: &[String],
    ) -> Result<StoredCertificate, AcmeError> {
        let primary = domains
            .first()
            .ok_or_else(|| AcmeError::Cert("at least one domain is required".to_string()))?
            .to_ascii_lowercase();

        // Check if another replica already issued a fresh certificate.
        if let Some(existing) = self.load_stored_cert(&primary) {
            let now = unix_now();
            if existing.not_after_unix > now.saturating_add(self.config.renew_before_secs) {
                for d in &existing.domains {
                    self.resolver.upsert_pem(
                        d,
                        &existing.cert_pem,
                        &existing.key_pem,
                        Some(existing.not_after_unix),
                    )?;
                }
                return Ok(existing);
            }
        }

        // Acquire HA renewal lease so only one control-plane replica talks to ACME at a time.
        if !self.try_acquire_lease(&primary)? {
            // Another replica holds the lease; wait briefly and return stored cert if it finished.
            tokio::time::sleep(Duration::from_millis(200)).await;
            if let Some(existing) = self.load_stored_cert(&primary) {
                return Ok(existing);
            }
        }

        let result = self.issue_certificate(domains).await;
        self.release_lease(&primary);
        result
    }

    /// Runs the complete RFC 8555 ACME v2 issuance flow for `domains`.
    pub async fn issue_certificate(
        &self,
        domains: &[String],
    ) -> Result<StoredCertificate, AcmeError> {
        if domains.is_empty() {
            return Err(AcmeError::Cert(
                "at least one domain is required".to_string(),
            ));
        }

        let dir: AcmeDirectory = self
            .http
            .get(&self.config.directory_url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        let mut nonce = self.fetch_nonce(&dir.new_nonce).await?;
        let (account_key, kid) = self.ensure_account(&dir, &mut nonce).await?;
        let thumbprint = jwk_thumbprint(&account_key)?;

        // 1. Create order
        let identifiers: Vec<Value> = domains
            .iter()
            .map(|d| json!({ "type": "dns", "value": d.to_ascii_lowercase() }))
            .collect();
        let (order_val, order_location) = self
            .signed_post_json(
                &dir.new_order,
                &account_key,
                Some(&kid),
                &dir.new_nonce,
                &mut nonce,
                Some(&json!({ "identifiers": identifiers })),
            )
            .await?;
        let order_url = order_location.unwrap_or_else(|| dir.new_order.clone());
        let mut order: AcmeOrderResponse = serde_json::from_value(order_val)?;

        // 2. Complete authorizations
        let mut active_http_tokens: Vec<String> = Vec::new();
        let mut active_alpn_domains: Vec<String> = Vec::new();
        let mut active_dns_records: Vec<(String, String)> = Vec::new();

        for authz_url in &order.authorizations {
            let (authz_val, _) = self
                .signed_post_json(
                    authz_url,
                    &account_key,
                    Some(&kid),
                    &dir.new_nonce,
                    &mut nonce,
                    None,
                )
                .await?;
            let authz: AcmeAuthzResponse = serde_json::from_value(authz_val)?;
            if authz.status == "valid" {
                continue;
            }

            let wanted_type = match self.config.challenge_type {
                AcmeChallengeType::Http01 => "http-01",
                AcmeChallengeType::TlsAlpn01 => "tls-alpn-01",
                AcmeChallengeType::Dns01 => "dns-01",
            };
            let challenge = authz
                .challenges
                .iter()
                .find(|c| c.challenge_type == wanted_type)
                .ok_or_else(|| {
                    AcmeError::Challenge(format!(
                        "challenge {wanted_type} not offered for {}",
                        authz.identifier.value
                    ))
                })?;

            let key_auth = format!("{}.{thumbprint}", challenge.token);
            match self.config.challenge_type {
                AcmeChallengeType::Http01 => {
                    self.resolver
                        .challenges()
                        .set_http01(challenge.token.clone(), key_auth);
                    active_http_tokens.push(challenge.token.clone());
                }
                AcmeChallengeType::TlsAlpn01 => {
                    let cert = build_tls_alpn01_cert(&authz.identifier.value, &key_auth)?;
                    self.resolver
                        .challenges()
                        .set_tls_alpn01(authz.identifier.value.clone(), cert);
                    active_alpn_domains.push(authz.identifier.value.clone());
                }
                AcmeChallengeType::Dns01 => {
                    let provider = self.dns_provider.as_ref().ok_or_else(|| {
                        AcmeError::Challenge(
                            "dns-01 selected but no Dns01Provider configured".into(),
                        )
                    })?;
                    let txt = URL_SAFE_NO_PAD.encode(Sha256::digest(key_auth.as_bytes()));
                    provider.present(&authz.identifier.value, &txt).await?;
                    active_dns_records.push((authz.identifier.value.clone(), txt));
                }
            }

            // Trigger challenge validation on ACME server
            let _ = self
                .signed_post_json(
                    &challenge.url,
                    &account_key,
                    Some(&kid),
                    &dir.new_nonce,
                    &mut nonce,
                    Some(&json!({})),
                )
                .await?;

            // Poll authorization until valid
            let mut authz_valid = challenge.status == "valid";
            for _ in 0..self.config.max_poll_attempts {
                if authz_valid {
                    break;
                }
                tokio::time::sleep(self.config.poll_interval).await;
                let (poll_val, _) = self
                    .signed_post_json(
                        authz_url,
                        &account_key,
                        Some(&kid),
                        &dir.new_nonce,
                        &mut nonce,
                        None,
                    )
                    .await?;
                let polled: AcmeAuthzResponse = serde_json::from_value(poll_val)?;
                match polled.status.as_str() {
                    "valid" => {
                        authz_valid = true;
                        break;
                    }
                    "invalid" => {
                        self.cleanup_challenges(
                            &active_http_tokens,
                            &active_alpn_domains,
                            &active_dns_records,
                        )
                        .await;
                        return Err(AcmeError::Challenge(format!(
                            "authorization invalid for {}",
                            authz.identifier.value
                        )));
                    }
                    _ => {}
                }
            }
            if !authz_valid {
                self.cleanup_challenges(
                    &active_http_tokens,
                    &active_alpn_domains,
                    &active_dns_records,
                )
                .await;
                return Err(AcmeError::Timeout);
            }
        }

        // Cleanup challenges once authorizations succeed
        self.cleanup_challenges(
            &active_http_tokens,
            &active_alpn_domains,
            &active_dns_records,
        )
        .await;

        // 3. Generate leaf ECDSA P-256 key & CSR, then finalize order
        let leaf_key = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| AcmeError::Cert(e.to_string()))?;
        let csr_params =
            CertificateParams::new(domains.to_vec()).map_err(|e| AcmeError::Cert(e.to_string()))?;
        let csr = csr_params
            .serialize_request(&leaf_key)
            .map_err(|e| AcmeError::Cert(e.to_string()))?;
        let csr_b64 = URL_SAFE_NO_PAD.encode(csr.der().as_ref());

        let (fin_val, _) = self
            .signed_post_json(
                &order.finalize,
                &account_key,
                Some(&kid),
                &dir.new_nonce,
                &mut nonce,
                Some(&json!({ "csr": csr_b64 })),
            )
            .await?;
        order = serde_json::from_value(fin_val)?;

        // 4. Poll order until valid & certificate URL is populated
        for _ in 0..self.config.max_poll_attempts {
            if order.status == "valid" && order.certificate_url.is_some() {
                break;
            }
            if order.status == "invalid" {
                return Err(AcmeError::Server {
                    status: 400,
                    detail: "acme order transitioned to invalid".to_string(),
                });
            }
            tokio::time::sleep(self.config.poll_interval).await;
            let (poll_val, _) = self
                .signed_post_json(
                    &order_url,
                    &account_key,
                    Some(&kid),
                    &dir.new_nonce,
                    &mut nonce,
                    None,
                )
                .await?;
            order = serde_json::from_value(poll_val)?;
        }

        let cert_url = order.certificate_url.ok_or(AcmeError::Timeout)?;
        let cert_pem = self
            .signed_post_text(
                &cert_url,
                &account_key,
                Some(&kid),
                &dir.new_nonce,
                &mut nonce,
            )
            .await?;
        let key_pem = leaf_key.serialize_pem();

        let now = unix_now();
        let not_after_unix =
            parse_leaf_not_after_from_pem(&cert_pem).unwrap_or(now + 90 * 24 * 3600);

        let record = StoredCertificate {
            domains: domains.iter().map(|d| d.to_ascii_lowercase()).collect(),
            cert_pem,
            key_pem,
            issued_at_unix: now,
            not_after_unix,
            issuer: self.config.directory_url.clone(),
        };

        // Persist in tachyk-store (cluster-replicated) and hot-reload SNI resolver
        self.save_stored_cert(&record)?;
        for d in &record.domains {
            self.resolver.upsert_pem(
                d,
                &record.cert_pem,
                &record.key_pem,
                Some(record.not_after_unix),
            )?;
        }

        Ok(record)
    }

    async fn cleanup_challenges(
        &self,
        http_tokens: &[String],
        alpn_domains: &[String],
        dns_records: &[(String, String)],
    ) {
        let store = self.resolver.challenges();
        for tok in http_tokens {
            store.remove_http01(tok);
        }
        for dom in alpn_domains {
            store.remove_tls_alpn01(dom);
        }
        if let Some(ref provider) = self.dns_provider {
            for (dom, txt) in dns_records {
                let _ = provider.cleanup(dom, txt).await;
            }
        }
    }

    async fn fetch_nonce(&self, new_nonce_url: &str) -> Result<String, AcmeError> {
        let resp = self.http.head(new_nonce_url).send().await?;
        resp.headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(String::from)
            .ok_or(AcmeError::MissingHeader("replay-nonce"))
    }

    async fn ensure_account(
        &self,
        dir: &AcmeDirectory,
        nonce: &mut String,
    ) -> Result<(EcdsaKeyPair, String), AcmeError> {
        let acct_key_name = account_store_key(&self.config.directory_url);
        if let Some(entry) = self.store.get(&acct_key_name)
            && let Ok(stored) =
                decode_record::<StoredAccount>(&entry.value, self.config.encryption_key.as_ref())
            && let Ok(pkcs8) = URL_SAFE_NO_PAD.decode(&stored.pkcs8_b64)
            && let Ok(kp) = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
        {
            return Ok((kp, stored.kid));
        }

        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.rng)
            .map_err(|e| AcmeError::Crypto(format!("account keygen failed: {e}")))?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .map_err(|e| AcmeError::Crypto(format!("account key parse failed: {e}")))?;

        let mut payload = json!({ "termsOfServiceAgreed": true });
        if let Some(ref email) = self.config.email {
            payload["contact"] = json!([format!("mailto:{email}")]);
        }

        let (_, location) = self
            .signed_post_json(
                &dir.new_account_url,
                &kp,
                None,
                &dir.new_nonce,
                nonce,
                Some(&payload),
            )
            .await?;
        let kid = location.ok_or(AcmeError::MissingHeader("location"))?;

        let stored = StoredAccount {
            kid: kid.clone(),
            pkcs8_b64: URL_SAFE_NO_PAD.encode(pkcs8.as_ref()),
            directory_url: self.config.directory_url.clone(),
        };
        let encoded = encode_record(&stored, self.config.encryption_key.as_ref(), &self.rng)?;
        self.store
            .put(acct_key_name, encoded)
            .map_err(|e| AcmeError::Store(e.to_string()))?;

        Ok((kp, kid))
    }

    async fn signed_post_json(
        &self,
        url: &str,
        key: &EcdsaKeyPair,
        kid: Option<&str>,
        new_nonce_url: &str,
        nonce: &mut String,
        payload: Option<&Value>,
    ) -> Result<(Value, Option<String>), AcmeError> {
        if !url.starts_with("https://") {
            return Err(AcmeError::Server {
                status: 400,
                detail: "ACME v2 endpoints must use https:// (RFC 8555)".to_string(),
            });
        }
        for attempt in 0..2 {
            let jws = sign_jws(url, key, kid, nonce, payload, &self.rng)?;
            let resp = self
                .http
                .post(url)
                .header("Content-Type", "application/jose+json")
                .body(jws)
                .send()
                .await?;
            if let Some(next_nonce) = resp
                .headers()
                .get("replay-nonce")
                .and_then(|v| v.to_str().ok())
            {
                *nonce = next_nonce.to_string();
            }
            let location = resp
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let status = resp.status().as_u16();
            let text = resp.text().await?;
            if (200..300).contains(&status) {
                let val: Value = if text.trim().is_empty() {
                    json!({})
                } else {
                    serde_json::from_str(&text)?
                };
                return Ok((val, location));
            }
            if status == 400 && text.contains("badNonce") && attempt == 0 {
                if nonce.is_empty() {
                    *nonce = self.fetch_nonce(new_nonce_url).await?;
                }
                continue;
            }
            return Err(AcmeError::Server {
                status,
                detail: text,
            });
        }
        Err(AcmeError::Server {
            status: 400,
            detail: "badNonce retry exhausted".to_string(),
        })
    }

    async fn signed_post_text(
        &self,
        url: &str,
        key: &EcdsaKeyPair,
        kid: Option<&str>,
        new_nonce_url: &str,
        nonce: &mut String,
    ) -> Result<String, AcmeError> {
        if !url.starts_with("https://") {
            return Err(AcmeError::Server {
                status: 400,
                detail: "ACME v2 endpoints must use https:// (RFC 8555)".to_string(),
            });
        }
        for attempt in 0..2 {
            let jws = sign_jws(url, key, kid, nonce, None, &self.rng)?;
            let resp = self
                .http
                .post(url)
                .header("Content-Type", "application/jose+json")
                .header("Accept", "application/pem-certificate-chain")
                .body(jws)
                .send()
                .await?;
            if let Some(next_nonce) = resp
                .headers()
                .get("replay-nonce")
                .and_then(|v| v.to_str().ok())
            {
                *nonce = next_nonce.to_string();
            }
            let status = resp.status().as_u16();
            let text = resp.text().await?;
            if (200..300).contains(&status) {
                return Ok(text);
            }
            if status == 400 && text.contains("badNonce") && attempt == 0 {
                if nonce.is_empty() {
                    *nonce = self.fetch_nonce(new_nonce_url).await?;
                }
                continue;
            }
            return Err(AcmeError::Server {
                status,
                detail: text,
            });
        }
        Err(AcmeError::Server {
            status: 400,
            detail: "badNonce retry exhausted".to_string(),
        })
    }

    pub fn load_stored_cert(&self, domain: &str) -> Option<StoredCertificate> {
        let key = cert_store_key(domain);
        let entry = self.store.get(&key)?;
        decode_record::<StoredCertificate>(&entry.value, self.config.encryption_key.as_ref()).ok()
    }

    fn save_stored_cert(&self, rec: &StoredCertificate) -> Result<(), AcmeError> {
        let encoded = encode_record(rec, self.config.encryption_key.as_ref(), &self.rng)?;
        for domain in &rec.domains {
            self.store
                .put(cert_store_key(domain), encoded.clone())
                .map_err(|e| AcmeError::Store(e.to_string()))?;
        }
        Ok(())
    }

    fn try_acquire_lease(&self, domain: &str) -> Result<bool, AcmeError> {
        let key = lease_store_key(domain);
        let now = unix_now();
        if let Some(entry) = self.store.get(&key)
            && let Ok(existing) = serde_json::from_slice::<RenewalLease>(&entry.value)
            && existing.expires_at_unix > now
            && existing.holder != self.config.node_id
        {
            return Ok(false);
        }
        let lease = RenewalLease {
            holder: self.config.node_id.clone(),
            expires_at_unix: now + DEFAULT_LEASE_TTL_SECS,
        };
        let bytes = serde_json::to_vec(&lease)?;
        self.store
            .put(key, bytes)
            .map_err(|e| AcmeError::Store(e.to_string()))?;
        Ok(true)
    }

    fn release_lease(&self, domain: &str) {
        let _ = self.store.delete(&lease_store_key(domain));
    }
}

/// Spawns a background ACME auto-provisioning and renewal loop for configured + Gateway-discovered domains.
pub async fn run_acme_renewal_loop<F>(
    client: Arc<AcmeClient>,
    static_domains: Vec<String>,
    store: Arc<Store>,
    check_interval: Duration,
    shutdown: F,
) where
    F: Future<Output = ()>,
{
    tokio::pin!(shutdown);
    let mut ticker = tokio::time::interval(check_interval);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            _ = ticker.tick() => {
                let mut domains = static_domains.clone();
                let mut router = crate::gateway::GatewayRouter::new();
                router.load_from_store(&store);
                for h in router.https_hostnames() {
                    if !domains.contains(&h) {
                        domains.push(h);
                    }
                }
                for domain in domains {
                    if let Err(e) = client.ensure_certificate(std::slice::from_ref(&domain)).await {
                        eprintln!("acme renewal for {domain} deferred: {e}");
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// JWK / JWS (RFC 7515 / RFC 7638 / RFC 8555) helpers
// ---------------------------------------------------------------------------

fn ec_jwk(key: &EcdsaKeyPair) -> Result<Value, AcmeError> {
    let pub_bytes = key.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err(AcmeError::Crypto(
            "expected uncompressed P-256 public key (65 bytes)".to_string(),
        ));
    }
    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
    Ok(json!({
        "crv": "P-256",
        "kty": "EC",
        "x": x,
        "y": y
    }))
}

/// Computes the RFC 7638 SHA-256 JWK thumbprint for an ECDSA P-256 account key.
pub fn jwk_thumbprint(key: &EcdsaKeyPair) -> Result<String, AcmeError> {
    let pub_bytes = key.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err(AcmeError::Crypto(
            "expected uncompressed P-256 public key".to_string(),
        ));
    }
    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes())))
}

fn sign_jws(
    url: &str,
    key: &EcdsaKeyPair,
    kid: Option<&str>,
    nonce: &str,
    payload: Option<&Value>,
    rng: &SystemRandom,
) -> Result<String, AcmeError> {
    let protected_val = match kid {
        Some(k) => json!({
            "alg": "ES256",
            "kid": k,
            "nonce": nonce,
            "url": url,
        }),
        None => json!({
            "alg": "ES256",
            "jwk": ec_jwk(key)?,
            "nonce": nonce,
            "url": url,
        }),
    };
    let protected_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected_val)?);
    let payload_b64 = match payload {
        Some(p) => URL_SAFE_NO_PAD.encode(serde_json::to_vec(p)?),
        None => String::new(), // POST-as-GET
    };
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let sig = key
        .sign(rng, signing_input.as_bytes())
        .map_err(|e| AcmeError::Crypto(format!("jws sign failed: {e}")))?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());

    Ok(serde_json::to_string(&json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64,
    }))?)
}

// ---------------------------------------------------------------------------
// Store key & optional AES-256-GCM envelope encryption helpers
// ---------------------------------------------------------------------------

fn cert_store_key(domain: &str) -> Vec<u8> {
    let mut k = ACME_CERTS_PREFIX.to_vec();
    k.extend_from_slice(domain.to_ascii_lowercase().as_bytes());
    k
}

fn lease_store_key(domain: &str) -> Vec<u8> {
    let mut k = ACME_LEASES_PREFIX.to_vec();
    k.extend_from_slice(domain.to_ascii_lowercase().as_bytes());
    k
}

fn account_store_key(directory_url: &str) -> Vec<u8> {
    let hash = URL_SAFE_NO_PAD.encode(Sha256::digest(directory_url.as_bytes()));
    let mut k = ACME_ACCOUNTS_PREFIX.to_vec();
    k.extend_from_slice(hash.as_bytes());
    k
}

fn encode_record<T: Serialize>(
    value: &T,
    enc_key: Option<&[u8; 32]>,
    rng: &SystemRandom,
) -> Result<Vec<u8>, AcmeError> {
    let plaintext = serde_json::to_vec(value)?;
    let Some(key_bytes) = enc_key else {
        return Ok(plaintext);
    };
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
        .map_err(|e| AcmeError::Crypto(format!("aes key init failed: {e}")))?;
    let key = LessSafeKey::new(unbound);
    let nonce_bytes: [u8; 12] = aws_lc_rs::rand::generate(rng)
        .map_err(|e| AcmeError::Crypto(format!("nonce rng failed: {e}")))?
        .expose();
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext;
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut in_out)
        .map_err(|e| AcmeError::Crypto(format!("aes seal failed: {e}")))?;

    let env = EncryptedEnvelope {
        enc: "aes-256-gcm".to_string(),
        nonce_b64: URL_SAFE_NO_PAD.encode(nonce_bytes),
        ciphertext_b64: URL_SAFE_NO_PAD.encode(in_out),
    };
    Ok(serde_json::to_vec(&env)?)
}

fn decode_record<T: for<'de> Deserialize<'de>>(
    raw: &[u8],
    enc_key: Option<&[u8; 32]>,
) -> Result<T, AcmeError> {
    if let Ok(env) = serde_json::from_slice::<EncryptedEnvelope>(raw)
        && env.enc == "aes-256-gcm"
    {
        let key_bytes = enc_key.ok_or_else(|| {
            AcmeError::Crypto("encrypted acme record requires encryption_key".to_string())
        })?;
        let unbound = UnboundKey::new(&AES_256_GCM, key_bytes)
            .map_err(|e| AcmeError::Crypto(format!("aes key init failed: {e}")))?;
        let key = LessSafeKey::new(unbound);
        let nonce_vec = URL_SAFE_NO_PAD
            .decode(&env.nonce_b64)
            .map_err(|e| AcmeError::Crypto(e.to_string()))?;
        let nonce_arr: [u8; 12] = nonce_vec
            .try_into()
            .map_err(|_| AcmeError::Crypto("invalid nonce length".to_string()))?;
        let mut ct = URL_SAFE_NO_PAD
            .decode(&env.ciphertext_b64)
            .map_err(|e| AcmeError::Crypto(e.to_string()))?;
        let pt = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_arr),
                Aad::empty(),
                &mut ct,
            )
            .map_err(|e| AcmeError::Crypto(format!("aes decrypt failed: {e}")))?;
        return Ok(serde_json::from_slice(pt)?);
    }
    Ok(serde_json::from_slice(raw)?)
}

// ---------------------------------------------------------------------------
// Minimal ASN.1 DER X.509 notAfter timestamp extractor
// ---------------------------------------------------------------------------

/// Extracts the leaf certificate's `notAfter` Unix timestamp (seconds) from a PEM chain.
pub fn parse_leaf_not_after_from_pem(cert_pem: &str) -> Option<u64> {
    let first = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()?
        .ok()?;
    parse_x509_not_after_unix(first.as_ref())
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let b1 = *input.get(1)?;
    let (len, hdr) = if b1 & 0x80 == 0 {
        (b1 as usize, 2usize)
    } else {
        let count = (b1 & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };
    if input.len() < hdr + len {
        return None;
    }
    Some((tag, &input[hdr..hdr + len], &input[hdr + len..]))
}

fn parse_x509_not_after_unix(der: &[u8]) -> Option<u64> {
    let (cert_tag, cert_body, _) = read_der_tlv(der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional [0] EXPLICIT version
    if tbs.first().copied() == Some(0xa0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature AlgorithmIdentifier, issuer Name
    for _ in 0..3 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // Validity SEQUENCE { notBefore, notAfter }
    let (val_tag, val_body, _) = read_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return None;
    }
    let (_, _, after_not_before) = read_der_tlv(val_body)?;
    let (time_tag, time_bytes, _) = read_der_tlv(after_not_before)?;
    let s = std::str::from_utf8(time_bytes).ok()?;
    match time_tag {
        0x17 => parse_utc_time(s),         // UTCTime: YYMMDDHHMMSSZ
        0x18 => parse_generalized_time(s), // GeneralizedTime: YYYYMMDDHHMMSSZ
        _ => None,
    }
}

fn parse_utc_time(s: &str) -> Option<u64> {
    let s = s.strip_suffix('Z')?;
    if s.len() < 12 {
        return None;
    }
    let yy: i64 = s[0..2].parse().ok()?;
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    let month: u32 = s[2..4].parse().ok()?;
    let day: u32 = s[4..6].parse().ok()?;
    let hour: u32 = s[6..8].parse().ok()?;
    let min: u32 = s[8..10].parse().ok()?;
    let sec: u32 = s[10..12].parse().ok()?;
    ymd_hms_to_unix(year, month, day, hour, min, sec)
}

fn parse_generalized_time(s: &str) -> Option<u64> {
    let s = s.strip_suffix('Z')?;
    if s.len() < 14 {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[4..6].parse().ok()?;
    let day: u32 = s[6..8].parse().ok()?;
    let hour: u32 = s[8..10].parse().ok()?;
    let min: u32 = s[10..12].parse().ok()?;
    let sec: u32 = s[12..14].parse().ok()?;
    ymd_hms_to_unix(year, month, day, hour, min, sec)
}

fn ymd_hms_to_unix(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Option<u64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Howard Hinnant civil-from-days inverse algorithm
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + u64::from(hour) * 3_600 + u64::from(min) * 60 + u64::from(sec))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwk_thumbprint_and_jws_signing_are_deterministic() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
        let tp1 = jwk_thumbprint(&kp).unwrap();
        let tp2 = jwk_thumbprint(&kp).unwrap();
        assert_eq!(tp1, tp2);
        assert_eq!(tp1.len(), 43); // 32-byte SHA-256 base64url without padding

        let random_nonce_bytes: [u8; 16] = aws_lc_rs::rand::generate(&rng).unwrap().expose();
        let random_nonce = URL_SAFE_NO_PAD.encode(random_nonce_bytes);
        let jws = sign_jws(
            "https://acme.example/new-account",
            &kp,
            None,
            &random_nonce,
            Some(&json!({"termsOfServiceAgreed": true})),
            &rng,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&jws).unwrap();
        assert!(parsed.get("protected").and_then(Value::as_str).is_some());
        assert!(parsed.get("payload").and_then(Value::as_str).is_some());
        assert!(parsed.get("signature").and_then(Value::as_str).is_some());
    }

    #[test]
    fn encrypted_certificate_roundtrip_and_sni_resolver() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let rng = SystemRandom::new();
        let enc_key = [0x42u8; 32];

        let kp = RcgenKeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let params = CertificateParams::new(vec!["*.example.com".to_string()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_pem = cert.pem();
        let key_pem = kp.serialize_pem();
        let not_after = parse_leaf_not_after_from_pem(&cert_pem).unwrap();
        assert!(not_after > unix_now());

        let rec = StoredCertificate {
            domains: vec!["*.example.com".to_string()],
            cert_pem,
            key_pem,
            issued_at_unix: unix_now(),
            not_after_unix: not_after,
            issuer: "test".to_string(),
        };
        let encoded = encode_record(&rec, Some(&enc_key), &rng).unwrap();
        store.put(cert_store_key("*.example.com"), encoded).unwrap();

        let challenges = Arc::new(ChallengeStore::new());
        let resolver = SniCertResolver::new(challenges);
        let loaded = resolver.load_from_store(&store, Some(&enc_key));
        assert_eq!(loaded, 1);
        assert!(
            resolver
                .render_prometheus()
                .contains("tachyk_acme_cert_expiry_seconds")
        );
    }

    #[test]
    fn builds_valid_tls_alpn01_certificate() {
        let cert = build_tls_alpn01_cert("app.example.com", "token.thumbprint").unwrap();
        assert_eq!(cert.cert.len(), 1);
    }
}
