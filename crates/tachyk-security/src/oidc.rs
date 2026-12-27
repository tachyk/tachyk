//! OpenID Connect (OIDC) JWT authenticator with Discovery, JWKS caching, and key-rotation support.
//!
//! Designed for Kubernetes API authentication (`kubectl oidc-login` / `kubelogin`, Microsoft Entra ID,
//! Okta, Keycloak, GitHub Actions OIDC, Dex, and any standards-compliant OIDC Core 1.0 provider).

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};

/// Default clock skew tolerance applied to `exp` and `nbf` JWT claim validation.
pub const DEFAULT_CLOCK_SKEW_SECS: i64 = 60;
/// Default JWKS cache TTL before a background/on-demand refresh is triggered.
pub const DEFAULT_JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
/// Default minimum interval between forced unknown-`kid` JWKS refreshes (anti-DoS rate limit).
pub const DEFAULT_JWKS_MIN_REFRESH_INTERVAL: Duration = Duration::from_secs(10);
/// Default HTTP timeout for OIDC Discovery and JWKS requests.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors returned by OIDC configuration, discovery, JWKS fetching, or JWT verification.
#[derive(Debug, Error)]
pub enum OidcError {
    #[error("invalid OIDC configuration: {0}")]
    InvalidConfig(String),
    #[error("failed to load OIDC CA bundle from {path}: {source}")]
    CaFileRead {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse OIDC CA certificate: {0}")]
    CaParse(String),
    #[error("HTTP client error: {0}")]
    HttpClient(String),
    #[error("OIDC discovery failed: {0}")]
    Discovery(String),
    #[error("JWKS fetch failed: {0}")]
    JwksFetch(String),
    #[error("malformed JWT: {0}")]
    MalformedToken(String),
    #[error("unsupported JWT algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("JWT issuer mismatch: expected {expected}, got {actual}")]
    IssuerMismatch { expected: String, actual: String },
    #[error("JWT audience mismatch: expected client_id {expected}")]
    AudienceMismatch { expected: String },
    #[error("JWT has expired")]
    TokenExpired,
    #[error("JWT is not yet valid")]
    TokenNotYetValid,
    #[error("JWT missing required claim: {0}")]
    MissingClaim(String),
    #[error("JWT required claim mismatch for {key}: expected {expected}")]
    RequiredClaimMismatch { key: String, expected: String },
    #[error("JWT email claim is not verified")]
    EmailNotVerified,
    #[error("no matching signing key found in JWKS for kid={0:?}")]
    KeyNotFound(Option<String>),
    #[error("JWT signature verification failed")]
    InvalidSignature,
}

/// Configuration for the OIDC JWT authenticator.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// OIDC issuer URL (e.g. `https://login.microsoftonline.com/<tenant>/v2.0`).
    pub issuer_url: String,
    /// Expected OAuth2/OIDC client ID (validated against the JWT `aud` claim).
    pub client_id: String,
    /// JWT claim used as the Kubernetes username (default: `sub`, commonly `email`).
    pub username_claim: String,
    /// Optional prefix prepended to extracted usernames (e.g. `oidc:`). `"-"` disables prefixing.
    pub username_prefix: Option<String>,
    /// Optional JWT claim holding group memberships (supports string array or single string).
    pub groups_claim: Option<String>,
    /// Optional prefix prepended to each extracted group (e.g. `oidc:`).
    pub groups_prefix: Option<String>,
    /// Required `key=value` claims that must all be present and match in the JWT payload.
    pub required_claims: Vec<(String, String)>,
    /// Optional custom PEM CA bundle for HTTPS connections to the OIDC provider.
    pub ca_file: Option<PathBuf>,
    /// Allowed clock skew in seconds for `exp` and `nbf` checks (default: 60s).
    pub clock_skew_secs: i64,
    /// TTL for cached JWKS keys (default: 300s).
    pub jwks_cache_ttl: Duration,
    /// Minimum interval between forced refreshes on unknown `kid` (default: 10s).
    pub jwks_min_refresh_interval: Duration,
}

impl OidcConfig {
    /// Creates an `OidcConfig` with standard defaults for the given issuer URL and client ID.
    pub fn new(issuer_url: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            issuer_url: issuer_url.into(),
            client_id: client_id.into(),
            username_claim: "sub".to_string(),
            username_prefix: None,
            groups_claim: None,
            groups_prefix: None,
            required_claims: Vec::new(),
            ca_file: None,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            jwks_cache_ttl: DEFAULT_JWKS_CACHE_TTL,
            jwks_min_refresh_interval: DEFAULT_JWKS_MIN_REFRESH_INTERVAL,
        }
    }

    /// Validates configuration invariants before constructing an `OidcAuthenticator`.
    pub fn validate(&self) -> Result<(), OidcError> {
        let issuer = self.issuer_url.trim();
        if issuer.is_empty() {
            return Err(OidcError::InvalidConfig(
                "issuer_url must not be empty".to_string(),
            ));
        }
        if !issuer.starts_with("https://") && !issuer.starts_with("http://") {
            return Err(OidcError::InvalidConfig(
                "issuer_url must start with https:// or http://".to_string(),
            ));
        }
        if self.client_id.trim().is_empty() {
            return Err(OidcError::InvalidConfig(
                "client_id must not be empty".to_string(),
            ));
        }
        if self.username_claim.trim().is_empty() {
            return Err(OidcError::InvalidConfig(
                "username_claim must not be empty".to_string(),
            ));
        }
        if self.clock_skew_secs < 0 {
            return Err(OidcError::InvalidConfig(
                "clock_skew_secs must be non-negative".to_string(),
            ));
        }
        for (k, _) in &self.required_claims {
            if k.trim().is_empty() {
                return Err(OidcError::InvalidConfig(
                    "required_claim key must not be empty".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Parses a CLI `key=value` required-claim string.
    pub fn parse_required_claim(raw: &str) -> Result<(String, String), OidcError> {
        let Some((k, v)) = raw.split_once('=') else {
            return Err(OidcError::InvalidConfig(format!(
                "invalid --oidc-required-claim '{raw}': expected key=value"
            )));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(OidcError::InvalidConfig(format!(
                "invalid --oidc-required-claim '{raw}': key must not be empty"
            )));
        }
        Ok((key.to_string(), v.trim().to_string()))
    }
}

/// Authenticated user identity extracted from a verified OIDC JWT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcIdentity {
    /// Extracted Kubernetes username (with `username_prefix` applied if configured).
    pub username: String,
    /// Extracted Kubernetes groups (with `groups_prefix` applied if configured).
    pub groups: Vec<String>,
    /// Verified `iss` claim.
    pub issuer: String,
    /// Verified `sub` claim (empty if absent when another `username_claim` is used).
    pub subject: String,
    /// Verified `aud` claim values.
    pub audiences: Vec<String>,
    /// Raw verified JSON payload claims.
    pub raw_claims: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JwtAlg {
    Rs256,
    Rs384,
    Rs512,
    Es256,
    Es384,
    EdDsa,
}

impl JwtAlg {
    fn parse(s: &str) -> Result<Self, OidcError> {
        match s {
            "RS256" => Ok(Self::Rs256),
            "RS384" => Ok(Self::Rs384),
            "RS512" => Ok(Self::Rs512),
            "ES256" => Ok(Self::Es256),
            "ES384" => Ok(Self::Es384),
            "EdDSA" => Ok(Self::EdDsa),
            other => Err(OidcError::UnsupportedAlgorithm(other.to_string())),
        }
    }
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OpenIdConfiguration {
    issuer: String,
    jwks_uri: String,
}

#[derive(Debug, Deserialize)]
struct JwkSetDocument {
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Deserialize)]
struct JwkEntry {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Debug, Clone)]
enum KeyMaterial {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcP256 { uncompressed: Vec<u8> },
    EcP384 { uncompressed: Vec<u8> },
    Ed25519 { public_key: Vec<u8> },
}

#[derive(Debug, Clone)]
struct ParsedJwk {
    kid: Option<String>,
    alg: Option<String>,
    material: KeyMaterial,
}

impl ParsedJwk {
    fn from_entry(entry: &JwkEntry) -> Option<Self> {
        if let Some(u) = entry.key_use.as_deref()
            && u != "sig"
        {
            return None;
        }
        let material = match entry.kty.as_str() {
            "RSA" => {
                let n = URL_SAFE_NO_PAD.decode(entry.n.as_deref()?).ok()?;
                let e = URL_SAFE_NO_PAD.decode(entry.e.as_deref()?).ok()?;
                if n.is_empty() || e.is_empty() {
                    return None;
                }
                KeyMaterial::Rsa { n, e }
            }
            "EC" => {
                let crv = entry.crv.as_deref()?;
                let x = URL_SAFE_NO_PAD.decode(entry.x.as_deref()?).ok()?;
                let y = URL_SAFE_NO_PAD.decode(entry.y.as_deref()?).ok()?;
                match crv {
                    "P-256" => {
                        let uncompressed = encode_ec_uncompressed(&x, &y, 32)?;
                        KeyMaterial::EcP256 { uncompressed }
                    }
                    "P-384" => {
                        let uncompressed = encode_ec_uncompressed(&x, &y, 48)?;
                        KeyMaterial::EcP384 { uncompressed }
                    }
                    _ => return None,
                }
            }
            "OKP" => {
                if entry.crv.as_deref() != Some("Ed25519") {
                    return None;
                }
                let x = URL_SAFE_NO_PAD.decode(entry.x.as_deref()?).ok()?;
                if x.len() != 32 {
                    return None;
                }
                KeyMaterial::Ed25519 { public_key: x }
            }
            _ => return None,
        };
        Some(Self {
            kid: entry.kid.clone(),
            alg: entry.alg.clone(),
            material,
        })
    }

    fn matches_alg(&self, alg: JwtAlg) -> bool {
        if let Some(ref key_alg) = self.alg {
            let expected = match alg {
                JwtAlg::Rs256 => "RS256",
                JwtAlg::Rs384 => "RS384",
                JwtAlg::Rs512 => "RS512",
                JwtAlg::Es256 => "ES256",
                JwtAlg::Es384 => "ES384",
                JwtAlg::EdDsa => "EdDSA",
            };
            if key_alg != expected {
                return false;
            }
        }
        matches!(
            (&self.material, alg),
            (
                KeyMaterial::Rsa { .. },
                JwtAlg::Rs256 | JwtAlg::Rs384 | JwtAlg::Rs512
            ) | (KeyMaterial::EcP256 { .. }, JwtAlg::Es256)
                | (KeyMaterial::EcP384 { .. }, JwtAlg::Es384)
                | (KeyMaterial::Ed25519 { .. }, JwtAlg::EdDsa)
        )
    }

    fn verify(&self, alg: JwtAlg, signing_input: &[u8], signature: &[u8]) -> bool {
        match (&self.material, alg) {
            (KeyMaterial::Rsa { n, e }, JwtAlg::Rs256) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, signature)
                .is_ok(),
            (KeyMaterial::Rsa { n, e }, JwtAlg::Rs384) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA384, signing_input, signature)
                .is_ok(),
            (KeyMaterial::Rsa { n, e }, JwtAlg::Rs512) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA512, signing_input, signature)
                .is_ok(),
            (KeyMaterial::EcP256 { uncompressed }, JwtAlg::Es256) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, uncompressed.as_slice())
                    .verify(signing_input, signature)
                    .is_ok()
            }
            (KeyMaterial::EcP384 { uncompressed }, JwtAlg::Es384) => {
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, uncompressed.as_slice())
                    .verify(signing_input, signature)
                    .is_ok()
            }
            (KeyMaterial::Ed25519 { public_key }, JwtAlg::EdDsa) => {
                UnparsedPublicKey::new(&ED25519, public_key.as_slice())
                    .verify(signing_input, signature)
                    .is_ok()
            }
            _ => false,
        }
    }
}

fn encode_ec_uncompressed(x: &[u8], y: &[u8], coord_len: usize) -> Option<Vec<u8>> {
    if x.len() > coord_len || y.len() > coord_len {
        return None;
    }
    let mut out = vec![0u8; 1 + coord_len * 2];
    out[0] = 0x04;
    out[1 + (coord_len - x.len())..1 + coord_len].copy_from_slice(x);
    out[1 + coord_len + (coord_len - y.len())..].copy_from_slice(y);
    Some(out)
}

#[derive(Debug, Default)]
struct JwksCacheState {
    jwks_uri: Option<String>,
    keys: Vec<ParsedJwk>,
    fetched_at: Option<Instant>,
    last_forced_refresh: Option<Instant>,
}

/// Pure-Rust OpenID Connect JWT authenticator with Discovery, TTL JWKS cache,
/// and rate-limited automatic key-rotation refresh.
pub struct OidcAuthenticator {
    config: OidcConfig,
    normalized_issuer: String,
    http: reqwest::Client,
    cache: RwLock<JwksCacheState>,
    refresh_lock: Mutex<()>,
}

impl OidcAuthenticator {
    /// Builds a new `OidcAuthenticator` from `config`.
    ///
    /// Discovery and JWKS fetching happen lazily on first token verification (or proactively
    /// via [`Self::refresh_jwks`]) so `tachyk serve` can start even if the external OIDC
    /// provider is temporarily unreachable at boot.
    pub fn new(config: OidcConfig) -> Result<Self, OidcError> {
        config.validate()?;
        let normalized_issuer = normalize_issuer(&config.issuer_url);
        let http = build_http_client(config.ca_file.as_deref())?;
        Ok(Self {
            config,
            normalized_issuer,
            http,
            cache: RwLock::new(JwksCacheState::default()),
            refresh_lock: Mutex::new(()),
        })
    }

    /// Returns a reference to the active `OidcConfig`.
    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    /// Proactively runs OIDC Discovery (if needed) and refreshes the cached JWKS keyset.
    pub async fn refresh_jwks(&self) -> Result<usize, OidcError> {
        let _guard = self.refresh_lock.lock().await;
        self.refresh_jwks_locked(false).await
    }

    /// Verifies a raw OIDC JWT bearer token and extracts the authenticated `OidcIdentity`.
    pub async fn verify_token(&self, token: &str) -> Result<OidcIdentity, OidcError> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.verify_token_at(token, now_secs).await
    }

    /// Verifies a raw OIDC JWT bearer token against an explicit Unix timestamp (seconds).
    pub async fn verify_token_at(
        &self,
        token: &str,
        now_secs: i64,
    ) -> Result<OidcIdentity, OidcError> {
        let mut parts = token.split('.');
        let header_b64 = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OidcError::MalformedToken("missing header segment".to_string()))?;
        let payload_b64 = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OidcError::MalformedToken("missing payload segment".to_string()))?;
        let sig_b64 = parts
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OidcError::MalformedToken("missing signature segment".to_string()))?;
        if parts.next().is_some() {
            return Err(OidcError::MalformedToken(
                "JWT must contain exactly 3 segments".to_string(),
            ));
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|e| OidcError::MalformedToken(format!("invalid header base64url: {e}")))?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|e| OidcError::MalformedToken(format!("invalid header JSON: {e}")))?;
        let alg = JwtAlg::parse(&header.alg)?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| OidcError::MalformedToken(format!("invalid payload base64url: {e}")))?;
        let claims: Value = serde_json::from_slice(&payload_bytes)
            .map_err(|e| OidcError::MalformedToken(format!("invalid payload JSON: {e}")))?;
        if !claims.is_object() {
            return Err(OidcError::MalformedToken(
                "JWT payload must be a JSON object".to_string(),
            ));
        }

        // Fast-fail issuer check before any network JWKS refresh so tokens from other issuers
        // (such as local Kubernetes ServiceAccount JWTs) never trigger OIDC network traffic.
        let token_iss = claims
            .get("iss")
            .and_then(Value::as_str)
            .ok_or_else(|| OidcError::MissingClaim("iss".to_string()))?;
        if normalize_issuer(token_iss) != self.normalized_issuer {
            return Err(OidcError::IssuerMismatch {
                expected: self.config.issuer_url.clone(),
                actual: token_iss.to_string(),
            });
        }

        let signature = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|e| OidcError::MalformedToken(format!("invalid signature base64url: {e}")))?;
        let signing_input = format!("{header_b64}.{payload_b64}");

        self.verify_signature(
            alg,
            header.kid.as_deref(),
            signing_input.as_bytes(),
            &signature,
        )
        .await?;

        self.validate_and_extract_claims(&claims, token_iss, now_secs)
    }

    async fn verify_signature(
        &self,
        alg: JwtAlg,
        kid: Option<&str>,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), OidcError> {
        // 1. Ensure cache is populated and not TTL-expired.
        let needs_ttl_refresh = {
            let guard = self.cache.read().await;
            match guard.fetched_at {
                None => true,
                Some(ts) => ts.elapsed() >= self.config.jwks_cache_ttl,
            }
        };
        if needs_ttl_refresh {
            let _lock = self.refresh_lock.lock().await;
            let still_stale = {
                let guard = self.cache.read().await;
                match guard.fetched_at {
                    None => true,
                    Some(ts) => ts.elapsed() >= self.config.jwks_cache_ttl,
                }
            };
            if still_stale {
                self.refresh_jwks_locked(false).await?;
            }
        }

        // 2. Try verifying against currently cached keys.
        match self
            .try_verify_cached(alg, kid, signing_input, signature)
            .await
        {
            VerifyAttempt::Valid => return Ok(()),
            VerifyAttempt::InvalidSignature => {
                // A known key matched the token's kid (or algorithm) and signature verification
                // failed: reject immediately without consuming the forced-refresh rate-limit
                // budget reserved for genuine unknown-kid key rotations.
                return Err(OidcError::InvalidSignature);
            }
            VerifyAttempt::KeyNotFound => {
                // Unknown kid: rate-limited forced refresh to handle live key rotation.
                if !self.try_forced_refresh().await? {
                    return Err(OidcError::KeyNotFound(kid.map(str::to_string)));
                }
            }
        }

        // 3. Retry once after forced refresh.
        match self
            .try_verify_cached(alg, kid, signing_input, signature)
            .await
        {
            VerifyAttempt::Valid => Ok(()),
            VerifyAttempt::KeyNotFound => Err(OidcError::KeyNotFound(kid.map(str::to_string))),
            VerifyAttempt::InvalidSignature => Err(OidcError::InvalidSignature),
        }
    }

    async fn try_verify_cached(
        &self,
        alg: JwtAlg,
        kid: Option<&str>,
        signing_input: &[u8],
        signature: &[u8],
    ) -> VerifyAttempt {
        let guard = self.cache.read().await;
        let candidates: Vec<&ParsedJwk> = match kid {
            Some(target_kid) => guard
                .keys
                .iter()
                .filter(|k| k.kid.as_deref() == Some(target_kid) && k.matches_alg(alg))
                .collect(),
            None => guard.keys.iter().filter(|k| k.matches_alg(alg)).collect(),
        };
        if candidates.is_empty() {
            return VerifyAttempt::KeyNotFound;
        }
        if candidates
            .iter()
            .any(|k| k.verify(alg, signing_input, signature))
        {
            VerifyAttempt::Valid
        } else {
            VerifyAttempt::InvalidSignature
        }
    }

    async fn try_forced_refresh(&self) -> Result<bool, OidcError> {
        let _lock = self.refresh_lock.lock().await;
        let can_refresh = {
            let guard = self.cache.read().await;
            match guard.last_forced_refresh {
                None => true,
                Some(ts) => ts.elapsed() >= self.config.jwks_min_refresh_interval,
            }
        };
        if !can_refresh {
            return Ok(false);
        }
        self.refresh_jwks_locked(true).await?;
        Ok(true)
    }

    async fn refresh_jwks_locked(&self, is_forced: bool) -> Result<usize, OidcError> {
        let existing_jwks_uri = { self.cache.read().await.jwks_uri.clone() };
        let jwks_uri = match existing_jwks_uri {
            Some(uri) => uri,
            None => self.discover_jwks_uri().await?,
        };

        let resp = self
            .http
            .get(&jwks_uri)
            .send()
            .await
            .map_err(|e| OidcError::JwksFetch(format!("GET {jwks_uri}: {e}")))?;
        if !resp.status().is_success() {
            return Err(OidcError::JwksFetch(format!(
                "GET {jwks_uri} returned HTTP {}",
                resp.status()
            )));
        }
        let doc: JwkSetDocument = resp
            .json()
            .await
            .map_err(|e| OidcError::JwksFetch(format!("invalid JWKS JSON from {jwks_uri}: {e}")))?;
        let parsed: Vec<ParsedJwk> = doc.keys.iter().filter_map(ParsedJwk::from_entry).collect();
        let count = parsed.len();

        let now = Instant::now();
        let mut guard = self.cache.write().await;
        guard.jwks_uri = Some(jwks_uri);
        guard.keys = parsed;
        guard.fetched_at = Some(now);
        if is_forced {
            guard.last_forced_refresh = Some(now);
        }
        Ok(count)
    }

    async fn discover_jwks_uri(&self) -> Result<String, OidcError> {
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            self.normalized_issuer
        );
        let resp = self
            .http
            .get(&discovery_url)
            .send()
            .await
            .map_err(|e| OidcError::Discovery(format!("GET {discovery_url}: {e}")))?;
        if !resp.status().is_success() {
            return Err(OidcError::Discovery(format!(
                "GET {discovery_url} returned HTTP {}",
                resp.status()
            )));
        }
        let doc: OpenIdConfiguration = resp.json().await.map_err(|e| {
            OidcError::Discovery(format!(
                "invalid openid-configuration JSON from {discovery_url}: {e}"
            ))
        })?;
        if normalize_issuer(&doc.issuer) != self.normalized_issuer {
            return Err(OidcError::Discovery(format!(
                "discovery issuer mismatch: expected {}, got {}",
                self.config.issuer_url, doc.issuer
            )));
        }
        if doc.jwks_uri.trim().is_empty() {
            return Err(OidcError::Discovery(
                "openid-configuration missing jwks_uri".to_string(),
            ));
        }
        Ok(doc.jwks_uri)
    }

    fn validate_and_extract_claims(
        &self,
        claims: &Value,
        token_iss: &str,
        now_secs: i64,
    ) -> Result<OidcIdentity, OidcError> {
        // 1. Validate `aud` contains configured client_id.
        let audiences: Vec<String> = match claims.get("aud") {
            Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        };
        if !audiences.iter().any(|a| a == &self.config.client_id) {
            return Err(OidcError::AudienceMismatch {
                expected: self.config.client_id.clone(),
            });
        }

        // 2. Validate `exp` (required) and `nbf` (optional) with clock-skew tolerance.
        let exp = claims
            .get("exp")
            .and_then(Value::as_i64)
            .ok_or_else(|| OidcError::MissingClaim("exp".to_string()))?;
        if now_secs > exp.saturating_add(self.config.clock_skew_secs) {
            return Err(OidcError::TokenExpired);
        }
        if let Some(nbf) = claims.get("nbf").and_then(Value::as_i64)
            && now_secs.saturating_add(self.config.clock_skew_secs) < nbf
        {
            return Err(OidcError::TokenNotYetValid);
        }

        // 3. Validate all configured required claims.
        for (req_key, req_val) in &self.config.required_claims {
            let Some(val) = lookup_claim(claims, req_key) else {
                return Err(OidcError::MissingClaim(req_key.clone()));
            };
            if !claim_matches_value(val, req_val) {
                return Err(OidcError::RequiredClaimMismatch {
                    key: req_key.clone(),
                    expected: req_val.clone(),
                });
            }
        }

        // 4. Extract username claim.
        if self.config.username_claim == "email"
            && let Some(Value::Bool(false)) = claims.get("email_verified")
        {
            return Err(OidcError::EmailNotVerified);
        }
        let raw_username = lookup_claim(claims, &self.config.username_claim)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| OidcError::MissingClaim(self.config.username_claim.clone()))?;

        let username = match self.config.username_prefix.as_deref() {
            Some("-") | Some("") | None => raw_username.to_string(),
            Some(prefix) => format!("{prefix}{raw_username}"),
        };

        // 5. Extract groups claim (string array or single string).
        let mut groups = Vec::new();
        if let Some(ref gclaim) = self.config.groups_claim
            && let Some(val) = lookup_claim(claims, gclaim)
        {
            let prefix = self.config.groups_prefix.as_deref().unwrap_or("");
            match val {
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(g) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                            groups.push(format!("{prefix}{g}"));
                        }
                    }
                }
                Value::String(s) => {
                    let g = s.trim();
                    if !g.is_empty() {
                        groups.push(format!("{prefix}{g}"));
                    }
                }
                _ => {}
            }
        }

        let subject = claims
            .get("sub")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        Ok(OidcIdentity {
            username,
            groups,
            issuer: token_iss.to_string(),
            subject,
            audiences,
            raw_claims: claims.clone(),
        })
    }
}

enum VerifyAttempt {
    Valid,
    KeyNotFound,
    InvalidSignature,
}

fn normalize_issuer(issuer: &str) -> String {
    issuer.trim().trim_end_matches('/').to_string()
}

fn lookup_claim<'a>(claims: &'a Value, key: &str) -> Option<&'a Value> {
    if let Some(v) = claims.get(key) {
        return Some(v);
    }
    if key.contains('.') {
        let mut cur = claims;
        for part in key.split('.') {
            cur = cur.get(part)?;
        }
        return Some(cur);
    }
    None
}

fn claim_matches_value(val: &Value, expected: &str) -> bool {
    match val {
        Value::String(s) => s == expected,
        Value::Bool(b) => b.to_string() == expected,
        Value::Number(n) => n.to_string() == expected,
        Value::Array(arr) => arr.iter().any(|item| claim_matches_value(item, expected)),
        _ => false,
    }
}

fn build_http_client(ca_file: Option<&Path>) -> Result<reqwest::Client, OidcError> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(DEFAULT_HTTP_TIMEOUT)
        .timeout(DEFAULT_HTTP_TIMEOUT);
    if let Some(path) = ca_file {
        let pem = std::fs::read(path).map_err(|source| OidcError::CaFileRead {
            path: path.to_path_buf(),
            source,
        })?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|e| OidcError::CaParse(e.to_string()))?;
        if certs.is_empty() {
            return Err(OidcError::CaParse(
                "no PEM certificates found in CA bundle".to_string(),
            ));
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|e| OidcError::HttpClient(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize, PublicKeyComponents};
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
    };
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sign_rs256(kp: &RsaKeyPair, kid: &str, payload: &Value) -> String {
        let header = json!({ "alg": "RS256", "typ": "JWT", "kid": kid });
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let input = format!("{h}.{p}");
        let mut sig = vec![0u8; kp.public_modulus_len()];
        let rng = SystemRandom::new();
        kp.sign(&RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig)
            .unwrap();
        let s = URL_SAFE_NO_PAD.encode(&sig);
        format!("{input}.{s}")
    }

    fn rsa_jwk(kp: &RsaKeyPair, kid: &str) -> Value {
        let comps: PublicKeyComponents<Vec<u8>> = kp.public_key().into();
        json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": URL_SAFE_NO_PAD.encode(&comps.n),
            "e": URL_SAFE_NO_PAD.encode(&comps.e),
        })
    }

    fn sign_es256(kp: &EcdsaKeyPair, kid: &str, payload: &Value) -> String {
        let header = json!({ "alg": "ES256", "typ": "JWT", "kid": kid });
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let input = format!("{h}.{p}");
        let rng = SystemRandom::new();
        let sig = kp.sign(&rng, input.as_bytes()).unwrap();
        let s = URL_SAFE_NO_PAD.encode(sig.as_ref());
        format!("{input}.{s}")
    }

    fn es256_jwk(kp: &EcdsaKeyPair, kid: &str) -> Value {
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        json!({
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]),
        })
    }

    fn sign_eddsa(kp: &Ed25519KeyPair, kid: &str, payload: &Value) -> String {
        let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": kid });
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let input = format!("{h}.{p}");
        let sig = kp.sign(input.as_bytes());
        let s = URL_SAFE_NO_PAD.encode(sig.as_ref());
        format!("{input}.{s}")
    }

    fn ed25519_jwk(kp: &Ed25519KeyPair, kid: &str) -> Value {
        json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(kp.public_key().as_ref()),
        })
    }

    async fn spawn_mock_oidc(
        jwks_state: std::sync::Arc<RwLock<Value>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let issuer_clone = issuer.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let jwks_state = jwks_state.clone();
                let issuer = issuer_clone.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = match path {
                        "/.well-known/openid-configuration" => (
                            "200 OK",
                            serde_json::to_string(&json!({
                                "issuer": issuer,
                                "jwks_uri": format!("{issuer}/jwks.json"),
                            }))
                            .unwrap(),
                        ),
                        "/jwks.json" => {
                            let doc = jwks_state.read().await.clone();
                            ("200 OK", serde_json::to_string(&doc).unwrap())
                        }
                        _ => ("404 Not Found", "{}".to_string()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });
        (issuer, handle)
    }

    #[tokio::test]
    async fn oidc_verifies_rs256_es256_eddsa_and_rotates_keys() {
        let rng = SystemRandom::new();
        let rsa_kp = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let ec_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let ec_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, ec_pkcs8.as_ref()).unwrap();
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();

        let jwks = std::sync::Arc::new(RwLock::new(json!({
            "keys": [
                rsa_jwk(&rsa_kp, "rsa-1"),
                ed25519_jwk(&ed_kp, "ed-1"),
            ]
        })));
        let (issuer, server) = spawn_mock_oidc(jwks.clone()).await;

        let mut cfg = OidcConfig::new(&issuer, "tachyk-kubectl");
        cfg.username_claim = "email".to_string();
        cfg.username_prefix = Some("oidc:".to_string());
        cfg.groups_claim = Some("groups".to_string());
        cfg.groups_prefix = Some("oidc:".to_string());
        cfg.required_claims = vec![("tenant".to_string(), "acme".to_string())];
        cfg.jwks_min_refresh_interval = Duration::from_millis(10);

        let auth = OidcAuthenticator::new(cfg).unwrap();
        let now = 1_750_000_000i64;

        // 1. RS256 valid token
        let payload = json!({
            "iss": issuer,
            "sub": "u-100",
            "aud": ["tachyk-kubectl"],
            "email": "alice@acme.io",
            "email_verified": true,
            "groups": ["platform-admins", "sre"],
            "tenant": "acme",
            "exp": now + 600,
            "nbf": now - 10,
        });
        let tok_rsa = sign_rs256(&rsa_kp, "rsa-1", &payload);
        let id = auth.verify_token_at(&tok_rsa, now).await.unwrap();
        assert_eq!(id.username, "oidc:alice@acme.io");
        assert_eq!(id.groups, vec!["oidc:platform-admins", "oidc:sre"]);

        // 2. EdDSA valid token with single-string group claim
        let payload_ed = json!({
            "iss": issuer,
            "sub": "u-200",
            "aud": "tachyk-kubectl",
            "email": "bob@acme.io",
            "groups": "developers",
            "tenant": "acme",
            "exp": now + 600,
        });
        let tok_ed = sign_eddsa(&ed_kp, "ed-1", &payload_ed);
        let id_ed = auth.verify_token_at(&tok_ed, now).await.unwrap();
        assert_eq!(id_ed.username, "oidc:bob@acme.io");
        assert_eq!(id_ed.groups, vec!["oidc:developers"]);

        // 3. Key rotation: add ES256 key "ec-2" to JWKS and verify without restarting authenticator
        {
            let mut w = jwks.write().await;
            *w = json!({
                "keys": [
                    rsa_jwk(&rsa_kp, "rsa-1"),
                    es256_jwk(&ec_kp, "ec-2"),
                ]
            });
        }
        let tok_ec = sign_es256(&ec_kp, "ec-2", &payload);
        let id_ec = auth.verify_token_at(&tok_ec, now).await.unwrap();
        assert_eq!(id_ec.username, "oidc:alice@acme.io");

        // 4. Reject expired token (beyond clock skew)
        let expired_payload = json!({
            "iss": issuer,
            "sub": "u-100",
            "aud": "tachyk-kubectl",
            "email": "alice@acme.io",
            "tenant": "acme",
            "exp": now - 120,
        });
        let tok_exp = sign_rs256(&rsa_kp, "rsa-1", &expired_payload);
        assert!(matches!(
            auth.verify_token_at(&tok_exp, now).await,
            Err(OidcError::TokenExpired)
        ));

        // 5. Reject wrong audience
        let bad_aud_payload = json!({
            "iss": issuer,
            "sub": "u-100",
            "aud": "other-app",
            "email": "alice@acme.io",
            "tenant": "acme",
            "exp": now + 600,
        });
        let tok_aud = sign_rs256(&rsa_kp, "rsa-1", &bad_aud_payload);
        assert!(matches!(
            auth.verify_token_at(&tok_aud, now).await,
            Err(OidcError::AudienceMismatch { .. })
        ));

        // 6. Reject wrong issuer
        let bad_iss_payload = json!({
            "iss": "https://evil.example.com",
            "sub": "u-100",
            "aud": "tachyk-kubectl",
            "email": "alice@acme.io",
            "tenant": "acme",
            "exp": now + 600,
        });
        let tok_iss = sign_rs256(&rsa_kp, "rsa-1", &bad_iss_payload);
        assert!(matches!(
            auth.verify_token_at(&tok_iss, now).await,
            Err(OidcError::IssuerMismatch { .. })
        ));

        // 7. Reject missing required claim
        let missing_req_payload = json!({
            "iss": issuer,
            "sub": "u-100",
            "aud": "tachyk-kubectl",
            "email": "alice@acme.io",
            "exp": now + 600,
        });
        let tok_missing = sign_rs256(&rsa_kp, "rsa-1", &missing_req_payload);
        assert!(matches!(
            auth.verify_token_at(&tok_missing, now).await,
            Err(OidcError::MissingClaim(_))
        ));

        // 8. Reject tampered signature (flip first byte of decoded signature so base64url stays valid)
        let parts: Vec<&str> = tok_rsa.split('.').collect();
        let mut sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        sig_bytes[0] ^= 0xff;
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            URL_SAFE_NO_PAD.encode(&sig_bytes)
        );
        assert!(matches!(
            auth.verify_token_at(&tampered, now).await,
            Err(OidcError::InvalidSignature)
        ));

        // 9. Reject unverified email when username_claim == "email"
        let unverified_email = json!({
            "iss": issuer,
            "sub": "u-100",
            "aud": "tachyk-kubectl",
            "email": "alice@acme.io",
            "email_verified": false,
            "tenant": "acme",
            "exp": now + 600,
        });
        let tok_unverified = sign_rs256(&rsa_kp, "rsa-1", &unverified_email);
        assert!(matches!(
            auth.verify_token_at(&tok_unverified, now).await,
            Err(OidcError::EmailNotVerified)
        ));

        // 10. Reject not-yet-valid nbf token
        let future_nbf = json!({
            "iss": issuer,
            "sub": "u-100",
            "aud": "tachyk-kubectl",
            "email": "alice@acme.io",
            "tenant": "acme",
            "nbf": now + 300,
            "exp": now + 600,
        });
        let tok_nbf = sign_rs256(&rsa_kp, "rsa-1", &future_nbf);
        assert!(matches!(
            auth.verify_token_at(&tok_nbf, now).await,
            Err(OidcError::TokenNotYetValid)
        ));

        // 11. Reject alg=none immediately
        let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let none_pay = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let none_tok = format!("{none_hdr}.{none_pay}.sig");
        assert!(matches!(
            auth.verify_token_at(&none_tok, now).await,
            Err(OidcError::UnsupportedAlgorithm(_))
        ));

        server.abort();
    }

    #[tokio::test]
    async fn oidc_rate_limits_unknown_kid_jwks_refreshes() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let rsa_kp = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let jwks_hits = std::sync::Arc::new(AtomicUsize::new(0));
        let jwks_doc = json!({ "keys": [rsa_jwk(&rsa_kp, "k-1")] });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let issuer_clone = issuer.clone();
        let hits_clone = jwks_hits.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let issuer = issuer_clone.clone();
                let jwks_doc = jwks_doc.clone();
                let hits = hits_clone.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = match path {
                        "/.well-known/openid-configuration" => (
                            "200 OK",
                            serde_json::to_string(&json!({
                                "issuer": issuer,
                                "jwks_uri": format!("{issuer}/jwks.json"),
                            }))
                            .unwrap(),
                        ),
                        "/jwks.json" => {
                            hits.fetch_add(1, Ordering::SeqCst);
                            ("200 OK", serde_json::to_string(&jwks_doc).unwrap())
                        }
                        _ => ("404 Not Found", "{}".to_string()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mut cfg = OidcConfig::new(&issuer, "cli");
        cfg.jwks_min_refresh_interval = Duration::from_secs(60);
        let auth = OidcAuthenticator::new(cfg).unwrap();
        let now = 1_750_000_000i64;
        let payload = json!({
            "iss": issuer,
            "sub": "u-1",
            "aud": "cli",
            "exp": now + 300,
        });

        // Initial valid token warms cache (1 JWKS fetch).
        let valid_tok = sign_rs256(&rsa_kp, "k-1", &payload);
        auth.verify_token_at(&valid_tok, now).await.unwrap();
        assert_eq!(jwks_hits.load(Ordering::SeqCst), 1);

        // Storm of 5 unknown-kid tokens triggers at most 1 forced refresh within the rate-limit window.
        for i in 0..5 {
            let unknown_tok = sign_rs256(&rsa_kp, &format!("unknown-{i}"), &payload);
            assert!(matches!(
                auth.verify_token_at(&unknown_tok, now).await,
                Err(OidcError::KeyNotFound(_))
            ));
        }
        assert_eq!(jwks_hits.load(Ordering::SeqCst), 2);
        server.abort();
    }

    #[test]
    fn oidc_config_validation_and_required_claim_parsing() {
        assert_eq!(
            OidcConfig::parse_required_claim("tenant=acme").unwrap(),
            ("tenant".to_string(), "acme".to_string())
        );
        assert!(OidcConfig::parse_required_claim("missing-equals").is_err());
        assert!(OidcConfig::parse_required_claim("=empty-key").is_err());
        assert!(OidcConfig::new("not-a-url", "cid").validate().is_err());
        assert!(
            OidcConfig::new("https://idp.example.com", "")
                .validate()
                .is_err()
        );
    }
}
