//! Pure-Rust S3-compatible HTTP client with AWS Signature Version 4 (SigV4).
//!
//! Works with AWS S3, Cloudflare R2, Hetzner Object Storage, Scaleway Object Storage,
//! and MinIO over `reqwest` + `aws-lc-rs` HMAC-SHA256 + `sha2` without heavy SDK crates.

use aws_lc_rs::hmac;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HOST, HeaderMap, HeaderName, HeaderValue};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::BackupError;
use super::crypto::{hex_encode, sha256_hex, zeroize_bytes};

/// Parsed `s3://bucket/key` URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Location {
    pub bucket: String,
    pub key: String,
}

impl S3Location {
    /// Parses `s3://bucket` or `s3://bucket/prefix/key`.
    pub fn parse(uri: &str) -> Result<Self, BackupError> {
        let rest = uri
            .strip_prefix("s3://")
            .ok_or_else(|| BackupError::InvalidTarget(format!("not an s3:// URI: {uri}")))?;
        let (bucket, key) = match rest.split_once('/') {
            Some((b, k)) => (b.trim(), k.trim_start_matches('/')),
            None => (rest.trim(), ""),
        };
        if bucket.is_empty() || bucket.contains(' ') {
            return Err(BackupError::InvalidTarget(format!(
                "invalid S3 bucket in URI: {uri}"
            )));
        }
        Ok(Self {
            bucket: bucket.to_string(),
            key: key.to_string(),
        })
    }

    pub fn to_uri(&self) -> String {
        if self.key.is_empty() {
            format!("s3://{}", self.bucket)
        } else {
            format!("s3://{}/{}", self.bucket, self.key)
        }
    }
}

/// S3 access credentials with automatic zeroization and redacted `Debug`.
#[derive(Clone)]
pub struct S3Credentials {
    pub access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

impl Drop for S3Credentials {
    fn drop(&mut self) {
        // SAFETY: zeroize secret buffers before drop.
        zeroize_bytes(unsafe { self.secret_access_key.as_bytes_mut() });
        if let Some(tok) = &mut self.session_token {
            zeroize_bytes(unsafe { tok.as_bytes_mut() });
        }
    }
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

impl S3Credentials {
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        session_token: Option<String>,
    ) -> Result<Self, BackupError> {
        let access_key_id = access_key_id.into().trim().to_string();
        let secret_access_key = secret_access_key.into().trim().to_string();
        if access_key_id.is_empty() || secret_access_key.is_empty() {
            return Err(BackupError::Credentials(
                "S3 access key ID and secret access key must not be empty".into(),
            ));
        }
        let session_token = session_token.and_then(|s| {
            let t = s.trim().to_string();
            if t.is_empty() { None } else { Some(t) }
        });
        Ok(Self {
            access_key_id,
            secret_access_key,
            session_token,
        })
    }

    /// Resolves S3 credentials from an optional credentials file or environment variables.
    ///
    /// Order:
    /// 1. `credentials_file` (JSON or `KEY=VALUE` / INI format)
    /// 2. `TACHYK_S3_ACCESS_KEY_ID` / `TACHYK_S3_SECRET_ACCESS_KEY` / `TACHYK_S3_SESSION_TOKEN`
    /// 3. `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`
    pub fn resolve(credentials_file: Option<&Path>) -> Result<Self, BackupError> {
        if let Some(path) = credentials_file {
            return Self::from_file(path);
        }
        if let (Ok(ak), Ok(sk)) = (
            std::env::var("TACHYK_S3_ACCESS_KEY_ID"),
            std::env::var("TACHYK_S3_SECRET_ACCESS_KEY"),
        ) {
            let tok = std::env::var("TACHYK_S3_SESSION_TOKEN").ok();
            return Self::new(ak, sk, tok);
        }
        if let (Ok(ak), Ok(sk)) = (
            std::env::var("AWS_ACCESS_KEY_ID"),
            std::env::var("AWS_SECRET_ACCESS_KEY"),
        ) {
            let tok = std::env::var("AWS_SESSION_TOKEN").ok();
            return Self::new(ak, sk, tok);
        }
        Err(BackupError::Credentials(
            "no S3 credentials found (set AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY, TACHYK_S3_ACCESS_KEY_ID/TACHYK_S3_SECRET_ACCESS_KEY, or --s3-credentials-file)".into(),
        ))
    }

    /// Loads credentials from a JSON or INI/`KEY=VALUE` file.
    pub fn from_file(path: &Path) -> Result<Self, BackupError> {
        let content = fs::read_to_string(path)?;
        let trimmed = content.trim();
        if trimmed.starts_with('{') {
            #[derive(serde::Deserialize)]
            struct JsonCreds {
                #[serde(alias = "AWS_ACCESS_KEY_ID", alias = "aws_access_key_id")]
                access_key_id: String,
                #[serde(alias = "AWS_SECRET_ACCESS_KEY", alias = "aws_secret_access_key")]
                secret_access_key: String,
                #[serde(default, alias = "AWS_SESSION_TOKEN", alias = "aws_session_token")]
                session_token: Option<String>,
            }
            let parsed: JsonCreds = serde_json::from_str(trimmed).map_err(|e| {
                BackupError::Credentials(format!("invalid JSON credentials file: {e}"))
            })?;
            return Self::new(
                parsed.access_key_id,
                parsed.secret_access_key,
                parsed.session_token,
            );
        }

        let mut access_key = None;
        let mut secret_key = None;
        let mut session_token = None;
        for line in trimmed.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with(';') || l.starts_with('[') {
                continue;
            }
            if let Some((k, v)) = l.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                match key.as_str() {
                    "aws_access_key_id" | "tachyk_s3_access_key_id" | "access_key_id" => {
                        access_key = Some(val);
                    }
                    "aws_secret_access_key"
                    | "tachyk_s3_secret_access_key"
                    | "secret_access_key" => {
                        secret_key = Some(val);
                    }
                    "aws_session_token" | "tachyk_s3_session_token" | "session_token" => {
                        session_token = Some(val);
                    }
                    _ => {}
                }
            }
        }
        match (access_key, secret_key) {
            (Some(ak), Some(sk)) => Self::new(ak, sk, session_token),
            _ => Err(BackupError::Credentials(
                "credentials file missing access_key_id or secret_access_key".into(),
            )),
        }
    }

    pub fn secret_access_key(&self) -> &str {
        &self.secret_access_key
    }

    pub fn session_token(&self) -> Option<&str> {
        self.session_token.as_deref()
    }
}

/// Configuration for the S3-compatible SigV4 client.
#[derive(Debug, Clone)]
pub struct S3ClientConfig {
    /// Custom S3-compatible endpoint URL (e.g. `https://<acct>.r2.cloudflarestorage.com`,
    /// `https://fsn1.your-objectstorage.com`, `http://127.0.0.1:9000`).
    /// When `None`, defaults to AWS S3 `https://s3.<region>.amazonaws.com`.
    pub endpoint: Option<String>,
    /// AWS/S3 region (e.g. `us-east-1`, `auto`, `eu-central-1`, `fr-par`).
    pub region: String,
    /// When `true`, uses path-style URLs (`endpoint/bucket/key`); when `false`, uses
    /// virtual-hosted-style URLs (`bucket.endpoint/key`).
    /// Defaults to `true` when a custom `endpoint` is provided, `false` for default AWS S3.
    pub force_path_style: Option<bool>,
    /// Request timeout.
    pub timeout: Duration,
    /// Optional PEM bundle with additional CA certificates trusted for HTTPS S3
    /// endpoints, for example a private or self-signed CA. The certificates are
    /// trusted in addition to the built-in webpki roots and the operating system
    /// trust store. Certificate and hostname verification always stay enabled.
    pub ca_file: Option<PathBuf>,
}

impl Default for S3ClientConfig {
    fn default() -> Self {
        Self {
            endpoint: None,
            region: "us-east-1".to_string(),
            force_path_style: None,
            timeout: Duration::from_secs(120),
            ca_file: None,
        }
    }
}

/// Object Lock retention mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ObjectLockMode {
    /// Retention can be shortened or removed by users with special permission.
    Governance,
    /// Retention cannot be shortened or removed by anyone until it expires.
    Compliance,
}

impl ObjectLockMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Governance => "GOVERNANCE",
            Self::Compliance => "COMPLIANCE",
        }
    }

    /// Parses `GOVERNANCE` or `COMPLIANCE` (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, BackupError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GOVERNANCE" => Ok(Self::Governance),
            "COMPLIANCE" => Ok(Self::Compliance),
            other => Err(BackupError::InvalidRetention(format!(
                "unsupported object lock mode '{other}' (expected GOVERNANCE or COMPLIANCE)"
            ))),
        }
    }
}

impl std::fmt::Display for ObjectLockMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Object Lock retention applied to newly uploaded backup objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectLockRetention {
    pub mode: ObjectLockMode,
    /// Retain-until timestamp in Unix seconds (UTC).
    pub retain_until_unix_secs: u64,
}

impl ObjectLockRetention {
    /// Retention ending `days` days after `now_unix_secs`.
    pub fn for_days(mode: ObjectLockMode, days: u32, now_unix_secs: u64) -> Self {
        Self {
            mode,
            retain_until_unix_secs: now_unix_secs.saturating_add(u64::from(days) * 86_400),
        }
    }

    /// Retain-until timestamp formatted as `YYYY-MM-DDTHH:MM:SSZ`.
    pub fn retain_until_rfc3339(&self) -> String {
        let (y, m, d, hh, mm, ss) = unix_secs_to_utc(self.retain_until_unix_secs);
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
    }
}

/// Object Lock state reported by `HEAD` on an object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObjectLockStatus {
    pub mode: Option<String>,
    pub retain_until: Option<String>,
    pub legal_hold: bool,
}

impl ObjectLockStatus {
    /// True when a retention period is still active at `now_unix_secs` or a legal hold is on.
    pub fn is_locked_at(&self, now_unix_secs: u64) -> bool {
        if self.legal_hold {
            return true;
        }
        match self.retain_until.as_deref() {
            Some(until) => match super::retention::parse_utc_timestamp(until) {
                Some(t) => t > now_unix_secs,
                // Unparseable retention date: assume locked rather than risk deletion.
                None => true,
            },
            None => false,
        }
    }
}

/// Base64-encoded MD5 digest of `data` for the `Content-MD5` header.
///
/// MD5 is used only as the transport integrity checksum required by the S3
/// Object Lock upload API, never for security decisions.
pub(crate) fn content_md5_base64(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(md5(data))
}

/// MD5 digest (RFC 1321).
fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in chunk.as_chunks::<4>().0.iter().enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// Metadata returned by S3 `ListObjectsV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Object {
    pub key: String,
    pub size_bytes: u64,
    pub last_modified: String,
    pub etag: Option<String>,
}

/// Operating system CA bundle locations, checked in order when `SSL_CERT_FILE`
/// is not set.
const SYSTEM_CA_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Reads a PEM bundle and returns every certificate in it.
fn load_ca_bundle(path: &Path) -> Result<Vec<reqwest::Certificate>, BackupError> {
    let pem = fs::read(path).map_err(|e| {
        BackupError::S3(format!("failed to read S3 CA file {}: {e}", path.display()))
    })?;
    let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
        BackupError::S3(format!(
            "failed to parse S3 CA file {} as PEM certificates: {e}",
            path.display()
        ))
    })?;
    if certs.is_empty() {
        return Err(BackupError::S3(format!(
            "S3 CA file {} contains no PEM certificates",
            path.display()
        )));
    }
    Ok(certs)
}

/// Loads CA certificates from the operating system trust store so that private
/// CAs installed by the administrator are honored. Missing or unreadable stores
/// are ignored; the built-in webpki roots remain trusted either way.
fn system_root_certificates() -> Vec<reqwest::Certificate> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(file) = std::env::var_os("SSL_CERT_FILE").filter(|v| !v.is_empty()) {
        paths.push(PathBuf::from(file));
    }
    if let Some(dir) = std::env::var_os("SSL_CERT_DIR").filter(|v| !v.is_empty())
        && let Ok(entries) = fs::read_dir(PathBuf::from(dir))
    {
        paths.extend(entries.flatten().map(|e| e.path()));
    }
    if paths.is_empty()
        && let Some(bundle) = SYSTEM_CA_BUNDLES.iter().find(|p| Path::new(p).is_file())
    {
        paths.push(PathBuf::from(bundle));
    }
    let mut certs = Vec::new();
    for path in paths {
        if let Ok(pem) = fs::read(&path)
            && let Ok(mut parsed) = reqwest::Certificate::from_pem_bundle(&pem)
        {
            certs.append(&mut parsed);
        }
    }
    certs
}

/// Pure-Rust S3-compatible SigV4 client.
#[derive(Clone)]
pub struct S3Client {
    http: reqwest::Client,
    config: S3ClientConfig,
    credentials: S3Credentials,
}

impl fmt::Debug for S3Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Client")
            .field("endpoint", &self.config.endpoint)
            .field("region", &self.config.region)
            .field("force_path_style", &self.config.force_path_style)
            .field("credentials", &self.credentials)
            .finish()
    }
}

impl S3Client {
    pub fn new(config: S3ClientConfig, credentials: S3Credentials) -> Result<Self, BackupError> {
        let mut builder = reqwest::Client::builder().timeout(config.timeout);
        for cert in system_root_certificates() {
            builder = builder.add_root_certificate(cert);
        }
        if let Some(ca_file) = config.ca_file.as_deref() {
            for cert in load_ca_bundle(ca_file)? {
                builder = builder.add_root_certificate(cert);
            }
        }
        let http = builder
            .build()
            .map_err(|e| BackupError::S3(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            http,
            config,
            credentials,
        })
    }

    /// Uploads an object to `s3://<bucket>/<key>`.
    pub async fn put_object(
        &self,
        bucket: &str,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
    ) -> Result<(), BackupError> {
        let (url, host, canonical_uri) = self.build_url(bucket, key)?;
        let query = BTreeMap::new();
        let headers = self.sign_request(
            "PUT",
            &host,
            &canonical_uri,
            &query,
            &body,
            Some(content_type),
            SystemTime::now(),
        )?;
        let resp = self
            .http
            .put(&url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| BackupError::S3(format!("PUT {key} failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(BackupError::S3(format!(
                "S3 PUT {bucket}/{key} returned HTTP {status}: {}",
                truncate_error(&err_body)
            )));
        }
        Ok(())
    }

    /// Downloads an object from `s3://<bucket>/<key>`.
    pub async fn get_object(&self, bucket: &str, key: &str) -> Result<Vec<u8>, BackupError> {
        let (url, host, canonical_uri) = self.build_url(bucket, key)?;
        let query = BTreeMap::new();
        let headers = self.sign_request(
            "GET",
            &host,
            &canonical_uri,
            &query,
            &[],
            None,
            SystemTime::now(),
        )?;
        let resp = self
            .http
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| BackupError::S3(format!("GET {key} failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(BackupError::S3(format!(
                "S3 GET {bucket}/{key} returned HTTP {status}: {}",
                truncate_error(&err_body)
            )));
        }
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| BackupError::S3(format!("failed reading GET {key} body: {e}")))
    }

    /// Deletes an object from `s3://<bucket>/<key>`.
    pub async fn delete_object(&self, bucket: &str, key: &str) -> Result<(), BackupError> {
        let (url, host, canonical_uri) = self.build_url(bucket, key)?;
        let query = BTreeMap::new();
        let headers = self.sign_request(
            "DELETE",
            &host,
            &canonical_uri,
            &query,
            &[],
            None,
            SystemTime::now(),
        )?;
        let resp = self
            .http
            .delete(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| BackupError::S3(format!("DELETE {key} failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() && status.as_u16() != 404 {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(BackupError::S3(format!(
                "S3 DELETE {bucket}/{key} returned HTTP {status}: {}",
                truncate_error(&err_body)
            )));
        }
        Ok(())
    }

    /// Sends a signed request for `bucket`/`key` with an optional subresource query
    /// (for example `object-lock` or `retention`) and returns `(status, headers, body)`.
    async fn request_raw(
        &self,
        method: &str,
        bucket: &str,
        key: &str,
        subresource: Option<&str>,
    ) -> Result<(reqwest::StatusCode, HeaderMap, String), BackupError> {
        let (base_url, host, canonical_uri) = self.build_url(bucket, key)?;
        let mut query = BTreeMap::new();
        if let Some(sub) = subresource {
            query.insert(sub.to_string(), String::new());
        }
        let url = if query.is_empty() {
            base_url
        } else {
            format!("{base_url}?{}", encode_canonical_query(&query))
        };
        let headers = self.sign_request(
            method,
            &host,
            &canonical_uri,
            &query,
            &[],
            None,
            SystemTime::now(),
        )?;
        let builder = match method {
            "HEAD" => self.http.head(&url),
            _ => self.http.get(&url),
        };
        let resp = builder
            .headers(headers)
            .send()
            .await
            .map_err(|e| BackupError::S3(format!("{method} {url} failed: {e}")))?;
        let status = resp.status();
        let resp_headers = resp.headers().clone();
        let body = resp.text().await.unwrap_or_default();
        Ok((status, resp_headers, body))
    }

    /// Returns `true` when the bucket has S3 Object Lock enabled
    /// (`GET /<bucket>?object-lock`).
    pub async fn bucket_object_lock_enabled(&self, bucket: &str) -> Result<bool, BackupError> {
        let (status, _, body) = self
            .request_raw("GET", bucket, "", Some("object-lock"))
            .await?;
        if status.is_success() {
            let enabled = extract_xml_tag(&body, "ObjectLockEnabled")
                .map(|v| v.trim().eq_ignore_ascii_case("Enabled"))
                // Some S3-compatible servers return an empty configuration document
                // for lock-enabled buckets; a successful response without an explicit
                // "Disabled" marker is treated as enabled.
                .unwrap_or(!body.contains("Disabled"));
            return Ok(enabled);
        }
        if status.as_u16() == 404
            || body.contains("ObjectLockConfigurationNotFoundError")
            || body.contains("ObjectLockConfigurationNotFound")
        {
            return Ok(false);
        }
        Err(BackupError::S3(format!(
            "S3 GET {bucket}?object-lock returned HTTP {status}: {}",
            truncate_error(&body)
        )))
    }

    /// Fails with a clear error when `bucket` does not have Object Lock enabled.
    pub async fn ensure_bucket_object_lock(&self, bucket: &str) -> Result<(), BackupError> {
        if self.bucket_object_lock_enabled(bucket).await? {
            Ok(())
        } else {
            Err(BackupError::ObjectLockNotEnabled(bucket.to_string()))
        }
    }

    /// Reads the Object Lock state of the current version of an object via `HEAD`.
    pub async fn object_lock_status(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<ObjectLockStatus, BackupError> {
        let (status, headers, body) = self.request_raw("HEAD", bucket, key, None).await?;
        if !status.is_success() {
            if status.as_u16() == 404 {
                return Ok(ObjectLockStatus::default());
            }
            return Err(BackupError::S3(format!(
                "S3 HEAD {bucket}/{key} returned HTTP {status}: {}",
                truncate_error(&body)
            )));
        }
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        Ok(ObjectLockStatus {
            mode: header("x-amz-object-lock-mode"),
            retain_until: header("x-amz-object-lock-retain-until-date"),
            legal_hold: header("x-amz-object-lock-legal-hold")
                .is_some_and(|v| v.eq_ignore_ascii_case("ON")),
        })
    }

    /// Uploads an object with an Object Lock retention period
    /// (`x-amz-object-lock-mode`, `x-amz-object-lock-retain-until-date`).
    ///
    /// A `Content-MD5` header is included because S3 requires `Content-MD5` or a
    /// checksum header on uploads that configure Object Lock retention.
    pub async fn put_object_with_lock(
        &self,
        bucket: &str,
        key: &str,
        body: Vec<u8>,
        content_type: &str,
        lock: &ObjectLockRetention,
    ) -> Result<(), BackupError> {
        let (url, host, canonical_uri) = self.build_url(bucket, key)?;
        let query = BTreeMap::new();
        let extra = vec![
            ("content-md5", content_md5_base64(&body)),
            ("x-amz-object-lock-mode", lock.mode.as_str().to_string()),
            (
                "x-amz-object-lock-retain-until-date",
                lock.retain_until_rfc3339(),
            ),
        ];
        let headers = self.sign_request_with_headers(
            "PUT",
            &host,
            &canonical_uri,
            &query,
            &body,
            Some(content_type),
            &extra,
            SystemTime::now(),
        )?;
        let resp = self
            .http
            .put(&url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| BackupError::S3(format!("PUT {key} failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = resp.text().await.unwrap_or_default();
            return Err(BackupError::S3(format!(
                "S3 PUT {bucket}/{key} with object lock returned HTTP {status}: {}",
                truncate_error(&err_body)
            )));
        }
        Ok(())
    }

    /// Lists all objects under `prefix` using S3 `ListObjectsV2` with automatic pagination.
    pub async fn list_objects(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<S3Object>, BackupError> {
        let mut all = Vec::new();
        let mut continuation: Option<String> = None;
        loop {
            let (base_url, host, canonical_uri) = self.build_url(bucket, "")?;
            let mut query = BTreeMap::new();
            query.insert("list-type".to_string(), "2".to_string());
            if !prefix.is_empty() {
                query.insert("prefix".to_string(), prefix.to_string());
            }
            if let Some(tok) = &continuation {
                query.insert("continuation-token".to_string(), tok.clone());
            }
            let canonical_qs = encode_canonical_query(&query);
            let full_url = format!("{base_url}?{canonical_qs}");
            let headers = self.sign_request(
                "GET",
                &host,
                &canonical_uri,
                &query,
                &[],
                None,
                SystemTime::now(),
            )?;
            let resp = self
                .http
                .get(&full_url)
                .headers(headers)
                .send()
                .await
                .map_err(|e| BackupError::S3(format!("LIST {bucket} failed: {e}")))?;
            let status = resp.status();
            let xml = resp
                .text()
                .await
                .map_err(|e| BackupError::S3(format!("failed reading LIST body: {e}")))?;
            if !status.is_success() {
                return Err(BackupError::S3(format!(
                    "S3 LIST {bucket} returned HTTP {status}: {}",
                    truncate_error(&xml)
                )));
            }
            let (mut page, next_token) = parse_list_objects_v2_xml(&xml)?;
            all.append(&mut page);
            match next_token {
                Some(tok) if !tok.is_empty() => continuation = Some(tok),
                _ => break,
            }
        }
        Ok(all)
    }

    /// Builds `(full_url_without_query, host_header, canonical_uri)` supporting both
    /// path-style and virtual-hosted-style addressing.
    pub(crate) fn build_url(
        &self,
        bucket: &str,
        key: &str,
    ) -> Result<(String, String, String), BackupError> {
        let use_path_style = self
            .config
            .force_path_style
            .unwrap_or(self.config.endpoint.is_some());
        let raw_endpoint = match &self.config.endpoint {
            Some(ep) => ep.trim_end_matches('/').to_string(),
            None => format!("https://s3.{}.amazonaws.com", self.config.region),
        };
        let (scheme, authority) = raw_endpoint
            .split_once("://")
            .ok_or_else(|| BackupError::S3(format!("invalid S3 endpoint URL: {raw_endpoint}")))?;
        let authority = authority.split('/').next().unwrap_or(authority);
        if authority.is_empty() {
            return Err(BackupError::S3(format!(
                "missing host in S3 endpoint URL: {raw_endpoint}"
            )));
        }

        let clean_key = key.trim_start_matches('/');
        if use_path_style {
            let canonical_uri = if clean_key.is_empty() {
                format!("/{}", uri_encode_segment(bucket))
            } else {
                format!(
                    "/{}/{}",
                    uri_encode_segment(bucket),
                    uri_encode_path(clean_key)
                )
            };
            let url = format!("{scheme}://{authority}{canonical_uri}");
            Ok((url, authority.to_string(), canonical_uri))
        } else {
            let vhost = format!("{bucket}.{authority}");
            let canonical_uri = if clean_key.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", uri_encode_path(clean_key))
            };
            let url = format!("{scheme}://{vhost}{canonical_uri}");
            Ok((url, vhost, canonical_uri))
        }
    }

    /// Computes AWS Signature Version 4 headers for a single S3 request.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sign_request(
        &self,
        method: &str,
        host: &str,
        canonical_uri: &str,
        query: &BTreeMap<String, String>,
        payload: &[u8],
        content_type: Option<&str>,
        now: SystemTime,
    ) -> Result<HeaderMap, BackupError> {
        self.sign_request_with_headers(
            method,
            host,
            canonical_uri,
            query,
            payload,
            content_type,
            &[],
            now,
        )
    }

    /// Like [`Self::sign_request`], additionally signing the given extra headers
    /// (for example `content-md5` or `x-amz-object-lock-*`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sign_request_with_headers(
        &self,
        method: &str,
        host: &str,
        canonical_uri: &str,
        query: &BTreeMap<String, String>,
        payload: &[u8],
        content_type: Option<&str>,
        extra_headers: &[(&str, String)],
        now: SystemTime,
    ) -> Result<HeaderMap, BackupError> {
        let (amz_date, date_stamp) = format_amz_timestamps(now);
        let payload_hash = sha256_hex(payload);

        let mut canonical_headers_map: BTreeMap<String, String> = BTreeMap::new();
        canonical_headers_map.insert("host".to_string(), host.to_string());
        canonical_headers_map.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
        canonical_headers_map.insert("x-amz-date".to_string(), amz_date.clone());
        if let Some(tok) = self.credentials.session_token() {
            canonical_headers_map.insert("x-amz-security-token".to_string(), tok.to_string());
        }
        for (k, v) in extra_headers {
            canonical_headers_map.insert(k.to_ascii_lowercase(), v.trim().to_string());
        }

        let mut canonical_headers = String::new();
        let mut signed_headers_list = Vec::with_capacity(canonical_headers_map.len());
        for (k, v) in &canonical_headers_map {
            canonical_headers.push_str(k);
            canonical_headers.push(':');
            canonical_headers.push_str(v.trim());
            canonical_headers.push('\n');
            signed_headers_list.push(k.as_str());
        }
        let signed_headers = signed_headers_list.join(";");
        let canonical_qs = encode_canonical_query(query);

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_qs}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.config.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let signing_key = derive_sigv4_signing_key(
            self.credentials.secret_access_key(),
            &date_stamp,
            &self.config.region,
            "s3",
        );
        let sig_tag = hmac_sha256(&signing_key, string_to_sign.as_bytes());
        let signature = hex_encode(sig_tag.as_ref());

        let auth_value = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.credentials.access_key_id
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            HOST,
            HeaderValue::from_str(host)
                .map_err(|e| BackupError::S3(format!("invalid Host header: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&amz_date)
                .map_err(|e| BackupError::S3(format!("invalid x-amz-date header: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(&payload_hash)
                .map_err(|e| BackupError::S3(format!("invalid x-amz-content-sha256: {e}")))?,
        );
        if let Some(tok) = self.credentials.session_token() {
            headers.insert(
                HeaderName::from_static("x-amz-security-token"),
                HeaderValue::from_str(tok)
                    .map_err(|e| BackupError::S3(format!("invalid security token header: {e}")))?,
            );
        }
        if let Some(ct) = content_type {
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_str(ct)
                    .map_err(|e| BackupError::S3(format!("invalid content-type header: {e}")))?,
            );
        }
        for (k, v) in extra_headers {
            let name = HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes())
                .map_err(|e| BackupError::S3(format!("invalid header name {k}: {e}")))?;
            let value = HeaderValue::from_str(v.trim())
                .map_err(|e| BackupError::S3(format!("invalid {k} header: {e}")))?;
            headers.insert(name, value);
        }
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&auth_value)
                .map_err(|e| BackupError::S3(format!("invalid Authorization header: {e}")))?,
        );
        Ok(headers)
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> hmac::Tag {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data)
}

pub(crate) fn derive_sigv4_signing_key(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Vec<u8> {
    let mut initial = Vec::with_capacity(4 + secret_key.len());
    initial.extend_from_slice(b"AWS4");
    initial.extend_from_slice(secret_key.as_bytes());
    let k_date = hmac_sha256(&initial, date_stamp.as_bytes());
    zeroize_bytes(&mut initial);
    let k_region = hmac_sha256(k_date.as_ref(), region.as_bytes());
    let k_service = hmac_sha256(k_region.as_ref(), service.as_bytes());
    let k_signing = hmac_sha256(k_service.as_ref(), b"aws4_request");
    k_signing.as_ref().to_vec()
}

/// Formats `SystemTime` as `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` in UTC using pure integer arithmetic.
pub(crate) fn format_amz_timestamps(time: SystemTime) -> (String, String) {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (year, month, day, hour, minute, second) = unix_secs_to_utc(secs);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (amz_date, date_stamp)
}

/// Converts Unix epoch seconds to UTC `(year, month, day, hour, minute, second)`
/// via Howard Hinnant's civil-from-days algorithm.
pub(crate) fn unix_secs_to_utc(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = (rem / 3600) as u32;
    let minute = ((rem % 3600) / 60) as u32;
    let second = (rem % 60) as u32;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m, d, hour, minute, second)
}

fn encode_canonical_query(query: &BTreeMap<String, String>) -> String {
    query
        .iter()
        .map(|(k, v)| format!("{}={}", uri_encode_segment(k), uri_encode_segment(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn uri_encode_path(path: &str) -> String {
    path.split('/')
        .map(uri_encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn uri_encode_segment(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn truncate_error(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() <= 256 {
        trimmed.to_string()
    } else {
        format!("{}...", &trimmed[..256])
    }
}

/// Parses an S3 `ListObjectsV2` XML response into `(objects, next_continuation_token)`.
pub(crate) fn parse_list_objects_v2_xml(
    xml: &str,
) -> Result<(Vec<S3Object>, Option<String>), BackupError> {
    let mut objects = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Contents>") {
        let after_start = &rest[start + "<Contents>".len()..];
        let Some(end) = after_start.find("</Contents>") else {
            return Err(BackupError::S3(
                "malformed ListObjectsV2 XML: unclosed <Contents>".into(),
            ));
        };
        let block = &after_start[..end];
        let key = xml_unescape(
            extract_xml_tag(block, "Key")
                .ok_or_else(|| BackupError::S3("ListObjectsV2 <Contents> missing <Key>".into()))?,
        );
        let size_bytes = extract_xml_tag(block, "Size")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let last_modified = extract_xml_tag(block, "LastModified")
            .map(xml_unescape)
            .unwrap_or_default();
        let etag =
            extract_xml_tag(block, "ETag").map(|s| xml_unescape(s).trim_matches('"').to_string());
        objects.push(S3Object {
            key,
            size_bytes,
            last_modified,
            etag,
        });
        rest = &after_start[end + "</Contents>".len()..];
    }

    let is_truncated =
        extract_xml_tag(xml, "IsTruncated").is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    let next_token = if is_truncated {
        extract_xml_tag(xml, "NextContinuationToken").map(xml_unescape)
    } else {
        None
    };
    Ok((objects, next_token))
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(&xml[start..start + end])
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod md5_tests {
    use super::content_md5_base64;

    #[test]
    fn content_md5_matches_rfc_1321_vectors() {
        assert_eq!(content_md5_base64(b""), "1B2M2Y8AsgTpgAmY7PhCfg==");
        assert_eq!(content_md5_base64(b"abc"), "kAFQmDzST7DWlj99KOF/cg==");
        assert_eq!(
            content_md5_base64(b"The quick brown fox jumps over the lazy dog"),
            "nhB9nTcrtoJr2B01QqQZ1g=="
        );
        assert_eq!(
            content_md5_base64(&[b'x'; 1000]),
            "OYUz1IER6fZksfZMsQxLYw=="
        );
    }
}
