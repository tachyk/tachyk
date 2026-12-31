//! External HashiCorp Vault Transit KMS backend (`VaultTransitKms`) and
//! environment-based KMS provider selection (`kms_from_env`).
//!
//! DEKs are wrapped/unwrapped via Vault Transit (`POST /v1/{mount}/encrypt/{key}`
//! and `POST /v1/{mount}/decrypt/{key}`) only on WAL segment open, snapshot save,
//! and startup recovery — never on the per-write hot path.

use crate::kms::{KEY_LEN, KmsError, KmsProvider, LocalKekProvider, WrappedDek, ZeroizingKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use crossbeam_channel::{Sender, bounded};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Default Vault Transit mount path.
pub const DEFAULT_VAULT_MOUNT: &str = "transit";

/// Default HTTP request timeout for Vault Transit API calls.
pub const DEFAULT_VAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for connecting to a HashiCorp Vault Transit secrets engine.
#[derive(Clone)]
pub struct VaultTransitConfig {
    /// Base URL of the Vault server, e.g. `https://vault.internal:8200`.
    pub addr: String,
    /// Vault authentication token sent in `X-Vault-Token`.
    pub token: String,
    /// Transit key name used for wrapping new DEKs.
    pub key_name: String,
    /// Transit mount path (defaults to `"transit"`).
    pub mount: String,
    /// Optional Vault Enterprise namespace sent in `X-Vault-Namespace`.
    pub namespace: Option<String>,
    /// Optional PEM-encoded root CA certificate for verifying Vault's TLS endpoint.
    pub ca_cert_pem: Option<String>,
    /// Per-request HTTP timeout.
    pub timeout: Duration,
}

impl fmt::Debug for VaultTransitConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultTransitConfig")
            .field("addr", &self.addr)
            .field("token", &"<redacted>")
            .field("key_name", &self.key_name)
            .field("mount", &self.mount)
            .field("namespace", &self.namespace)
            .field("has_ca_cert", &self.ca_cert_pem.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl VaultTransitConfig {
    /// Creates a minimal Vault Transit config with default mount (`"transit"`) and 5s timeout.
    pub fn new(
        addr: impl Into<String>,
        token: impl Into<String>,
        key_name: impl Into<String>,
    ) -> Self {
        Self {
            addr: addr.into(),
            token: token.into(),
            key_name: key_name.into(),
            mount: DEFAULT_VAULT_MOUNT.to_string(),
            namespace: None,
            ca_cert_pem: None,
            timeout: DEFAULT_VAULT_TIMEOUT,
        }
    }
}

#[derive(Serialize)]
struct EncryptRequest<'a> {
    plaintext: &'a str,
}

#[derive(Deserialize)]
struct EncryptResponse {
    data: EncryptData,
}

#[derive(Deserialize)]
struct EncryptData {
    ciphertext: String,
}

#[derive(Serialize)]
struct DecryptRequest<'a> {
    ciphertext: &'a str,
}

#[derive(Deserialize)]
struct DecryptResponse {
    data: DecryptData,
}

#[derive(Deserialize)]
struct DecryptData {
    plaintext: String,
}

enum VaultOp {
    Encrypt {
        key_name: String,
        plaintext_b64: String,
        reply: Sender<Result<String, KmsError>>,
    },
    Decrypt {
        key_name: String,
        ciphertext: String,
        reply: Sender<Result<String, KmsError>>,
    },
}

/// HashiCorp Vault Transit implementation of `KmsProvider`.
///
/// Uses an internal dedicated single-threaded Tokio worker so synchronous
/// `KmsProvider` calls work safely both outside and inside existing Tokio runtimes.
pub struct VaultTransitKms {
    addr: String,
    mount: String,
    key_name: String,
    tx: Option<Sender<VaultOp>>,
    worker: Option<JoinHandle<()>>,
}

impl fmt::Debug for VaultTransitKms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultTransitKms")
            .field("addr", &self.addr)
            .field("mount", &self.mount)
            .field("key_name", &self.key_name)
            .finish()
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_blocked_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast();
            }
            let segs = v6.segments();
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_aws_imds_v6 = segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            is_link_local || is_aws_imds_v6 || v6.is_unspecified() || v6.is_multicast()
        }
    }
}

fn validate_vault_addr_inner(raw: &str, label: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} URL must not be empty"));
    }
    if trimmed.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
        return Err(format!("{label} URL must not contain control characters"));
    }
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| format!("{label} URL must start with https:// (or http:// for loopback)"))?;
    let scheme_lc = scheme.to_ascii_lowercase();
    if scheme_lc != "https" && scheme_lc != "http" {
        return Err(format!("{label} URL scheme '{scheme}' is not permitted"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(format!("{label} URL must include a host"));
    }
    if authority.contains('@') {
        return Err(format!("{label} URL must not contain embedded credentials"));
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        after_bracket
            .split_once(']')
            .map(|(h, _)| h)
            .ok_or_else(|| format!("{label} URL has malformed IPv6 host"))?
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(format!("{label} URL host must not be empty"));
    }
    if host.eq_ignore_ascii_case("metadata.google.internal")
        || host.eq_ignore_ascii_case("metadata.goog")
        || host.eq_ignore_ascii_case("instance-data")
    {
        return Err(format!("{label} URL host '{host}' is blocked"));
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>()
        && is_blocked_ip(ip)
    {
        return Err(format!(
            "{label} URL IP '{ip}' is blocked (link-local/IMDS/unspecified)"
        ));
    }
    if scheme_lc == "http" && !is_loopback_host(host) {
        return Err(format!(
            "{label} URL must use https:// for non-loopback host '{host}'"
        ));
    }
    Ok(())
}

fn validate_vault_addr(addr: &str) -> Result<(), String> {
    validate_vault_addr_inner(addr, "vault")
}

impl VaultTransitKms {
    /// Constructs a new Vault Transit KMS client and starts its internal HTTP worker thread.
    pub fn new(config: VaultTransitConfig) -> Result<Self, KmsError> {
        let addr = config.addr.trim().trim_end_matches('/').to_string();
        if addr.is_empty() {
            return Err(KmsError::Provider("vault addr must not be empty".into()));
        }
        validate_vault_addr(&addr).map_err(KmsError::Provider)?;
        if config.token.trim().is_empty() {
            return Err(KmsError::Provider("vault token must not be empty".into()));
        }
        let key_name = config.key_name.trim().to_string();
        if key_name.is_empty() {
            return Err(KmsError::EmptyKeyId);
        }
        let mount = config.mount.trim().trim_matches('/').to_string();
        if mount.is_empty() {
            return Err(KmsError::Provider("vault mount must not be empty".into()));
        }

        let mut builder = reqwest::Client::builder()
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(ref pem) = config.ca_cert_pem {
            let cert = reqwest::Certificate::from_pem(pem.as_bytes())
                .map_err(|e| KmsError::Provider(format!("invalid vault CA PEM: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }
        let client = builder
            .build()
            .map_err(|e| KmsError::Provider(format!("failed to build vault HTTP client: {e}")))?;

        let (tx, rx) = bounded::<VaultOp>(32);
        let addr_bg = addr.clone();
        let mount_bg = mount.clone();
        let token_bg = config.token;
        let namespace_bg = config.namespace;

        let worker = thread::Builder::new()
            .name("tachyk-vault-kms".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("vault kms tokio runtime");

                while let Ok(op) = rx.recv() {
                    match op {
                        VaultOp::Encrypt {
                            key_name,
                            plaintext_b64,
                            reply,
                        } => {
                            let url = format!("{addr_bg}/v1/{mount_bg}/encrypt/{key_name}");
                            let res = rt.block_on(vault_encrypt(
                                &client,
                                &url,
                                &token_bg,
                                namespace_bg.as_deref(),
                                &plaintext_b64,
                            ));
                            let _ = reply.send(res);
                        }
                        VaultOp::Decrypt {
                            key_name,
                            ciphertext,
                            reply,
                        } => {
                            let url = format!("{addr_bg}/v1/{mount_bg}/decrypt/{key_name}");
                            let res = rt.block_on(vault_decrypt(
                                &client,
                                &url,
                                &token_bg,
                                namespace_bg.as_deref(),
                                &ciphertext,
                            ));
                            let _ = reply.send(res);
                        }
                    }
                }
            })
            .map_err(|e| KmsError::Provider(format!("failed to spawn vault worker: {e}")))?;

        Ok(Self {
            addr,
            mount,
            key_name,
            tx: Some(tx),
            worker: Some(worker),
        })
    }
}

impl Drop for VaultTransitKms {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

impl KmsProvider for VaultTransitKms {
    fn key_id(&self) -> String {
        self.key_name.clone()
    }

    fn wrap_dek(&self, dek: &[u8; KEY_LEN]) -> Result<WrappedDek, KmsError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| KmsError::Provider("vault worker shut down".into()))?;
        let plaintext_b64 = B64.encode(dek);
        let (reply_tx, reply_rx) = bounded(1);
        tx.send(VaultOp::Encrypt {
            key_name: self.key_name.clone(),
            plaintext_b64,
            reply: reply_tx,
        })
        .map_err(|_| KmsError::Provider("vault worker channel closed".into()))?;

        let ciphertext = reply_rx
            .recv()
            .map_err(|_| KmsError::Provider("vault worker dropped reply".into()))??;

        Ok(WrappedDek {
            key_id: self.key_name.clone(),
            ciphertext: ciphertext.into_bytes(),
        })
    }

    fn unwrap_dek(&self, wrapped: &WrappedDek) -> Result<ZeroizingKey, KmsError> {
        let tx = self
            .tx
            .as_ref()
            .ok_or_else(|| KmsError::Provider("vault worker shut down".into()))?;
        let ciphertext = String::from_utf8(wrapped.ciphertext.clone()).map_err(|_| {
            KmsError::Provider("wrapped DEK ciphertext is not valid UTF-8 Vault token".into())
        })?;
        let key_name = if wrapped.key_id.is_empty() {
            self.key_name.clone()
        } else {
            wrapped.key_id.clone()
        };

        let (reply_tx, reply_rx) = bounded(1);
        tx.send(VaultOp::Decrypt {
            key_name,
            ciphertext,
            reply: reply_tx,
        })
        .map_err(|_| KmsError::Provider("vault worker channel closed".into()))?;

        let plaintext_b64 = reply_rx
            .recv()
            .map_err(|_| KmsError::Provider("vault worker dropped reply".into()))??;

        let raw = B64
            .decode(plaintext_b64.trim())
            .map_err(|e| KmsError::Provider(format!("invalid base64 plaintext from vault: {e}")))?;
        if raw.len() != KEY_LEN {
            return Err(KmsError::InvalidKeyLength);
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&raw);
        Ok(ZeroizingKey::new(key))
    }
}

async fn vault_encrypt(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    namespace: Option<&str>,
    plaintext_b64: &str,
) -> Result<String, KmsError> {
    let mut req = client
        .post(url)
        .header("X-Vault-Token", token)
        .json(&EncryptRequest {
            plaintext: plaintext_b64,
        });
    if let Some(ns) = namespace {
        req = req.header("X-Vault-Namespace", ns);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| KmsError::Provider(format!("vault encrypt request failed: {e}")))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(KmsError::Provider(format!(
            "vault encrypt returned HTTP {status}: {}",
            truncate_err(&body)
        )));
    }
    let parsed: EncryptResponse = resp
        .json()
        .await
        .map_err(|e| KmsError::Provider(format!("invalid vault encrypt response JSON: {e}")))?;
    if parsed.data.ciphertext.is_empty() {
        return Err(KmsError::Provider(
            "vault encrypt returned empty ciphertext".into(),
        ));
    }
    Ok(parsed.data.ciphertext)
}

async fn vault_decrypt(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    namespace: Option<&str>,
    ciphertext: &str,
) -> Result<String, KmsError> {
    let mut req = client
        .post(url)
        .header("X-Vault-Token", token)
        .json(&DecryptRequest { ciphertext });
    if let Some(ns) = namespace {
        req = req.header("X-Vault-Namespace", ns);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| KmsError::Provider(format!("vault decrypt request failed: {e}")))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(KmsError::Provider(format!(
            "vault decrypt returned HTTP {status}: {}",
            truncate_err(&body)
        )));
    }
    let parsed: DecryptResponse = resp
        .json()
        .await
        .map_err(|e| KmsError::Provider(format!("invalid vault decrypt response JSON: {e}")))?;
    Ok(parsed.data.plaintext)
}

fn truncate_err(s: &str) -> &str {
    const MAX: usize = 512;
    if s.len() <= MAX {
        s
    } else {
        let mut end = MAX;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    }
}

/// Builds an optional `KmsProvider` from standard process environment variables:
///
/// - `TACHYK_KMS_PROVIDER`: `"none"` (or unset), `"local"`, or `"vault"`.
/// - For `"local"`: `TACHYK_KMS_LOCAL_KEY_ID` (default `"local-v1"`) and either
///   `TACHYK_KMS_LOCAL_KEY_HEX` (64 hex chars) or `TACHYK_KMS_LOCAL_KEY_B64` (base64 32 bytes).
/// - For `"vault"`: `TACHYK_VAULT_ADDR`, `TACHYK_VAULT_TOKEN`, `TACHYK_VAULT_KEY`,
///   plus optional `TACHYK_VAULT_MOUNT` (default `"transit"`), `TACHYK_VAULT_NAMESPACE`,
///   `TACHYK_VAULT_CA_CERT` (path to PEM), and `TACHYK_VAULT_TIMEOUT_SECS` (default `5`).
pub fn kms_from_env() -> Result<Option<Arc<dyn KmsProvider>>, KmsError> {
    kms_from_lookup(|k| std::env::var(k).ok())
}

/// Builds an optional `KmsProvider` using a custom environment lookup function.
pub fn kms_from_lookup<F>(get: F) -> Result<Option<Arc<dyn KmsProvider>>, KmsError>
where
    F: Fn(&str) -> Option<String>,
{
    let provider = match get("TACHYK_KMS_PROVIDER") {
        Some(v) if !v.trim().is_empty() => v.trim().to_ascii_lowercase(),
        _ => return Ok(None),
    };

    match provider.as_str() {
        "none" | "disabled" => Ok(None),
        "local" => {
            let key_id = get("TACHYK_KMS_LOCAL_KEY_ID")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "local-v1".to_string());
            let key_bytes = if let Some(hex) = get("TACHYK_KMS_LOCAL_KEY_HEX") {
                decode_hex_key(&hex)?
            } else if let Some(b64) = get("TACHYK_KMS_LOCAL_KEY_B64") {
                let raw = B64
                    .decode(b64.trim())
                    .map_err(|e| KmsError::Provider(format!("invalid base64 local KEK: {e}")))?;
                if raw.len() != KEY_LEN {
                    return Err(KmsError::InvalidKeyLength);
                }
                let mut arr = [0u8; KEY_LEN];
                arr.copy_from_slice(&raw);
                arr
            } else {
                return Err(KmsError::Provider(
                    "TACHYK_KMS_PROVIDER=local requires TACHYK_KMS_LOCAL_KEY_HEX or TACHYK_KMS_LOCAL_KEY_B64"
                        .into(),
                ));
            };
            Ok(Some(Arc::new(LocalKekProvider::new(key_id, key_bytes)?)))
        }
        "vault" => {
            let addr = get("TACHYK_VAULT_ADDR").ok_or_else(|| {
                KmsError::Provider("TACHYK_KMS_PROVIDER=vault requires TACHYK_VAULT_ADDR".into())
            })?;
            let token = get("TACHYK_VAULT_TOKEN").ok_or_else(|| {
                KmsError::Provider("TACHYK_KMS_PROVIDER=vault requires TACHYK_VAULT_TOKEN".into())
            })?;
            let key_name = get("TACHYK_VAULT_KEY").ok_or_else(|| {
                KmsError::Provider("TACHYK_KMS_PROVIDER=vault requires TACHYK_VAULT_KEY".into())
            })?;
            let mount = get("TACHYK_VAULT_MOUNT")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_VAULT_MOUNT.to_string());
            let namespace = get("TACHYK_VAULT_NAMESPACE").filter(|s| !s.trim().is_empty());
            let ca_cert_pem = match get("TACHYK_VAULT_CA_CERT").filter(|s| !s.trim().is_empty()) {
                Some(path) => Some(fs::read_to_string(&path).map_err(|e| {
                    KmsError::Provider(format!("failed to read TACHYK_VAULT_CA_CERT '{path}': {e}"))
                })?),
                None => None,
            };
            let timeout = match get("TACHYK_VAULT_TIMEOUT_SECS").filter(|s| !s.trim().is_empty()) {
                Some(s) => {
                    let secs: u64 = s.trim().parse().map_err(|_| {
                        KmsError::Provider(format!("invalid TACHYK_VAULT_TIMEOUT_SECS: '{s}'"))
                    })?;
                    Duration::from_secs(secs.max(1))
                }
                None => DEFAULT_VAULT_TIMEOUT,
            };

            let cfg = VaultTransitConfig {
                addr,
                token,
                key_name,
                mount,
                namespace,
                ca_cert_pem,
                timeout,
            };
            Ok(Some(Arc::new(VaultTransitKms::new(cfg)?)))
        }
        other => Err(KmsError::Provider(format!(
            "unsupported TACHYK_KMS_PROVIDER '{other}' (expected none, local, or vault)"
        ))),
    }
}

fn decode_hex_key(hex: &str) -> Result<[u8; KEY_LEN], KmsError> {
    let s = hex.trim();
    if s.len() != KEY_LEN * 2 {
        return Err(KmsError::InvalidKeyLength);
    }
    let mut out = [0u8; KEY_LEN];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| KmsError::Provider("invalid hex character in local KEK".into()))?;
    }
    Ok(out)
}

#[cfg(test)]
mod security_pass2_tests {
    use super::*;

    #[test]
    fn vault_kms_rejects_imds_and_remote_cleartext_addrs() {
        for bad in [
            "http://169.254.169.254:8200",
            "https://169.254.169.254:8200",
            "http://vault.example.com:8200",
            "https://user:pass@vault.example.com:8200",
            "http://metadata.google.internal",
        ] {
            let cfg = VaultTransitConfig::new(bad, "s.testtoken", "tachyk-key");
            assert!(
                VaultTransitKms::new(cfg).is_err(),
                "expected VaultTransitKms::new to reject {bad}"
            );
        }
    }
}
