//! HashiCorp Vault Transit KMS v2 provider for Kubernetes Secrets envelope encryption.
//!
//! Enabled behind the `kms-vault` Cargo feature flag. Wraps and unwraps per-secret
//! 256-bit DEKs via HashiCorp Vault's Transit Secrets Engine (`/v1/<mount>/encrypt/<key>`
//! and `/v1/<mount>/decrypt/<key>`) with AAD bound through Transit `context`.

use crate::encryption::{EncryptionError, KEY_LEN, KmsProvider, KmsStatus, SecretKeyBytes};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::time::Duration;

/// Configuration for the HashiCorp Vault Transit KMS provider.
#[derive(Clone)]
pub struct VaultTransitConfig {
    /// Vault server base URL (e.g. `https://vault.internal:8200`).
    pub address: String,
    /// Vault authentication token (`X-Vault-Token`). Redacted in `Debug`.
    pub token: String,
    /// Transit secrets engine mount path (default: `"transit"`).
    pub mount_path: String,
    /// Transit encryption key name (also used as `primary_key_id`).
    pub key_name: String,
    /// Optional Vault Enterprise namespace (`X-Vault-Namespace`).
    pub namespace: Option<String>,
    /// Optional PEM-encoded CA certificate bundle to trust when connecting to Vault.
    pub ca_cert_pem: Option<Vec<u8>>,
    /// HTTP request timeout (default: 5 seconds).
    pub timeout: Duration,
    /// Allow cleartext HTTP only for loopback/test endpoints (default: `false`).
    pub allow_insecure_http: bool,
}

impl fmt::Debug for VaultTransitConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultTransitConfig")
            .field("address", &self.address)
            .field("token", &"[REDACTED]")
            .field("mount_path", &self.mount_path)
            .field("key_name", &self.key_name)
            .field("namespace", &self.namespace)
            .field("timeout", &self.timeout)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

impl VaultTransitConfig {
    pub fn new(
        address: impl Into<String>,
        token: impl Into<String>,
        key_name: impl Into<String>,
    ) -> Self {
        Self {
            address: address.into(),
            token: token.into(),
            mount_path: "transit".to_string(),
            key_name: key_name.into(),
            namespace: None,
            ca_cert_pem: None,
            timeout: Duration::from_secs(5),
            allow_insecure_http: false,
        }
    }

    pub fn validate(&self) -> Result<Url, EncryptionError> {
        if self.key_name.is_empty()
            || self.key_name.contains(':')
            || self.key_name.contains('/')
            || self.key_name.chars().any(char::is_whitespace)
        {
            return Err(EncryptionError::InvalidKeyId);
        }
        if self.token.trim().is_empty() {
            return Err(EncryptionError::KmsProvider(
                "Vault token must not be empty".into(),
            ));
        }
        let parsed = Url::parse(&self.address)
            .map_err(|e| EncryptionError::KmsProvider(format!("invalid Vault address: {e}")))?;
        let scheme = parsed.scheme();
        if scheme != "https" && !(scheme == "http" && self.allow_insecure_http) {
            return Err(EncryptionError::KmsProvider(
                "Vault address must use https:// (set allow_insecure_http only for local tests)"
                    .into(),
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(EncryptionError::KmsProvider(
                "Vault address must not contain userinfo credentials".into(),
            ));
        }
        let host = parsed.host_str().ok_or_else(|| {
            EncryptionError::KmsProvider("Vault address must include a host".into())
        })?;
        if is_metadata_or_link_local(host) {
            return Err(EncryptionError::KmsProvider(format!(
                "refusing Vault address pointing to metadata or link-local endpoint '{host}'"
            )));
        }
        if scheme == "http" && !is_loopback_host(host) {
            return Err(EncryptionError::KmsProvider(
                "allow_insecure_http only permits loopback Vault addresses".into(),
            ));
        }
        Ok(parsed)
    }
}

/// Returns true for cloud metadata service names and link-local addresses
/// (IPv4 169.254.0.0/16, IPv6 fe80::/10, AWS IPv6 IMDS fd00:ec2::254).
fn is_metadata_or_link_local(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => ip.is_link_local() || ip.is_unspecified(),
        Ok(std::net::IpAddr::V6(ip)) => {
            (ip.segments()[0] & 0xffc0) == 0xfe80
                || ip == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                || ip.is_unspecified()
                || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_link_local())
        }
        Err(_) => {
            let d = h.trim_end_matches('.').to_ascii_lowercase();
            d == "metadata.google.internal" || d == "metadata" || d == "instance-data"
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    match h.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => h.eq_ignore_ascii_case("localhost"),
    }
}

/// KMS v2-compatible provider backed by HashiCorp Vault's Transit Secrets Engine.
pub struct VaultTransitKmsProvider {
    cfg: VaultTransitConfig,
    base_url: String,
    client: reqwest::Client,
}

impl fmt::Debug for VaultTransitKmsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultTransitKmsProvider")
            .field("cfg", &self.cfg)
            .finish()
    }
}

#[derive(Serialize)]
struct VaultEncryptRequest<'a> {
    plaintext: String,
    context: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    associated_data: Option<&'a str>,
}

#[derive(Deserialize)]
struct VaultEncryptResponse {
    data: VaultEncryptData,
}

#[derive(Deserialize)]
struct VaultEncryptData {
    ciphertext: String,
}

#[derive(Serialize)]
struct VaultDecryptRequest {
    ciphertext: String,
    context: String,
}

#[derive(Deserialize)]
struct VaultDecryptResponse {
    data: VaultDecryptData,
}

#[derive(Deserialize)]
struct VaultDecryptData {
    plaintext: String,
}

impl VaultTransitKmsProvider {
    pub fn new(cfg: VaultTransitConfig) -> Result<Self, EncryptionError> {
        let parsed = cfg.validate()?;
        let base_url = parsed.as_str().trim_end_matches('/').to_string();
        // Never follow redirects: a redirect could forward X-Vault-Token to another host.
        let mut builder = reqwest::Client::builder()
            .timeout(cfg.timeout)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(pem) = &cfg.ca_cert_pem {
            let cert = reqwest::Certificate::from_pem(pem)
                .map_err(|e| EncryptionError::KmsProvider(format!("invalid Vault CA PEM: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }
        let client = builder.build().map_err(|e| {
            EncryptionError::KmsProvider(format!("failed to build Vault HTTP client: {e}"))
        })?;
        Ok(Self {
            cfg,
            base_url,
            client,
        })
    }

    fn apply_headers(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req = req.header("X-Vault-Token", &self.cfg.token);
        if let Some(ns) = &self.cfg.namespace {
            req = req.header("X-Vault-Namespace", ns);
        }
        req
    }

    fn run_async<F, T>(&self, fut: F) -> Result<T, EncryptionError>
    where
        F: std::future::Future<Output = Result<T, EncryptionError>> + Send,
        T: Send,
    {
        std::thread::scope(|s| {
            s.spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| {
                        EncryptionError::KmsProvider(format!("tokio runtime error: {e}"))
                    })?;
                rt.block_on(fut)
            })
            .join()
            .map_err(|_| EncryptionError::KmsProvider("Vault KMS request thread panicked".into()))?
        })
    }
}

impl KmsProvider for VaultTransitKmsProvider {
    fn provider_name(&self) -> &str {
        "kms-vault"
    }

    fn primary_key_id(&self) -> String {
        self.cfg.key_name.clone()
    }

    fn wrap_dek(
        &self,
        dek: &[u8; KEY_LEN],
        aad: &[u8],
    ) -> Result<(String, Vec<u8>), EncryptionError> {
        let mount = self.cfg.mount_path.trim_matches('/');
        let url = format!("{}/v1/{mount}/encrypt/{}", self.base_url, self.cfg.key_name);
        let body = VaultEncryptRequest {
            plaintext: B64.encode(dek),
            context: B64.encode(aad),
            associated_data: None,
        };
        let parsed: VaultEncryptResponse = self.run_async(async {
            let resp = self
                .apply_headers(self.client.post(&url))
                .json(&body)
                .send()
                .await
                .map_err(|e| {
                    EncryptionError::KmsProvider(format!("Vault transit encrypt failed: {e}"))
                })?;
            if !resp.status().is_success() {
                return Err(EncryptionError::KmsProvider(format!(
                    "Vault transit encrypt returned HTTP {}",
                    resp.status()
                )));
            }
            resp.json().await.map_err(|e| {
                EncryptionError::KmsProvider(format!("invalid Vault encrypt response: {e}"))
            })
        })?;
        Ok((
            self.cfg.key_name.clone(),
            parsed.data.ciphertext.into_bytes(),
        ))
    }

    fn unwrap_dek(
        &self,
        key_id: &str,
        wrapped_dek: &[u8],
        aad: &[u8],
    ) -> Result<SecretKeyBytes, EncryptionError> {
        let mount = self.cfg.mount_path.trim_matches('/');
        let target_key = if key_id.is_empty() {
            &self.cfg.key_name
        } else {
            key_id
        };
        let ciphertext = std::str::from_utf8(wrapped_dek)
            .map_err(|_| {
                EncryptionError::KmsProvider("Vault wrapped DEK is not valid UTF-8".into())
            })?
            .to_string();
        let url = format!("{}/v1/{mount}/decrypt/{target_key}", self.base_url);
        let body = VaultDecryptRequest {
            ciphertext,
            context: B64.encode(aad),
        };
        let parsed: VaultDecryptResponse = self.run_async(async {
            let resp = self
                .apply_headers(self.client.post(&url))
                .json(&body)
                .send()
                .await
                .map_err(|e| {
                    EncryptionError::KmsProvider(format!("Vault transit decrypt failed: {e}"))
                })?;
            if !resp.status().is_success() {
                return Err(EncryptionError::KmsProvider(format!(
                    "Vault transit decrypt returned HTTP {}",
                    resp.status()
                )));
            }
            resp.json().await.map_err(|e| {
                EncryptionError::KmsProvider(format!("invalid Vault decrypt response: {e}"))
            })
        })?;
        SecretKeyBytes::from_encoded_bytes(parsed.data.plaintext.as_bytes())
    }

    fn health_check(&self) -> Result<KmsStatus, EncryptionError> {
        let url = format!("{}/v1/sys/health", self.base_url);
        let code = self.run_async(async {
            let resp = self
                .apply_headers(self.client.get(&url))
                .send()
                .await
                .map_err(|e| {
                    EncryptionError::KmsProvider(format!("Vault health check failed: {e}"))
                })?;
            Ok(resp.status().as_u16())
        })?;
        // Vault /v1/sys/health returns 200 (initialized, unsealed, active) or 429 (standby).
        if code == 200 || code == 429 {
            Ok(KmsStatus {
                version: "v2".to_string(),
                healthz: "ok".to_string(),
                key_id: self.cfg.key_name.clone(),
            })
        } else {
            Err(EncryptionError::KmsProvider(format!(
                "Vault health check unhealthy (HTTP {code})"
            )))
        }
    }

    fn key_ids(&self) -> Vec<String> {
        vec![self.cfg.key_name.clone()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::{CipherSuite, SecretsEncryptor};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    fn spawn_mock_vault_server() -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            // Serve up to 6 requests for the test lifecycle.
            for _ in 0..6 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");

                let (status, resp_body) = if first_line.starts_with("GET /v1/sys/health") {
                    (
                        "200 OK",
                        r#"{"initialized":true,"sealed":false}"#.to_string(),
                    )
                } else if first_line.starts_with("POST /v1/transit/encrypt/tachyk-kek") {
                    let v: serde_json::Value = serde_json::from_str(body_str).unwrap();
                    let pt = v["plaintext"].as_str().unwrap();
                    let ctx = v["context"].as_str().unwrap();
                    let ct = format!("vault:v1:{ctx}:{pt}");
                    (
                        "200 OK",
                        serde_json::json!({ "data": { "ciphertext": ct } }).to_string(),
                    )
                } else if first_line.starts_with("POST /v1/transit/decrypt/tachyk-kek") {
                    let v: serde_json::Value = serde_json::from_str(body_str).unwrap();
                    let ct = v["ciphertext"].as_str().unwrap();
                    let ctx = v["context"].as_str().unwrap();
                    let parts: Vec<&str> = ct.split(':').collect();
                    if parts.len() == 4 && parts[2] == ctx {
                        (
                            "200 OK",
                            serde_json::json!({ "data": { "plaintext": parts[3] } }).to_string(),
                        )
                    } else {
                        (
                            "400 Bad Request",
                            r#"{"errors":["context mismatch"]}"#.to_string(),
                        )
                    }
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let http = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(http.as_bytes());
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn vault_transit_rejects_cleartext_and_imds_by_default() {
        let cfg = VaultTransitConfig::new("http://vault.example.com:8200", "s.tok", "k1");
        assert!(
            cfg.validate().is_err(),
            "non-https must be rejected by default"
        );

        let mut imds = VaultTransitConfig::new("https://169.254.169.254", "s.tok", "k1");
        imds.allow_insecure_http = true;
        assert!(imds.validate().is_err(), "IMDS target must be rejected");

        for bad in [
            "https://169.254.170.2",
            "https://[fe80::1]",
            "https://[fd00:ec2::254]",
            "https://metadata.google.internal.",
            "https://user:pw@vault.example.com",
        ] {
            let cfg = VaultTransitConfig::new(bad, "s.tok", "k1");
            assert!(cfg.validate().is_err(), "{bad} must be rejected");
        }

        let mut remote_http =
            VaultTransitConfig::new("http://vault.example.com:8200", "s.tok", "k1");
        remote_http.allow_insecure_http = true;
        assert!(
            remote_http.validate().is_err(),
            "insecure HTTP must be limited to loopback"
        );
    }

    #[test]
    fn vault_transit_encrypt_decrypt_and_health_roundtrip() {
        let (url, _srv) = spawn_mock_vault_server();
        let mut cfg = VaultTransitConfig::new(url, "s.test-token", "tachyk-kek");
        cfg.allow_insecure_http = true;
        let provider = Arc::new(VaultTransitKmsProvider::new(cfg).unwrap());

        let health = provider.health_check().unwrap();
        assert_eq!(health.healthz, "ok");
        assert_eq!(health.key_id, "tachyk-kek");

        let enc =
            SecretsEncryptor::new(vec![provider], CipherSuite::Aes256Gcm, vec![], false).unwrap();
        let key = "k8s/v1/secrets/default/db-pass";
        let plaintext = br#"{"kind":"Secret","data":{"pw":"c2VjcmV0"}}"#;

        let wrapped = enc.encrypt(key, plaintext).unwrap();
        let envelope_str = std::str::from_utf8(&wrapped).unwrap();
        assert!(envelope_str.contains(":kms-vault:tachyk-kek:"));

        let decrypted = enc.decrypt(key, &wrapped).unwrap();
        assert_eq!(decrypted, plaintext);

        // Transplanting ciphertext to another secret key fails AAD/context verification.
        assert!(
            enc.decrypt("k8s/v1/secrets/other/db-pass", &wrapped)
                .is_err()
        );
    }
}
