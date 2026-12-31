//! Pure-Rust OpenStack Keystone v3 authentication, Nova v2.1 compute client,
//! and OpenStack Kubernetes Node lifecycle controller.
//!
//! Supports `clouds.yaml` and `OS_*` environment variables, application credentials
//! (preferred) and password authentication, token caching with automatic refresh,
//! service catalog endpoint discovery with region/interface selection, and custom CA
//! certificates.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tachyk_store::Store;
use thiserror::Error;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

/// Maximum Nova `user_data` size in bytes (Nova API limit: 65535 bytes).
pub const NOVA_MAX_USER_DATA_BYTES: usize = 65_535;
/// Refresh cached Keystone tokens this many seconds before `expires_at`.
const TOKEN_REFRESH_MARGIN_SECS: u64 = 60;
/// Default interval between Nova server build status polls.
const DEFAULT_BUILD_POLL_INTERVAL: Duration = Duration::from_secs(3);
/// Default timeout waiting for a Nova server to reach `ACTIVE`.
const DEFAULT_BUILD_TIMEOUT: Duration = Duration::from_secs(300);

/// Errors returned by Keystone authentication, Nova API calls, or OpenStack config parsing.
#[derive(Debug, Error)]
pub enum OpenStackError {
    #[error("invalid OpenStack configuration: {0}")]
    InvalidConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_saphyr::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Keystone authentication failed (HTTP {status:?}): {message}")]
    Auth {
        status: Option<u16>,
        message: String,
    },
    #[error(
        "service '{service_type}' not found in Keystone catalog (region={region:?}, interface={interface})"
    )]
    EndpointNotFound {
        service_type: String,
        region: Option<String>,
        interface: String,
    },
    #[error("OpenStack quota exceeded (HTTP {status}): {message}")]
    QuotaExceeded { status: u16, message: String },
    #[error("Nova API error (HTTP {status:?}): {message}")]
    Nova {
        status: Option<u16>,
        message: String,
    },
    #[error("Nova server '{server_id}' entered ERROR state: {message}")]
    ServerBuildFailed { server_id: String, message: String },
    #[error(
        "timed out waiting for Nova server '{server_id}' to become ACTIVE (last status: {last_status})"
    )]
    ServerBuildTimeout {
        server_id: String,
        last_status: String,
    },
}

/// Authentication credentials for Keystone v3.
#[derive(Clone)]
pub enum OpenStackAuth {
    /// Application Credential by ID (preferred).
    ApplicationCredentialId { id: String, secret: String },
    /// Application Credential by name + user identity.
    ApplicationCredentialName {
        name: String,
        secret: String,
        username: String,
        user_domain_name: Option<String>,
        user_domain_id: Option<String>,
    },
    /// Username/password authentication with project scope.
    Password {
        username: String,
        password: String,
        user_domain_name: Option<String>,
        user_domain_id: Option<String>,
        project_id: Option<String>,
        project_name: Option<String>,
        project_domain_name: Option<String>,
        project_domain_id: Option<String>,
    },
}

impl fmt::Debug for OpenStackAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ApplicationCredentialId { id, .. } => f
                .debug_struct("ApplicationCredentialId")
                .field("id", id)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::ApplicationCredentialName {
                name,
                username,
                user_domain_name,
                user_domain_id,
                ..
            } => f
                .debug_struct("ApplicationCredentialName")
                .field("name", name)
                .field("username", username)
                .field("user_domain_name", user_domain_name)
                .field("user_domain_id", user_domain_id)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::Password {
                username,
                user_domain_name,
                user_domain_id,
                project_id,
                project_name,
                project_domain_name,
                project_domain_id,
                ..
            } => f
                .debug_struct("Password")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .field("user_domain_name", user_domain_name)
                .field("user_domain_id", user_domain_id)
                .field("project_id", project_id)
                .field("project_name", project_name)
                .field("project_domain_name", project_domain_name)
                .field("project_domain_id", project_domain_id)
                .finish(),
        }
    }
}

/// Complete OpenStack client configuration resolved from `clouds.yaml` and/or `OS_*` env vars.
#[derive(Clone, Debug)]
pub struct OpenStackConfig {
    pub auth_url: String,
    pub auth: OpenStackAuth,
    pub region_name: Option<String>,
    pub interface: String,
    pub cacert: Option<PathBuf>,
    pub verify: bool,
    pub request_timeout: Duration,
}

#[derive(Debug, Default, Deserialize)]
struct CloudsYamlFile {
    #[serde(default)]
    clouds: BTreeMap<String, CloudEntryYaml>,
}

#[derive(Debug, Default, Deserialize)]
struct CloudEntryYaml {
    #[serde(default)]
    auth: CloudAuthYaml,
    #[serde(default)]
    region_name: Option<String>,
    #[serde(default)]
    interface: Option<String>,
    #[serde(default)]
    cacert: Option<String>,
    #[serde(default)]
    verify: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
struct CloudAuthYaml {
    #[serde(default)]
    auth_url: Option<String>,
    #[serde(default)]
    application_credential_id: Option<String>,
    #[serde(default)]
    application_credential_name: Option<String>,
    #[serde(default)]
    application_credential_secret: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    user_domain_name: Option<String>,
    #[serde(default)]
    user_domain_id: Option<String>,
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    project_name: Option<String>,
    #[serde(default)]
    project_domain_name: Option<String>,
    #[serde(default)]
    project_domain_id: Option<String>,
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn default_clouds_yaml_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = non_empty_env("OS_CLIENT_CONFIG_FILE") {
        out.push(PathBuf::from(p));
    }
    out.push(PathBuf::from("clouds.yaml"));
    if let Some(home) = non_empty_env("HOME") {
        out.push(PathBuf::from(home).join(".config/openstack/clouds.yaml"));
    }
    out.push(PathBuf::from("/etc/openstack/clouds.yaml"));
    out
}

impl OpenStackConfig {
    /// Loads OpenStack configuration from a `clouds.yaml` file (if provided or present at
    /// standard paths) and overlays any `OS_*` environment variables.
    pub fn load(
        clouds_file: Option<&Path>,
        cloud_name: Option<&str>,
        region_override: Option<&str>,
    ) -> Result<Self, OpenStackError> {
        let mut entry = CloudEntryYaml::default();

        let selected_file = if let Some(path) = clouds_file {
            if !path.is_file() {
                return Err(OpenStackError::InvalidConfig(format!(
                    "OpenStack clouds file '{}' does not exist",
                    path.display()
                )));
            }
            Some(path.to_path_buf())
        } else {
            default_clouds_yaml_candidates()
                .into_iter()
                .find(|p| p.is_file())
        };

        let effective_cloud = cloud_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| non_empty_env("OS_CLOUD"));

        if let Some(path) = selected_file {
            let raw = std::fs::read_to_string(&path)?;
            let parsed: CloudsYamlFile = serde_saphyr::from_str(&raw)?;
            if let Some(cname) = &effective_cloud {
                entry = parsed
                    .clouds
                    .into_iter()
                    .find(|(k, _)| k == cname)
                    .map(|(_, v)| v)
                    .ok_or_else(|| {
                        OpenStackError::InvalidConfig(format!(
                            "cloud '{cname}' not found in '{}'",
                            path.display()
                        ))
                    })?;
            } else if parsed.clouds.len() == 1 {
                entry = parsed.clouds.into_values().next().unwrap_or_default();
            } else if let Some(v) = parsed
                .clouds
                .into_iter()
                .find(|(k, _)| k == "openstack" || k == "default")
                .map(|(_, v)| v)
            {
                entry = v;
            }
        }

        // Overlay OS_* environment variables over clouds.yaml fields.
        let auth_url = non_empty_env("OS_AUTH_URL")
            .or(entry.auth.auth_url)
            .ok_or_else(|| {
                OpenStackError::InvalidConfig(
                    "missing auth_url (set OS_AUTH_URL or provide clouds.yaml)".to_string(),
                )
            })?;

        let app_cred_id =
            non_empty_env("OS_APPLICATION_CREDENTIAL_ID").or(entry.auth.application_credential_id);
        let app_cred_name = non_empty_env("OS_APPLICATION_CREDENTIAL_NAME")
            .or(entry.auth.application_credential_name);
        let app_cred_secret = non_empty_env("OS_APPLICATION_CREDENTIAL_SECRET")
            .or(entry.auth.application_credential_secret);
        let username = non_empty_env("OS_USERNAME").or(entry.auth.username);
        let password = non_empty_env("OS_PASSWORD").or(entry.auth.password);
        let user_domain_name = non_empty_env("OS_USER_DOMAIN_NAME")
            .or(entry.auth.user_domain_name)
            .or_else(|| Some("Default".to_string()));
        let user_domain_id = non_empty_env("OS_USER_DOMAIN_ID").or(entry.auth.user_domain_id);
        let project_id = non_empty_env("OS_PROJECT_ID").or(entry.auth.project_id);
        let project_name = non_empty_env("OS_PROJECT_NAME").or(entry.auth.project_name);
        let project_domain_name = non_empty_env("OS_PROJECT_DOMAIN_NAME")
            .or(entry.auth.project_domain_name)
            .or_else(|| Some("Default".to_string()));
        let project_domain_id =
            non_empty_env("OS_PROJECT_DOMAIN_ID").or(entry.auth.project_domain_id);

        // Prefer application credentials when configured.
        let auth = if let (Some(id), Some(secret)) = (app_cred_id, app_cred_secret.clone()) {
            OpenStackAuth::ApplicationCredentialId { id, secret }
        } else if let (Some(name), Some(secret)) = (app_cred_name, app_cred_secret) {
            let user = username.ok_or_else(|| {
                OpenStackError::InvalidConfig(
                    "application_credential_name requires username (OS_USERNAME)".to_string(),
                )
            })?;
            OpenStackAuth::ApplicationCredentialName {
                name,
                secret,
                username: user,
                user_domain_name,
                user_domain_id,
            }
        } else if let (Some(user), Some(pass)) = (username, password) {
            if project_id.is_none() && project_name.is_none() {
                return Err(OpenStackError::InvalidConfig(
                    "password auth requires project_id or project_name (OS_PROJECT_ID / OS_PROJECT_NAME)"
                        .to_string(),
                ));
            }
            OpenStackAuth::Password {
                username: user,
                password: pass,
                user_domain_name,
                user_domain_id,
                project_id,
                project_name,
                project_domain_name,
                project_domain_id,
            }
        } else {
            return Err(OpenStackError::InvalidConfig(
                "missing OpenStack credentials (provide application credentials or username+password)"
                    .to_string(),
            ));
        };

        let region_name = region_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| non_empty_env("OS_REGION_NAME"))
            .or(entry.region_name);

        let interface = non_empty_env("OS_INTERFACE")
            .or(entry.interface)
            .unwrap_or_else(|| "public".to_string())
            .to_ascii_lowercase();

        let cacert = non_empty_env("OS_CACERT")
            .or(entry.cacert)
            .map(PathBuf::from);

        let verify = match non_empty_env("OS_INSECURE") {
            Some(v) if matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes") => false,
            _ => entry.verify.unwrap_or(true),
        };

        Ok(Self {
            auth_url: normalize_keystone_v3_url(&auth_url),
            auth,
            region_name,
            interface,
            cacert,
            verify,
            request_timeout: Duration::from_secs(30),
        })
    }

    /// Parses a `clouds.yaml` string directly (useful for tests or embedded configs).
    pub fn from_clouds_yaml_str(
        yaml: &str,
        cloud_name: Option<&str>,
    ) -> Result<Self, OpenStackError> {
        let parsed: CloudsYamlFile = serde_saphyr::from_str(yaml)?;
        let entry = if let Some(name) = cloud_name {
            parsed
                .clouds
                .into_iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v)
                .ok_or_else(|| {
                    OpenStackError::InvalidConfig(format!(
                        "cloud '{name}' not found in clouds.yaml"
                    ))
                })?
        } else {
            parsed.clouds.into_values().next().ok_or_else(|| {
                OpenStackError::InvalidConfig("no clouds defined in clouds.yaml".to_string())
            })?
        };

        let auth_url = entry.auth.auth_url.ok_or_else(|| {
            OpenStackError::InvalidConfig("missing auth.auth_url in clouds.yaml".to_string())
        })?;
        let auth = if let (Some(id), Some(secret)) = (
            entry.auth.application_credential_id,
            entry.auth.application_credential_secret.clone(),
        ) {
            OpenStackAuth::ApplicationCredentialId { id, secret }
        } else if let (Some(name), Some(secret)) = (
            entry.auth.application_credential_name,
            entry.auth.application_credential_secret,
        ) {
            let username = entry.auth.username.ok_or_else(|| {
                OpenStackError::InvalidConfig(
                    "application_credential_name requires auth.username".to_string(),
                )
            })?;
            OpenStackAuth::ApplicationCredentialName {
                name,
                secret,
                username,
                user_domain_name: entry
                    .auth
                    .user_domain_name
                    .or_else(|| Some("Default".to_string())),
                user_domain_id: entry.auth.user_domain_id,
            }
        } else if let (Some(username), Some(password)) = (entry.auth.username, entry.auth.password)
        {
            OpenStackAuth::Password {
                username,
                password,
                user_domain_name: entry
                    .auth
                    .user_domain_name
                    .or_else(|| Some("Default".to_string())),
                user_domain_id: entry.auth.user_domain_id,
                project_id: entry.auth.project_id,
                project_name: entry.auth.project_name,
                project_domain_name: entry
                    .auth
                    .project_domain_name
                    .or_else(|| Some("Default".to_string())),
                project_domain_id: entry.auth.project_domain_id,
            }
        } else {
            return Err(OpenStackError::InvalidConfig(
                "missing credentials in clouds.yaml".to_string(),
            ));
        };

        Ok(Self {
            auth_url: normalize_keystone_v3_url(&auth_url),
            auth,
            region_name: entry.region_name,
            interface: entry
                .interface
                .unwrap_or_else(|| "public".to_string())
                .to_ascii_lowercase(),
            cacert: entry.cacert.map(PathBuf::from),
            verify: entry.verify.unwrap_or(true),
            request_timeout: Duration::from_secs(30),
        })
    }
}

fn normalize_keystone_v3_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.ends_with("/v3") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v3")
    }
}

#[derive(Debug, Clone)]
pub struct CatalogEndpoint {
    pub service_type: String,
    pub interface: String,
    pub region: String,
    pub url: String,
}

#[derive(Clone)]
pub struct CachedToken {
    pub token: String,
    pub expires_at_unix: u64,
    pub catalog: Vec<CatalogEndpoint>,
}

impl fmt::Debug for CachedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedToken")
            .field("token", &"[REDACTED]")
            .field("expires_at_unix", &self.expires_at_unix)
            .field("catalog_entries", &self.catalog.len())
            .finish()
    }
}

/// Pure-Rust OpenStack Keystone v3 client with token caching and service catalog discovery.
pub struct KeystoneClient {
    config: OpenStackConfig,
    http: reqwest::Client,
    cache: RwLock<Option<CachedToken>>,
}

impl fmt::Debug for KeystoneClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeystoneClient")
            .field("auth_url", &self.config.auth_url)
            .field("region_name", &self.config.region_name)
            .field("interface", &self.config.interface)
            .finish()
    }
}

impl KeystoneClient {
    pub fn new(config: OpenStackConfig) -> Result<Self, OpenStackError> {
        let mut builder = reqwest::Client::builder().timeout(config.request_timeout);
        if let Some(ca_path) = &config.cacert {
            let pem = std::fs::read(ca_path)?;
            let cert = reqwest::Certificate::from_pem(&pem).map_err(|e| {
                OpenStackError::InvalidConfig(format!(
                    "failed to parse custom CA PEM '{}': {e}",
                    ca_path.display()
                ))
            })?;
            builder = builder.add_root_certificate(cert);
        }
        if !config.verify {
            return Err(OpenStackError::InvalidConfig(
                "disabling TLS certificate verification (verify: false or OS_INSECURE) is not supported; configure a custom CA bundle with cacert or OS_CACERT instead".to_string(),
            ));
        }
        let http = builder.build()?;
        Ok(Self {
            config,
            http,
            cache: RwLock::new(None),
        })
    }

    pub fn http_client(&self) -> &reqwest::Client {
        &self.http
    }

    pub fn region_name(&self) -> Option<&str> {
        self.config.region_name.as_deref()
    }

    /// Drops the cached token so the next request re-authenticates.
    pub async fn invalidate_token(&self) {
        *self.cache.write().await = None;
    }

    fn build_auth_body(&self) -> Value {
        match &self.config.auth {
            OpenStackAuth::ApplicationCredentialId { id, secret } => json!({
                "auth": {
                    "identity": {
                        "methods": ["application_credential"],
                        "application_credential": {
                            "id": id,
                            "secret": secret
                        }
                    }
                }
            }),
            OpenStackAuth::ApplicationCredentialName {
                name,
                secret,
                username,
                user_domain_name,
                user_domain_id,
            } => {
                let mut user = Map::new();
                user.insert("name".to_string(), Value::String(username.clone()));
                user.insert(
                    "domain".to_string(),
                    domain_json(user_domain_id.as_deref(), user_domain_name.as_deref()),
                );
                json!({
                    "auth": {
                        "identity": {
                            "methods": ["application_credential"],
                            "application_credential": {
                                "name": name,
                                "secret": secret,
                                "user": Value::Object(user)
                            }
                        }
                    }
                })
            }
            OpenStackAuth::Password {
                username,
                password,
                user_domain_name,
                user_domain_id,
                project_id,
                project_name,
                project_domain_name,
                project_domain_id,
            } => {
                let mut user = Map::new();
                user.insert("name".to_string(), Value::String(username.clone()));
                user.insert("password".to_string(), Value::String(password.clone()));
                user.insert(
                    "domain".to_string(),
                    domain_json(user_domain_id.as_deref(), user_domain_name.as_deref()),
                );
                let mut project = Map::new();
                if let Some(pid) = project_id {
                    project.insert("id".to_string(), Value::String(pid.clone()));
                } else if let Some(pname) = project_name {
                    project.insert("name".to_string(), Value::String(pname.clone()));
                    project.insert(
                        "domain".to_string(),
                        domain_json(project_domain_id.as_deref(), project_domain_name.as_deref()),
                    );
                }
                json!({
                    "auth": {
                        "identity": {
                            "methods": ["password"],
                            "password": {
                                "user": Value::Object(user)
                            }
                        },
                        "scope": {
                            "project": Value::Object(project)
                        }
                    }
                })
            }
        }
    }

    /// Performs a fresh Keystone v3 `POST /auth/tokens` request and updates the cache.
    pub async fn authenticate(&self) -> Result<CachedToken, OpenStackError> {
        let url = format!("{}/auth/tokens", self.config.auth_url);
        let resp = self
            .http
            .post(&url)
            .json(&self.build_auth_body())
            .send()
            .await?;
        let status = resp.status();
        let token_header = resp
            .headers()
            .get("x-subject-token")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let body_text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(OpenStackError::Auth {
                status: Some(status.as_u16()),
                message: extract_openstack_error_message(&body_text),
            });
        }
        let token = token_header.ok_or_else(|| OpenStackError::Auth {
            status: Some(status.as_u16()),
            message: "Keystone response missing X-Subject-Token header".to_string(),
        })?;
        let body: Value = serde_json::from_str(&body_text)?;
        let expires_at_unix = body
            .pointer("/token/expires_at")
            .and_then(Value::as_str)
            .and_then(parse_rfc3339_unix_secs)
            .unwrap_or_else(|| now_unix_secs() + 3_600);

        let mut catalog = Vec::new();
        if let Some(services) = body.pointer("/token/catalog").and_then(Value::as_array) {
            for svc in services {
                let svc_type = svc
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if let Some(endpoints) = svc.get("endpoints").and_then(Value::as_array) {
                    for ep in endpoints {
                        let interface = ep
                            .get("interface")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_ascii_lowercase();
                        let region = ep
                            .get("region_id")
                            .or_else(|| ep.get("region"))
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        let ep_url = ep
                            .get("url")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .trim_end_matches('/')
                            .to_string();
                        if !ep_url.is_empty() {
                            catalog.push(CatalogEndpoint {
                                service_type: svc_type.clone(),
                                interface,
                                region,
                                url: ep_url,
                            });
                        }
                    }
                }
            }
        }

        let cached = CachedToken {
            token,
            expires_at_unix,
            catalog,
        };
        *self.cache.write().await = Some(cached.clone());
        Ok(cached)
    }

    /// Returns a valid cached token (refreshing automatically when close to expiry).
    pub async fn get_token(&self) -> Result<CachedToken, OpenStackError> {
        let now = now_unix_secs();
        if let Some(cached) = self.cache.read().await.as_ref()
            && cached.expires_at_unix > now.saturating_add(TOKEN_REFRESH_MARGIN_SECS)
        {
            return Ok(cached.clone());
        }
        self.authenticate().await
    }

    /// Returns `(token, service_endpoint_url)` for a given Keystone service type
    /// (e.g. `"compute"` for Nova or `"image"` for Glance).
    pub async fn token_and_endpoint(
        &self,
        service_type: &str,
    ) -> Result<(String, String), OpenStackError> {
        let cached = self.get_token().await?;
        let ep = cached
            .catalog
            .iter()
            .find(|e| {
                e.service_type == service_type
                    && e.interface == self.config.interface
                    && self
                        .config
                        .region_name
                        .as_deref()
                        .is_none_or(|r| e.region == r)
            })
            .ok_or_else(|| OpenStackError::EndpointNotFound {
                service_type: service_type.to_string(),
                region: self.config.region_name.clone(),
                interface: self.config.interface.clone(),
            })?;
        Ok((cached.token, ep.url.clone()))
    }
}

fn domain_json(domain_id: Option<&str>, domain_name: Option<&str>) -> Value {
    if let Some(id) = domain_id {
        json!({ "id": id })
    } else {
        json!({ "name": domain_name.unwrap_or("Default") })
    }
}

fn extract_openstack_error_message(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        if let Some(msg) = v.pointer("/error/message").and_then(Value::as_str) {
            return msg.to_string();
        }
        if let Some(obj) = v.as_object() {
            for (_, val) in obj {
                if let Some(msg) = val.get("message").and_then(Value::as_str) {
                    return msg.to_string();
                }
            }
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        "empty error response".to_string()
    } else {
        trimmed.chars().take(300).collect()
    }
}

fn is_quota_error(status: u16, body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    (status == 403 || status == 413)
        && (lower.contains("quota") || lower.contains("overlimit") || lower.contains("over limit"))
}

/// Representation of a Nova compute server instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NovaServer {
    pub id: String,
    pub name: String,
    pub status: String,
    pub availability_zone: Option<String>,
    pub private_ipv4: Option<String>,
    pub public_ipv4: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub fault_message: Option<String>,
}

/// Sanitizes a Kubernetes label key into a valid OpenStack Nova server metadata key.
///
/// Nova v2.1 validates metadata keys against `^[a-zA-Z0-9-_:. ]{1,255}$`, so `/`
/// (used in Kubernetes label prefixes like `tachyk.dev/node-pool`) is mapped to `:`.
pub fn sanitize_nova_metadata_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len().min(255));
    for ch in key.chars() {
        if out.len() >= 255 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | ':' | '.' | ' ') {
            out.push(ch);
        } else {
            out.push(':');
        }
    }
    if out.is_empty() {
        "label".to_string()
    } else {
        out
    }
}

/// Request to create a Nova compute server from a node-group template.
#[derive(Clone)]
pub struct CreateNovaServerRequest {
    pub name: String,
    pub flavor: String,
    pub image: String,
    pub network_ids: Vec<String>,
    pub port_ids: Vec<String>,
    pub security_groups: Vec<String>,
    pub server_group_id: Option<String>,
    pub key_name: Option<String>,
    pub availability_zone: Option<String>,
    pub user_data: String,
    pub metadata: BTreeMap<String, String>,
    pub config_drive: bool,
}

impl fmt::Debug for CreateNovaServerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateNovaServerRequest")
            .field("name", &self.name)
            .field("flavor", &self.flavor)
            .field("image", &self.image)
            .field("network_ids", &self.network_ids)
            .field("port_ids", &self.port_ids)
            .field("security_groups", &self.security_groups)
            .field("server_group_id", &self.server_group_id)
            .field("key_name", &self.key_name)
            .field("availability_zone", &self.availability_zone)
            .field("user_data_bytes", &self.user_data.len())
            .field("metadata", &self.metadata)
            .field("config_drive", &self.config_drive)
            .finish()
    }
}

/// Pure-Rust OpenStack Nova v2.1 compute API client.
#[derive(Debug)]
pub struct NovaClient {
    keystone: Arc<KeystoneClient>,
    build_poll_interval: Duration,
    build_timeout: Duration,
}

impl NovaClient {
    pub fn new(keystone: Arc<KeystoneClient>) -> Self {
        Self {
            keystone,
            build_poll_interval: DEFAULT_BUILD_POLL_INTERVAL,
            build_timeout: DEFAULT_BUILD_TIMEOUT,
        }
    }

    pub fn with_build_timings(mut self, poll_interval: Duration, timeout: Duration) -> Self {
        self.build_poll_interval = poll_interval;
        self.build_timeout = timeout;
        self
    }

    async fn send_authed(
        &self,
        service_type: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, String), OpenStackError> {
        for attempt in 0..2 {
            let (token, base_url) = self.keystone.token_and_endpoint(service_type).await?;
            let url = format!("{}{}", base_url.trim_end_matches('/'), path);
            let mut req = self
                .keystone
                .http_client()
                .request(method.clone(), &url)
                .header("X-Auth-Token", &token);
            if let Some(ref payload) = body {
                req = req.json(payload);
            }
            let resp = req.send().await?;
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            if status == 401 && attempt == 0 {
                self.keystone.invalidate_token().await;
                continue;
            }
            return Ok((status, text));
        }
        Err(OpenStackError::Auth {
            status: Some(401),
            message: "OpenStack token rejected after refresh".to_string(),
        })
    }

    fn parse_server(s: &Value) -> Result<NovaServer, OpenStackError> {
        let id = s
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| OpenStackError::Nova {
                status: None,
                message: "missing server.id in Nova response".to_string(),
            })?
            .to_string();
        let name = s
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let status = s
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN")
            .to_string();
        let availability_zone = s
            .get("OS-EXT-AZ:availability_zone")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let fault_message = s
            .pointer("/fault/message")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        let mut private_ipv4 = None;
        let mut public_ipv4 = None;
        if let Some(addrs) = s.get("addresses").and_then(Value::as_object) {
            for (_net_name, list) in addrs {
                if let Some(arr) = list.as_array() {
                    for entry in arr {
                        let version = entry.get("version").and_then(Value::as_u64).unwrap_or(4);
                        if version != 4 {
                            continue;
                        }
                        let Some(addr) = entry.get("addr").and_then(Value::as_str) else {
                            continue;
                        };
                        let ip_type = entry
                            .get("OS-EXT-IPS:type")
                            .and_then(Value::as_str)
                            .unwrap_or("fixed");
                        if ip_type == "floating" && public_ipv4.is_none() {
                            public_ipv4 = Some(addr.to_string());
                        } else if private_ipv4.is_none() {
                            private_ipv4 = Some(addr.to_string());
                        }
                    }
                }
            }
        }

        let mut metadata = BTreeMap::new();
        if let Some(meta) = s.get("metadata").and_then(Value::as_object) {
            for (k, v) in meta {
                if let Some(vs) = v.as_str() {
                    metadata.insert(k.clone(), vs.to_string());
                }
            }
        }

        Ok(NovaServer {
            id,
            name,
            status,
            availability_zone,
            private_ipv4,
            public_ipv4,
            metadata,
            fault_message,
        })
    }

    /// Lists all servers visible to the authenticated project (`GET /servers/detail`).
    pub async fn list_servers(&self) -> Result<Vec<NovaServer>, OpenStackError> {
        let (status, text) = self
            .send_authed("compute", reqwest::Method::GET, "/servers/detail", None)
            .await?;
        if !(200..300).contains(&status) {
            return Err(OpenStackError::Nova {
                status: Some(status),
                message: extract_openstack_error_message(&text),
            });
        }
        let body: Value = serde_json::from_str(&text)?;
        let servers = body
            .get("servers")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut out = Vec::with_capacity(servers.len());
        for s in &servers {
            out.push(Self::parse_server(s)?);
        }
        Ok(out)
    }

    /// Fetches a single Nova server by UUID; returns `Ok(None)` on HTTP 404.
    pub async fn get_server(&self, server_id: &str) -> Result<Option<NovaServer>, OpenStackError> {
        let clean_id = strip_openstack_provider_prefix(server_id);
        let path = format!("/servers/{clean_id}");
        let (status, text) = self
            .send_authed("compute", reqwest::Method::GET, &path, None)
            .await?;
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(OpenStackError::Nova {
                status: Some(status),
                message: extract_openstack_error_message(&text),
            });
        }
        let body: Value = serde_json::from_str(&text)?;
        let server = body.get("server").ok_or_else(|| OpenStackError::Nova {
            status: Some(status),
            message: "missing 'server' object in Nova GET response".to_string(),
        })?;
        Ok(Some(Self::parse_server(server)?))
    }

    /// Resolves a flavor name or ID to its Nova flavor ID.
    pub async fn resolve_flavor_id(&self, flavor: &str) -> Result<String, OpenStackError> {
        if looks_like_uuid(flavor) {
            return Ok(flavor.to_string());
        }
        let (status, text) = self
            .send_authed("compute", reqwest::Method::GET, "/flavors", None)
            .await?;
        if !(200..300).contains(&status) {
            return Err(OpenStackError::Nova {
                status: Some(status),
                message: format!(
                    "failed to list Nova flavors: {}",
                    extract_openstack_error_message(&text)
                ),
            });
        }
        let body: Value = serde_json::from_str(&text)?;
        if let Some(arr) = body.get("flavors").and_then(Value::as_array) {
            for item in arr {
                let id = item.get("id").and_then(Value::as_str).unwrap_or_default();
                let name = item.get("name").and_then(Value::as_str).unwrap_or_default();
                if id == flavor || name == flavor {
                    return Ok(id.to_string());
                }
            }
        }
        Err(OpenStackError::InvalidConfig(format!(
            "Nova flavor '{flavor}' not found"
        )))
    }

    /// Resolves an image name or UUID via Glance (`image` service) or Nova `/images`.
    pub async fn resolve_image_id(&self, image: &str) -> Result<String, OpenStackError> {
        if looks_like_uuid(image) {
            return Ok(image.to_string());
        }
        // Prefer Glance v2 when present in the service catalog.
        if let Ok((status, text)) = self
            .send_authed("image", reqwest::Method::GET, "/v2/images", None)
            .await
            && (200..300).contains(&status)
            && let Ok(body) = serde_json::from_str::<Value>(&text)
            && let Some(arr) = body.get("images").and_then(Value::as_array)
        {
            for item in arr {
                let id = item.get("id").and_then(Value::as_str).unwrap_or_default();
                let name = item.get("name").and_then(Value::as_str).unwrap_or_default();
                if id == image || name == image {
                    return Ok(id.to_string());
                }
            }
        }
        // Fallback: Nova /images endpoint (for minimal/mock servers).
        let (status, text) = self
            .send_authed("compute", reqwest::Method::GET, "/images", None)
            .await?;
        if (200..300).contains(&status)
            && let Ok(body) = serde_json::from_str::<Value>(&text)
            && let Some(arr) = body.get("images").and_then(Value::as_array)
        {
            for item in arr {
                let id = item.get("id").and_then(Value::as_str).unwrap_or_default();
                let name = item.get("name").and_then(Value::as_str).unwrap_or_default();
                if id == image || name == image {
                    return Ok(id.to_string());
                }
            }
        }
        Err(OpenStackError::InvalidConfig(format!(
            "OpenStack image '{image}' not found"
        )))
    }

    /// Creates a Nova server idempotently, waits for `ACTIVE`, and cleans up on `ERROR` or timeout.
    pub async fn create_server(
        &self,
        req: CreateNovaServerRequest,
    ) -> Result<NovaServer, OpenStackError> {
        let user_data_b64 = if req.user_data.is_empty() {
            None
        } else {
            let encoded = BASE64_STANDARD.encode(req.user_data.as_bytes());
            if encoded.len() > NOVA_MAX_USER_DATA_BYTES {
                return Err(OpenStackError::InvalidConfig(format!(
                    "base64-encoded user_data ({} bytes) exceeds Nova limit of {} bytes",
                    encoded.len(),
                    NOVA_MAX_USER_DATA_BYTES
                )));
            }
            Some(encoded)
        };

        // Idempotency: if a non-ERROR server with the same name and pool metadata already exists,
        // wait for it instead of creating a duplicate VM.
        if let Ok(existing) = self.list_servers().await {
            let sanitized_pool_key = sanitize_nova_metadata_key("tachyk.dev/node-pool");
            let pool_meta = req
                .metadata
                .get("tachyk.dev/node-pool")
                .or_else(|| req.metadata.get(&sanitized_pool_key));
            if let Some(found) = existing.into_iter().find(|s| {
                s.name == req.name
                    && !matches!(s.status.as_str(), "ERROR" | "DELETED" | "SOFT_DELETED")
                    && pool_meta.is_none_or(|p| {
                        s.metadata
                            .get(&sanitized_pool_key)
                            .or_else(|| s.metadata.get("tachyk.dev/node-pool"))
                            == Some(p)
                    })
            }) {
                return self.wait_until_active(&found.id).await;
            }
        }

        let flavor_ref = self.resolve_flavor_id(&req.flavor).await?;
        let image_ref = self.resolve_image_id(&req.image).await?;

        let mut server_obj = Map::new();
        server_obj.insert("name".to_string(), Value::String(req.name.clone()));
        server_obj.insert("flavorRef".to_string(), Value::String(flavor_ref));
        server_obj.insert("imageRef".to_string(), Value::String(image_ref));
        server_obj.insert("config_drive".to_string(), Value::Bool(req.config_drive));

        if let Some(ud) = user_data_b64 {
            server_obj.insert("user_data".to_string(), Value::String(ud));
        }
        if let Some(key) = &req.key_name
            && !key.trim().is_empty()
        {
            server_obj.insert("key_name".to_string(), Value::String(key.clone()));
        }
        if let Some(az) = &req.availability_zone
            && !az.trim().is_empty()
        {
            server_obj.insert("availability_zone".to_string(), Value::String(az.clone()));
        }
        if !req.metadata.is_empty() {
            let mut m = Map::new();
            for (k, v) in &req.metadata {
                m.insert(sanitize_nova_metadata_key(k), Value::String(v.clone()));
            }
            server_obj.insert("metadata".to_string(), Value::Object(m));
        }
        if !req.security_groups.is_empty() {
            let sgs: Vec<Value> = req
                .security_groups
                .iter()
                .map(|sg| json!({ "name": sg }))
                .collect();
            server_obj.insert("security_groups".to_string(), Value::Array(sgs));
        }
        let mut nets = Vec::new();
        for net_uuid in &req.network_ids {
            nets.push(json!({ "uuid": net_uuid }));
        }
        for port_uuid in &req.port_ids {
            nets.push(json!({ "port": port_uuid }));
        }
        if !nets.is_empty() {
            server_obj.insert("networks".to_string(), Value::Array(nets));
        }

        let mut root = Map::new();
        root.insert("server".to_string(), Value::Object(server_obj));
        if let Some(group_id) = &req.server_group_id
            && !group_id.trim().is_empty()
        {
            root.insert(
                "os:scheduler_hints".to_string(),
                json!({ "group": group_id }),
            );
        }

        let (status, text) = self
            .send_authed(
                "compute",
                reqwest::Method::POST,
                "/servers",
                Some(Value::Object(root)),
            )
            .await?;
        if !(200..300).contains(&status) {
            let msg = extract_openstack_error_message(&text);
            if is_quota_error(status, &text) {
                return Err(OpenStackError::QuotaExceeded {
                    status,
                    message: msg,
                });
            }
            return Err(OpenStackError::Nova {
                status: Some(status),
                message: msg,
            });
        }

        let body: Value = serde_json::from_str(&text)?;
        let server_id = body
            .pointer("/server/id")
            .and_then(Value::as_str)
            .ok_or_else(|| OpenStackError::Nova {
                status: Some(status),
                message: "missing server.id in Nova create response".to_string(),
            })?
            .to_string();

        self.wait_until_active(&server_id).await
    }

    async fn wait_until_active(&self, server_id: &str) -> Result<NovaServer, OpenStackError> {
        let deadline = tokio::time::Instant::now() + self.build_timeout;
        let mut last_status: String;
        loop {
            match self.get_server(server_id).await? {
                Some(srv) => {
                    last_status = srv.status.clone();
                    if srv.status == "ACTIVE" {
                        return Ok(srv);
                    }
                    if srv.status == "ERROR" {
                        let msg = srv
                            .fault_message
                            .clone()
                            .unwrap_or_else(|| "Nova reported server ERROR state".to_string());
                        // Best-effort cleanup of failed VM so no leaked resources remain.
                        let _ = self.delete_server(server_id).await;
                        return Err(OpenStackError::ServerBuildFailed {
                            server_id: server_id.to_string(),
                            message: msg,
                        });
                    }
                }
                None => {
                    return Err(OpenStackError::ServerBuildFailed {
                        server_id: server_id.to_string(),
                        message: "server disappeared during build".to_string(),
                    });
                }
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = self.delete_server(server_id).await;
                return Err(OpenStackError::ServerBuildTimeout {
                    server_id: server_id.to_string(),
                    last_status,
                });
            }
            tokio::time::sleep(self.build_poll_interval).await;
        }
    }

    /// Deletes a Nova server by UUID (or `openstack:///<uuid>`). HTTP 404 is treated as success.
    pub async fn delete_server(&self, server_id: &str) -> Result<(), OpenStackError> {
        let clean_id = strip_openstack_provider_prefix(server_id);
        let path = format!("/servers/{clean_id}");
        let (status, text) = self
            .send_authed("compute", reqwest::Method::DELETE, &path, None)
            .await?;
        if (200..300).contains(&status) || status == 404 {
            return Ok(());
        }
        Err(OpenStackError::Nova {
            status: Some(status),
            message: extract_openstack_error_message(&text),
        })
    }
}

/// Strips the standard Kubernetes `openstack:///` prefix from a `spec.providerID` if present.
pub fn strip_openstack_provider_prefix(provider_id: &str) -> &str {
    provider_id
        .trim()
        .strip_prefix("openstack:///")
        .unwrap_or_else(|| provider_id.trim())
}

fn looks_like_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if *b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Single reconciliation pass of the OpenStack Node lifecycle controller.
///
/// Inspects every Kubernetes `Node` in `store` whose `spec.providerID` starts with
/// `openstack:///`. If Nova reports the instance as deleted (HTTP 404 or status
/// `DELETED` / `SOFT_DELETED`), removes both the Kubernetes `Node` and the native
/// `nodes/<name>` entry from the store.
pub async fn reconcile_openstack_nodes_once(
    store: &Store,
    nova: &NovaClient,
) -> Result<Vec<String>, OpenStackError> {
    let prefix = b"k8s/v1/nodes/_cluster/";
    let entries = store.list_prefix(prefix);
    let mut removed = Vec::new();
    for entry in entries {
        let Ok(obj) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let Some(provider_id) = obj.pointer("/spec/providerID").and_then(Value::as_str) else {
            continue;
        };
        let Some(instance_uuid) = provider_id.strip_prefix("openstack:///") else {
            continue;
        };
        if instance_uuid.is_empty() {
            continue;
        }
        let node_name = obj
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if node_name.is_empty() {
            continue;
        }

        let gone = match nova.get_server(instance_uuid).await? {
            None => true,
            Some(srv) => matches!(srv.status.as_str(), "DELETED" | "SOFT_DELETED"),
        };
        if gone {
            let _ = store.delete(entry.key.as_ref());
            let native_key = format!("nodes/{node_name}");
            let _ = store.delete(native_key.as_bytes());
            removed.push(node_name);
        }
    }
    Ok(removed)
}

/// Spawns the background OpenStack Node lifecycle controller for `tachyk serve --cloud-provider openstack`.
pub fn spawn_openstack_node_lifecycle_controller(
    store: Arc<Store>,
    nova: Arc<NovaClient>,
    interval: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_secs(2)));
        loop {
            ticker.tick().await;
            match reconcile_openstack_nodes_once(&store, &nova).await {
                Ok(removed) => {
                    for name in removed {
                        eprintln!("openstack node lifecycle: removed deleted Nova node '{name}'");
                    }
                }
                Err(err) => {
                    eprintln!("openstack node lifecycle reconcile error: {err}");
                }
            }
        }
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Minimal pure-Rust RFC 3339 UTC timestamp parser (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`) -> Unix seconds.
fn parse_rfc3339_unix_secs(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    let base = trimmed.strip_suffix('Z')?;
    let (date_part, time_part) = base.split_once('T')?;
    let mut d_iter = date_part.split('-');
    let year: i64 = d_iter.next()?.parse().ok()?;
    let month: i64 = d_iter.next()?.parse().ok()?;
    let day: i64 = d_iter.next()?.parse().ok()?;

    let time_no_frac = time_part.split('.').next()?;
    let mut t_iter = time_no_frac.split(':');
    let hour: i64 = t_iter.next()?.parse().ok()?;
    let min: i64 = t_iter.next()?.parse().ok()?;
    let sec: i64 = t_iter.next()?.parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    // Civil date to days since 1970-01-01 (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3_600 + min * 60 + sec;
    u64::try_from(secs).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Method, Request, Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use parking_lot::Mutex;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct MockOpenStackState {
        auth_calls: AtomicUsize,
        last_auth_method: Mutex<String>,
        servers: Mutex<BTreeMap<String, Value>>,
        next_id: AtomicUsize,
        fail_build_once: Mutex<bool>,
        quota_error: Mutex<bool>,
        expire_next_token: Mutex<bool>,
    }

    async fn start_mock_openstack() -> (String, Arc<MockOpenStackState>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let state = Arc::new(MockOpenStackState::default());
        let state_srv = Arc::clone(&state);
        let base_srv = base_url.clone();

        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&state_srv);
                let b = base_srv.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<hyper::body::Incoming>| {
                                let st = Arc::clone(&st);
                                let b = b.clone();
                                async move {
                                    let method = req.method().clone();
                                    let path = req.uri().path().to_string();
                                    let headers = req.headers().clone();
                                    let body_bytes = req
                                        .into_body()
                                        .collect()
                                        .await
                                        .map(|c| c.to_bytes())
                                        .unwrap_or_default();

                                    if method == Method::POST && path == "/v3/auth/tokens" {
                                        let n = st.auth_calls.fetch_add(1, Ordering::SeqCst) + 1;
                                        if let Ok(v) = serde_json::from_slice::<Value>(&body_bytes)
                                            && let Some(m) = v
                                                .pointer("/auth/identity/methods/0")
                                                .and_then(Value::as_str)
                                        {
                                            *st.last_auth_method.lock() = m.to_string();
                                        }
                                        let exp = if *st.expire_next_token.lock() {
                                            *st.expire_next_token.lock() = false;
                                            "2020-01-01T00:00:00Z"
                                        } else {
                                            "2099-01-01T00:00:00Z"
                                        };
                                        let resp_body = json!({
                                            "token": {
                                                "expires_at": exp,
                                                "catalog": [
                                                    {
                                                        "type": "compute",
                                                        "name": "nova",
                                                        "endpoints": [
                                                            {
                                                                "interface": "public",
                                                                "region_id": "RegionOne",
                                                                "url": format!("{b}/compute/v2.1")
                                                            }
                                                        ]
                                                    },
                                                    {
                                                        "type": "image",
                                                        "name": "glance",
                                                        "endpoints": [
                                                            {
                                                                "interface": "public",
                                                                "region_id": "RegionOne",
                                                                "url": format!("{b}/image")
                                                            }
                                                        ]
                                                    }
                                                ]
                                            }
                                        });
                                        return Ok::<_, Infallible>(
                                            Response::builder()
                                                .status(StatusCode::CREATED)
                                                .header("X-Subject-Token", format!("tok-{n}"))
                                                .body(Full::new(Bytes::from(resp_body.to_string())))
                                                .unwrap(),
                                        );
                                    }

                                    // Verify X-Auth-Token on compute/image endpoints.
                                    if headers.get("x-auth-token").is_none() {
                                        return Ok(Response::builder()
                                            .status(StatusCode::UNAUTHORIZED)
                                            .body(Full::new(Bytes::from("missing token")))
                                            .unwrap());
                                    }

                                    if method == Method::GET && path == "/compute/v2.1/flavors" {
                                        let resp_body = json!({
                                            "flavors": [
                                                { "id": "flavor-uuid-1", "name": "m1.small" }
                                            ]
                                        });
                                        return Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::from(resp_body.to_string())))
                                            .unwrap());
                                    }

                                    if method == Method::GET && path == "/image/v2/images" {
                                        let resp_body = json!({
                                            "images": [
                                                { "id": "image-uuid-1", "name": "ubuntu-24.04" }
                                            ]
                                        });
                                        return Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::from(resp_body.to_string())))
                                            .unwrap());
                                    }

                                    if method == Method::GET
                                        && path == "/compute/v2.1/servers/detail"
                                    {
                                        let servers: Vec<Value> =
                                            st.servers.lock().values().cloned().collect();
                                        let resp_body = json!({ "servers": servers });
                                        return Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::from(resp_body.to_string())))
                                            .unwrap());
                                    }

                                    if method == Method::POST && path == "/compute/v2.1/servers" {
                                        if *st.quota_error.lock() {
                                            let err = json!({
                                                "forbidden": {
                                                    "message": "Quota exceeded for instances: Requested 1, but already used 10 of 10 instances"
                                                }
                                            });
                                            return Ok(Response::builder()
                                                .status(StatusCode::FORBIDDEN)
                                                .body(Full::new(Bytes::from(err.to_string())))
                                                .unwrap());
                                        }
                                        let payload: Value =
                                            serde_json::from_slice(&body_bytes).unwrap();
                                        let id_num = st.next_id.fetch_add(1, Ordering::SeqCst) + 1;
                                        let id = format!(
                                            "00000000-0000-0000-0000-{id_num:012}"
                                        );
                                        let name = payload
                                            .pointer("/server/name")
                                            .and_then(Value::as_str)
                                            .unwrap_or("vm")
                                            .to_string();
                                        let metadata = payload
                                            .pointer("/server/metadata")
                                            .cloned()
                                            .unwrap_or_else(|| json!({}));
                                        let mut fail = st.fail_build_once.lock();
                                        let (status_str, fault) = if *fail {
                                            *fail = false;
                                            (
                                                "ERROR",
                                                Some(json!({ "message": "No valid host was found." })),
                                            )
                                        } else {
                                            ("ACTIVE", None)
                                        };
                                        let mut srv = json!({
                                            "id": id,
                                            "name": name,
                                            "status": status_str,
                                            "OS-EXT-AZ:availability_zone": "nova",
                                            "metadata": metadata,
                                            "addresses": {
                                                "private": [
                                                    { "addr": "10.0.0.55", "version": 4, "OS-EXT-IPS:type": "fixed" },
                                                    { "addr": "203.0.113.55", "version": 4, "OS-EXT-IPS:type": "floating" }
                                                ]
                                            }
                                        });
                                        if let Some(f) = fault {
                                            srv["fault"] = f;
                                        }
                                        st.servers.lock().insert(id.clone(), srv.clone());
                                        return Ok(Response::builder()
                                            .status(StatusCode::ACCEPTED)
                                            .body(Full::new(Bytes::from(
                                                json!({ "server": { "id": id } }).to_string(),
                                            )))
                                            .unwrap());
                                    }

                                    if let Some(id) = path.strip_prefix("/compute/v2.1/servers/") {
                                        if method == Method::GET {
                                            if let Some(srv) = st.servers.lock().get(id).cloned() {
                                                return Ok(Response::builder()
                                                    .status(StatusCode::OK)
                                                    .body(Full::new(Bytes::from(
                                                        json!({ "server": srv }).to_string(),
                                                    )))
                                                    .unwrap());
                                            }
                                            return Ok(Response::builder()
                                                .status(StatusCode::NOT_FOUND)
                                                .body(Full::new(Bytes::from("not found")))
                                                .unwrap());
                                        }
                                        if method == Method::DELETE {
                                            st.servers.lock().remove(id);
                                            return Ok(Response::builder()
                                                .status(StatusCode::NO_CONTENT)
                                                .body(Full::new(Bytes::new()))
                                                .unwrap());
                                        }
                                    }

                                    Ok(Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from("unknown path")))
                                        .unwrap())
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        (base_url, state, handle)
    }

    #[test]
    fn clouds_yaml_prefers_application_credentials_and_redacts_debug() {
        let yaml = r#"
clouds:
  prod:
    region_name: RegionOne
    interface: public
    auth:
      auth_url: https://keystone.example.com:5000/v3
      application_credential_id: app-cred-123
      application_credential_secret: super-secret-value
      username: fallback-user
      password: fallback-password
      project_name: demo
"#;
        let cfg = OpenStackConfig::from_clouds_yaml_str(yaml, Some("prod")).unwrap();
        assert!(matches!(
            cfg.auth,
            OpenStackAuth::ApplicationCredentialId { .. }
        ));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-value"));
        assert!(!dbg.contains("fallback-password"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn keystone_caches_and_refreshes_tokens_and_nova_lifecycle_works() {
        let (base, state, srv) = start_mock_openstack().await;
        let cfg = OpenStackConfig {
            auth_url: format!("{base}/v3"),
            auth: OpenStackAuth::ApplicationCredentialId {
                id: "ac-1".to_string(),
                secret: "sec-1".to_string(),
            },
            region_name: Some("RegionOne".to_string()),
            interface: "public".to_string(),
            cacert: None,
            verify: true,
            request_timeout: Duration::from_secs(5),
        };
        let keystone = Arc::new(KeystoneClient::new(cfg).unwrap());
        let nova = NovaClient::new(Arc::clone(&keystone))
            .with_build_timings(Duration::from_millis(20), Duration::from_secs(5));

        // 1. Create server (resolves flavor & image by name, caches token).
        let mut meta = BTreeMap::new();
        meta.insert("tachyk.dev/node-pool".to_string(), "workers".to_string());
        assert_eq!(
            sanitize_nova_metadata_key("tachyk.dev/node-pool"),
            "tachyk.dev:node-pool"
        );
        let created = nova
            .create_server(CreateNovaServerRequest {
                name: "os-worker-1".to_string(),
                flavor: "m1.small".to_string(),
                image: "ubuntu-24.04".to_string(),
                network_ids: vec!["550e8400-e29b-41d4-a716-446655440000".to_string()],
                port_ids: vec![],
                security_groups: vec!["default".to_string()],
                server_group_id: Some("660e8400-e29b-41d4-a716-446655440000".to_string()),
                key_name: Some("my-key".to_string()),
                availability_zone: Some("nova".to_string()),
                user_data: "#cloud-config
runcmd:
  - echo hi
"
                .to_string(),
                metadata: meta.clone(),
                config_drive: true,
            })
            .await
            .unwrap();
        assert_eq!(created.status, "ACTIVE");
        assert_eq!(created.private_ipv4.as_deref(), Some("10.0.0.55"));
        assert_eq!(created.public_ipv4.as_deref(), Some("203.0.113.55"));
        assert_eq!(*state.last_auth_method.lock(), "application_credential");
        assert_eq!(state.auth_calls.load(Ordering::SeqCst), 1);

        // 2. Idempotent create returns the same server without creating a duplicate.
        let again = nova
            .create_server(CreateNovaServerRequest {
                name: "os-worker-1".to_string(),
                flavor: "m1.small".to_string(),
                image: "ubuntu-24.04".to_string(),
                network_ids: vec!["550e8400-e29b-41d4-a716-446655440000".to_string()],
                port_ids: vec![],
                security_groups: vec![],
                server_group_id: None,
                key_name: None,
                availability_zone: None,
                user_data: "#cloud-config
"
                .to_string(),
                metadata: meta.clone(),
                config_drive: true,
            })
            .await
            .unwrap();
        assert_eq!(again.id, created.id);
        assert_eq!(state.servers.lock().len(), 1);

        // 3. Build ERROR triggers automatic cleanup of the failed VM.
        *state.fail_build_once.lock() = true;
        let err = nova
            .create_server(CreateNovaServerRequest {
                name: "os-worker-bad".to_string(),
                flavor: "m1.small".to_string(),
                image: "ubuntu-24.04".to_string(),
                network_ids: vec![],
                port_ids: vec![],
                security_groups: vec![],
                server_group_id: None,
                key_name: None,
                availability_zone: None,
                user_data: String::new(),
                metadata: meta.clone(),
                config_drive: true,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, OpenStackError::ServerBuildFailed { .. }));
        assert_eq!(state.servers.lock().len(), 1);

        // 4. Quota error is classified cleanly.
        *state.quota_error.lock() = true;
        let qerr = nova
            .create_server(CreateNovaServerRequest {
                name: "os-worker-quota".to_string(),
                flavor: "m1.small".to_string(),
                image: "ubuntu-24.04".to_string(),
                network_ids: vec![],
                port_ids: vec![],
                security_groups: vec![],
                server_group_id: None,
                key_name: None,
                availability_zone: None,
                user_data: String::new(),
                metadata: meta,
                config_drive: true,
            })
            .await
            .unwrap_err();
        assert!(matches!(qerr, OpenStackError::QuotaExceeded { .. }));
        *state.quota_error.lock() = false;

        // 5. Node lifecycle controller removes Node when Nova server is deleted.
        let store_dir = tempfile::tempdir().unwrap();
        let store = Store::open(store_dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let node_obj = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "os-worker-1" },
            "spec": { "providerID": format!("openstack:///{}", created.id) }
        });
        store
            .put(
                b"k8s/v1/nodes/_cluster/os-worker-1".to_vec(),
                serde_json::to_vec(&node_obj).unwrap(),
            )
            .unwrap();
        store
            .put(b"nodes/os-worker-1".to_vec(), b"native".to_vec())
            .unwrap();

        // Still active in Nova -> not removed.
        let removed_before = reconcile_openstack_nodes_once(&store, &nova).await.unwrap();
        assert!(removed_before.is_empty());
        assert!(store.get(b"k8s/v1/nodes/_cluster/os-worker-1").is_some());

        // Delete in Nova -> lifecycle controller removes both K8s and native Node entries.
        nova.delete_server(&created.id).await.unwrap();
        let removed_after = reconcile_openstack_nodes_once(&store, &nova).await.unwrap();
        assert_eq!(removed_after, vec!["os-worker-1".to_string()]);
        assert!(store.get(b"k8s/v1/nodes/_cluster/os-worker-1").is_none());
        assert!(store.get(b"nodes/os-worker-1").is_none());

        // 6. Expired token triggers automatic re-auth.
        *state.expire_next_token.lock() = true;
        keystone.invalidate_token().await;
        let _ = keystone.get_token().await.unwrap(); // gets expired token
        let _ = keystone.get_token().await.unwrap(); // refreshes automatically
        assert_eq!(state.auth_calls.load(Ordering::SeqCst), 3);

        srv.abort();
    }
}
