//! Pure-Rust cluster Node Autoscaler with blank-OS Cloud-Init bootstrapping.
//!
//! Watches for unschedulable `Pending` pods, computes required worker capacity across
//! configured `NodePoolConfig` pools, provisions fresh cloud VMs via a `CloudNodeProvider`
//! (e.g. `HetznerCloudProvider`), bootstraps blank Linux OS images via `#cloud-config`
//! (downloading `tachyk`, verifying SHA-256 checksums, installing `systemd`, and running
//! `tachyk join`), and cordons/drains/deletes idle nodes after a configurable cooldown.
//!
//! Like `hpa.rs`, this controller operates out-of-band against the cluster API and never
//! introduces locks onto the `tachyk-store` hot read/write path.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tachyk_agent::metrics::{parse_quantity_cpu_nanos, parse_quantity_memory_bytes};
use thiserror::Error;

/// Cloud VM and Kubernetes node label identifying the managing node pool.
pub const NODE_POOL_LABEL: &str = "tachyk.dev/node-pool";
/// Marker label identifying nodes managed by the tachyk node autoscaler.
pub const MANAGED_BY_LABEL: &str = "tachyk.dev/managed-by";
/// Value for `MANAGED_BY_LABEL`.
pub const MANAGED_BY_VALUE: &str = "tachyk-autoscaler";
/// Default Hetzner Cloud REST API v1 base URL.
pub const DEFAULT_HETZNER_API_BASE_URL: &str = "https://api.hetzner.cloud";
/// Default environment variable holding the Hetzner Cloud API bearer token.
pub const DEFAULT_HETZNER_TOKEN_ENV: &str = "HCLOUD_TOKEN";
/// Default GitHub Releases base URL for downloading `tachyk` binaries.
pub const DEFAULT_DOWNLOAD_BASE_URL: &str = "https://github.com/tachyk/tachyk/releases";
/// Default scale-down idle cooldown (300 seconds).
pub const DEFAULT_SCALE_DOWN_COOLDOWN_SECS: u64 = 300;
/// Default provisioning timeout for newly created VMs (300 seconds).
pub const DEFAULT_PROVISIONING_TIMEOUT_SECS: u64 = 300;
/// Default node CPU capacity estimate in millicores (2 vCPU).
pub const DEFAULT_NODE_CPU_MILLIS: u64 = 2_000;
/// Default node memory capacity estimate in MiB (4 GiB).
pub const DEFAULT_NODE_MEMORY_MIB: u64 = 4_096;

/// Boxed `Send` future alias for async trait methods without external proc-macro crates.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by the Node Autoscaler, Cloud-Init generator, or cloud providers.
#[derive(Debug, Error)]
pub enum AutoscalerError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("YAML error: {0}")]
    Yaml(#[from] serde_saphyr::Error),
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("cloud provider '{provider}' error (status {status:?}): {message}")]
    Provider {
        provider: String,
        status: Option<u16>,
        message: String,
    },
    #[error("cluster API error (status {status:?}): {message}")]
    ClusterApi {
        status: Option<u16>,
        message: String,
    },
    #[error("missing required credential environment variable '{0}'")]
    MissingCredential(String),
}

/// Supported cloud provider backends for a `NodePoolConfig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CloudProviderKind {
    #[default]
    Hetzner,
    OpenStack,
    Mock,
}

impl CloudProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hetzner => "hetzner",
            Self::OpenStack => "openstack",
            Self::Mock => "mock",
        }
    }
}

/// Accepts either an integer (e.g. Hetzner `12345`) or a string/UUID (e.g. OpenStack Neutron UUID).
fn deserialize_opt_string_or_u64<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<Value>::deserialize(deserializer)?;
    match opt {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim().to_string();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                Ok(Some(u.to_string()))
            } else {
                Err(serde::de::Error::custom(
                    "network_id must be a non-negative integer or string/UUID",
                ))
            }
        }
        Some(_) => Err(serde::de::Error::custom(
            "network_id must be a string/UUID or non-negative integer",
        )),
    }
}

fn default_config_drive() -> bool {
    true
}

fn default_max_nodes() -> u32 {
    10
}
fn default_image() -> String {
    "ubuntu-24.04".to_string()
}
fn default_tachyk_version() -> String {
    format!("v{}", env!("CARGO_PKG_VERSION"))
}
fn default_runtime() -> String {
    "auto".to_string()
}
fn default_overlay_mode() -> String {
    "none".to_string()
}
fn default_cooldown_secs() -> u64 {
    DEFAULT_SCALE_DOWN_COOLDOWN_SECS
}
fn default_provisioning_timeout_secs() -> u64 {
    DEFAULT_PROVISIONING_TIMEOUT_SECS
}
fn default_node_cpu_millis() -> u64 {
    DEFAULT_NODE_CPU_MILLIS
}
fn default_node_memory_mib() -> u64 {
    DEFAULT_NODE_MEMORY_MIB
}

/// Declarative specification of a single autoscaled worker node pool.
#[derive(Clone, Serialize, Deserialize)]
pub struct NodePoolConfig {
    /// DNS-safe pool name (e.g. `workers-fsn1`).
    pub name: String,
    /// Cloud provider backend (`hetzner` or `mock`).
    #[serde(default)]
    pub provider: CloudProviderKind,
    /// Minimum number of nodes to maintain in this pool.
    #[serde(default)]
    pub min_nodes: u32,
    /// Maximum number of nodes allowed in this pool.
    #[serde(default = "default_max_nodes")]
    pub max_nodes: u32,
    /// Cloud instance / server type (e.g. `cx23`, `cpx21`).
    pub server_type: String,
    /// Cloud region or location (e.g. `fsn1`, `nbg1`, `hel1`).
    pub location: String,
    /// Blank OS image slug (e.g. `ubuntu-24.04`, `debian-12`).
    #[serde(default = "default_image")]
    pub image: String,
    /// Optional SSH key names or IDs to attach to provisioned VMs.
    #[serde(default)]
    pub ssh_keys: Vec<String>,
    /// Optional cloud private network ID or UUID to attach to provisioned VMs.
    /// Accepts numeric IDs (Hetzner) as well as string/UUID IDs (OpenStack Neutron).
    #[serde(default, deserialize_with = "deserialize_opt_string_or_u64")]
    pub network_id: Option<String>,
    /// Optional list of Neutron network UUIDs (OpenStack). Falls back to `network_id` if empty.
    #[serde(default)]
    pub network_ids: Vec<String>,
    /// Optional list of Neutron port UUIDs to attach directly (OpenStack).
    #[serde(default)]
    pub port_ids: Vec<String>,
    /// Optional cloud security group names (OpenStack).
    #[serde(default)]
    pub security_groups: Vec<String>,
    /// Optional Nova server group UUID for anti-affinity scheduling (OpenStack).
    #[serde(default)]
    pub server_group_id: Option<String>,
    /// Attach an OpenStack config-drive when provisioning Nova VMs (default true).
    #[serde(default = "default_config_drive")]
    pub config_drive: bool,
    /// Control-plane join address (`host:port`, e.g. `10.0.0.10:7443`).
    pub join_url: String,
    /// Optional literal cluster join token (prefer `join_token_env` in production).
    #[serde(default)]
    pub join_token: Option<String>,
    /// Optional environment variable name holding the cluster join token.
    #[serde(default)]
    pub join_token_env: Option<String>,
    /// `tachyk` release version to install on blank VMs (e.g. `v0.3.0` or `latest`).
    #[serde(default = "default_tachyk_version")]
    pub tachyk_version: String,
    /// Optional release download base URL (defaults to GitHub Releases).
    #[serde(default)]
    pub download_base_url: Option<String>,
    /// Optional expected SHA-256 hex digest for the `linux-amd64` archive.
    #[serde(default)]
    pub sha256_amd64: Option<String>,
    /// Optional expected SHA-256 hex digest for the `linux-arm64` archive.
    #[serde(default)]
    pub sha256_arm64: Option<String>,
    /// Worker container runtime backend (`auto`, `oci`, `linux-ns`, `sandbox`).
    #[serde(default = "default_runtime")]
    pub runtime: String,
    /// Enable Linux Seccomp-BPF syscall filtering on joined worker nodes.
    #[serde(default)]
    pub enable_seccomp: bool,
    /// Enable Linux Landlock LSM workload confinement on joined worker nodes.
    #[serde(default)]
    pub enable_landlock: bool,
    /// Pod network overlay mode (`none`, `vxlan`, `wireguard`).
    #[serde(default = "default_overlay_mode")]
    pub overlay_mode: String,
    /// Extra Kubernetes and cloud labels applied to nodes in this pool.
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Optional node taints in `key=value:Effect` or `key:Effect` format.
    #[serde(default)]
    pub taints: Vec<String>,
    /// Seconds a managed node must remain idle before scale-down (default 300).
    #[serde(default = "default_cooldown_secs")]
    pub scale_down_cooldown_secs: u64,
    /// Seconds before an unjoined provisioning VM is considered timed out (default 300).
    #[serde(default = "default_provisioning_timeout_secs")]
    pub provisioning_timeout_secs: u64,
    /// Estimated allocatable CPU per node in millicores for pending-pod bin-packing.
    #[serde(default = "default_node_cpu_millis")]
    pub node_cpu_millis: u64,
    /// Estimated allocatable memory per node in MiB for pending-pod bin-packing.
    #[serde(default = "default_node_memory_mib")]
    pub node_memory_mib: u64,
    /// Optional override for the Hetzner Cloud REST API base URL (used in tests/proxies).
    #[serde(default)]
    pub hetzner_api_base_url: Option<String>,
    /// Optional override for the Hetzner Cloud token env var (defaults to `HCLOUD_TOKEN`).
    #[serde(default)]
    pub hetzner_token_env: Option<String>,
    /// Optional path to OpenStack `clouds.yaml` (falls back to `OS_CLIENT_CONFIG_FILE` / standard paths).
    #[serde(default)]
    pub openstack_clouds_file: Option<String>,
    /// Optional cloud profile name inside `clouds.yaml` (falls back to `OS_CLOUD`).
    #[serde(default)]
    pub openstack_cloud: Option<String>,
    /// Optional OpenStack region name override (falls back to `OS_REGION_NAME`).
    #[serde(default)]
    pub openstack_region: Option<String>,
}

impl fmt::Debug for NodePoolConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodePoolConfig")
            .field("name", &self.name)
            .field("provider", &self.provider)
            .field("min_nodes", &self.min_nodes)
            .field("max_nodes", &self.max_nodes)
            .field("server_type", &self.server_type)
            .field("location", &self.location)
            .field("image", &self.image)
            .field("join_url", &self.join_url)
            .field(
                "join_token",
                &self.join_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("join_token_env", &self.join_token_env)
            .field("tachyk_version", &self.tachyk_version)
            .field("runtime", &self.runtime)
            .field("overlay_mode", &self.overlay_mode)
            .field("node_cpu_millis", &self.node_cpu_millis)
            .field("node_memory_mib", &self.node_memory_mib)
            .finish()
    }
}

impl NodePoolConfig {
    /// Validates pool fields before provisioning or generating Cloud-Init scripts.
    pub fn validate(&self) -> Result<(), AutoscalerError> {
        validate_dns_label(&self.name, "pool name")?;
        if self.max_nodes < self.min_nodes {
            return Err(AutoscalerError::InvalidConfig(format!(
                "pool '{}': max_nodes ({}) must be >= min_nodes ({})",
                self.name, self.max_nodes, self.min_nodes
            )));
        }
        if self.server_type.trim().is_empty() {
            return Err(AutoscalerError::InvalidConfig(format!(
                "pool '{}': server_type must not be empty",
                self.name
            )));
        }
        if self.location.trim().is_empty() {
            return Err(AutoscalerError::InvalidConfig(format!(
                "pool '{}': location must not be empty",
                self.name
            )));
        }
        if self.image.trim().is_empty() {
            return Err(AutoscalerError::InvalidConfig(format!(
                "pool '{}': image must not be empty",
                self.name
            )));
        }
        if self.join_url.trim().is_empty()
            || self.join_url.contains('\n')
            || self.join_url.contains('\r')
            || self.join_url.contains('\0')
        {
            return Err(AutoscalerError::InvalidConfig(format!(
                "pool '{}': join_url must be a non-empty single-line endpoint",
                self.name
            )));
        }
        if self.tachyk_version.trim().is_empty()
            || !self
                .tachyk_version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
        {
            return Err(AutoscalerError::InvalidConfig(format!(
                "pool '{}': tachyk_version '{}' contains invalid characters",
                self.name, self.tachyk_version
            )));
        }
        if !matches!(
            self.runtime.as_str(),
            "auto" | "oci" | "linux-ns" | "sandbox"
        ) {
            return Err(AutoscalerError::InvalidConfig(format!(
                "pool '{}': unsupported runtime '{}' (expected auto, oci, linux-ns, or sandbox)",
                self.name, self.runtime
            )));
        }
        if !matches!(self.overlay_mode.as_str(), "none" | "vxlan" | "wireguard") {
            return Err(AutoscalerError::InvalidConfig(format!(
                "pool '{}': unsupported overlay_mode '{}' (expected none, vxlan, or wireguard)",
                self.name, self.overlay_mode
            )));
        }
        if self.node_cpu_millis == 0 || self.node_memory_mib == 0 {
            return Err(AutoscalerError::InvalidConfig(format!(
                "pool '{}': node_cpu_millis and node_memory_mib must be > 0",
                self.name
            )));
        }
        if let Some(sha) = &self.sha256_amd64 {
            validate_sha256_hex(sha, "sha256_amd64")?;
        }
        if let Some(sha) = &self.sha256_arm64 {
            validate_sha256_hex(sha, "sha256_arm64")?;
        }
        for (k, v) in &self.labels {
            validate_label_kv(k, v)?;
        }
        Ok(())
    }

    /// Resolves the effective join token from `join_token` or `join_token_env`.
    pub fn resolve_join_token(&self) -> Option<String> {
        if let Some(tok) = &self.join_token {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        if let Some(env_name) = &self.join_token_env
            && let Ok(val) = std::env::var(env_name)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        None
    }

    /// Effective labels applied to cloud instances and Kubernetes nodes for this pool.
    pub fn effective_labels(&self) -> BTreeMap<String, String> {
        let mut out = self.labels.clone();
        out.insert(NODE_POOL_LABEL.to_string(), self.name.clone());
        out.insert(MANAGED_BY_LABEL.to_string(), MANAGED_BY_VALUE.to_string());
        out
    }

    /// Returns true if every entry in `node_selector` is satisfied by this pool's labels.
    pub fn matches_node_selector(&self, selector: &BTreeMap<String, String>) -> bool {
        if selector.is_empty() {
            return true;
        }
        let labels = self.effective_labels();
        selector
            .iter()
            .all(|(k, v)| labels.get(k).is_some_and(|lv| lv == v))
    }
}

/// Top-level autoscaler configuration file (JSON or YAML).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoscalerConfig {
    pub pools: Vec<NodePoolConfig>,
}

impl AutoscalerConfig {
    /// Parses either a multi-pool `{ pools: [...] }` document or a single `NodePoolConfig`
    /// from JSON or YAML based on file extension or content.
    pub fn from_file(path: &Path) -> Result<Self, AutoscalerError> {
        let raw = std::fs::read_to_string(path)?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let cfg = if ext == "json" || raw.trim_start().starts_with('{') {
            Self::from_json_str(&raw)?
        } else {
            Self::from_yaml_str(&raw)?
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, AutoscalerError> {
        if let Ok(multi) = serde_json::from_str::<AutoscalerConfig>(raw) {
            return Ok(multi);
        }
        let single = serde_json::from_str::<NodePoolConfig>(raw)?;
        Ok(Self {
            pools: vec![single],
        })
    }

    pub fn from_yaml_str(raw: &str) -> Result<Self, AutoscalerError> {
        if let Ok(multi) = serde_saphyr::from_str::<AutoscalerConfig>(raw) {
            return Ok(multi);
        }
        let single = serde_saphyr::from_str::<NodePoolConfig>(raw)?;
        Ok(Self {
            pools: vec![single],
        })
    }

    pub fn validate(&self) -> Result<(), AutoscalerError> {
        if self.pools.is_empty() {
            return Err(AutoscalerError::InvalidConfig(
                "at least one node pool must be configured".to_string(),
            ));
        }
        let mut seen = BTreeSet::new();
        for pool in &self.pools {
            pool.validate()?;
            if !seen.insert(pool.name.clone()) {
                return Err(AutoscalerError::InvalidConfig(format!(
                    "duplicate node pool name '{}'",
                    pool.name
                )));
            }
        }
        Ok(())
    }
}

fn validate_dns_label(value: &str, field: &str) -> Result<(), AutoscalerError> {
    if value.is_empty() || value.len() > 63 {
        return Err(AutoscalerError::InvalidConfig(format!(
            "{field} '{}' must be 1..=63 characters",
            value
        )));
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(AutoscalerError::InvalidConfig(format!(
            "{field} '{}' must start with a lowercase letter or digit",
            value
        )));
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return Err(AutoscalerError::InvalidConfig(format!(
            "{field} '{}' must end with a lowercase letter or digit",
            value
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(AutoscalerError::InvalidConfig(format!(
            "{field} '{}' may contain only lowercase ASCII letters, digits, and '-'",
            value
        )));
    }
    Ok(())
}

fn validate_sha256_hex(value: &str, field: &str) -> Result<(), AutoscalerError> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AutoscalerError::InvalidConfig(format!(
            "{field} must be a 64-character hex SHA-256 digest"
        )));
    }
    Ok(())
}

fn validate_label_kv(key: &str, val: &str) -> Result<(), AutoscalerError> {
    if key.is_empty()
        || key.len() > 253
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(AutoscalerError::InvalidConfig(format!(
            "invalid label key '{key}'"
        )));
    }
    if val.len() > 63
        || !val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AutoscalerError::InvalidConfig(format!(
            "invalid label value '{val}' for key '{key}'"
        )));
    }
    Ok(())
}

/// POSIX single-quote shell escaping (safe against all command/variable expansion).
pub fn shell_quote(s: &str) -> Result<String, AutoscalerError> {
    if s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err(AutoscalerError::InvalidConfig(
            "control characters (NUL/CR/LF) are not allowed in shell arguments".to_string(),
        ));
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Ok(out)
}

/// Systemd `ExecStart` double-quote escaping.
fn systemd_quote(s: &str) -> Result<String, AutoscalerError> {
    if s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err(AutoscalerError::InvalidConfig(
            "control characters (NUL/CR/LF) are not allowed in systemd unit fields".to_string(),
        ));
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

/// Indents a multi-line file body for a YAML `content: |` block scalar inside `write_files`.
fn indent_yaml_block(content: &str, spaces: usize) -> String {
    let prefix = " ".repeat(spaces);
    let mut out = String::with_capacity(content.len() + content.lines().count() * spaces);
    for line in content.lines() {
        if line.is_empty() {
            out.push('\n');
        } else {
            out.push_str(&prefix);
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Generates a complete `#cloud-config` YAML user-data payload for bootstrapping a blank
/// Linux OS VM into a joined `tachyk` worker node.
pub fn generate_cloud_init_user_data(
    pool: &NodePoolConfig,
    node_name: &str,
    join_token: Option<&str>,
) -> Result<String, AutoscalerError> {
    pool.validate()?;
    validate_dns_label(node_name, "node_name")?;

    let download_base = pool
        .download_base_url
        .as_deref()
        .unwrap_or(DEFAULT_DOWNLOAD_BASE_URL)
        .trim_end_matches('/');
    let q_base = shell_quote(download_base)?;
    let q_version = shell_quote(&pool.tachyk_version)?;
    let q_sha_amd64 = shell_quote(pool.sha256_amd64.as_deref().unwrap_or(""))?;
    let q_sha_arm64 = shell_quote(pool.sha256_arm64.as_deref().unwrap_or(""))?;

    let bootstrap_script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail

BASE_URL={q_base}
VERSION={q_version}
SHA256_AMD64={q_sha_amd64}
SHA256_ARM64={q_sha_arm64}

RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64)
    ARCH="amd64"
    EXPECTED_SHA="$SHA256_AMD64"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    EXPECTED_SHA="$SHA256_ARM64"
    ;;
  *)
    echo "unsupported CPU architecture: $RAW_ARCH" >&2
    exit 1
    ;;
esac

if [ "$VERSION" = "latest" ]; then
  DOWNLOAD_URL="${{BASE_URL}}/latest/download/tachyk-linux-${{ARCH}}.tar.gz"
else
  DOWNLOAD_URL="${{BASE_URL}}/download/${{VERSION}}/tachyk-${{VERSION}}-linux-${{ARCH}}.tar.gz"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
ARCHIVE="${{TMP_DIR}}/tachyk.tar.gz"

curl -fsSL --retry 5 --retry-delay 2 "$DOWNLOAD_URL" -o "$ARCHIVE"

if [ -n "$EXPECTED_SHA" ]; then
  printf '%s  %s\n' "$EXPECTED_SHA" "$ARCHIVE" | sha256sum -c -
fi

if tar -tzf "$ARCHIVE" >/dev/null 2>&1; then
  tar -xzf "$ARCHIVE" -C "$TMP_DIR"
  BIN_PATH="$(find "$TMP_DIR" -maxdepth 3 -type f -name 'tachyk' | head -n 1)"
  if [ -z "$BIN_PATH" ]; then
    echo "tachyk binary not found inside archive" >&2
    exit 1
  fi
  install -m 0755 "$BIN_PATH" /usr/local/bin/tachyk
else
  install -m 0755 "$ARCHIVE" /usr/local/bin/tachyk
fi

systemctl daemon-reload
systemctl enable --now tachyk-agent.service
"#
    );

    let mut exec_args = vec![
        "/usr/local/bin/tachyk".to_string(),
        "join".to_string(),
        "--url".to_string(),
        systemd_quote(&pool.join_url)?,
        "--node-name".to_string(),
        systemd_quote(node_name)?,
        "--runtime".to_string(),
        systemd_quote(&pool.runtime)?,
    ];

    let effective_token = join_token.map(str::trim).filter(|t| !t.is_empty());
    // The join token stays in the 0600 EnvironmentFile (/etc/tachyk/join.env) and is
    // read by `tachyk join` from TACHYK_JOIN_TOKEN, so it never appears in process arguments.
    if pool.overlay_mode != "none" {
        exec_args.push("--overlay-mode".to_string());
        exec_args.push(systemd_quote(&pool.overlay_mode)?);
    }
    if pool.enable_seccomp {
        exec_args.push("--seccomp".to_string());
    }
    if pool.enable_landlock {
        exec_args.push("--landlock".to_string());
    }
    if pool.provider == CloudProviderKind::OpenStack {
        exec_args.push("--cloud-provider".to_string());
        exec_args.push("openstack".to_string());
    }
    for (k, v) in pool.effective_labels() {
        exec_args.push("--label".to_string());
        exec_args.push(systemd_quote(&format!("{k}={v}"))?);
    }

    let exec_start = exec_args.join(" ");
    let env_file_line = if effective_token.is_some() {
        "EnvironmentFile=/etc/tachyk/join.env\n"
    } else {
        ""
    };
    // Nova metadata does not carry the Keystone region, so pass the pool region to the
    // worker agent for the topology.kubernetes.io/region label.
    let region_env_line = match pool
        .openstack_region
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        Some(region) if pool.provider == CloudProviderKind::OpenStack => {
            format!(
                "Environment=TACHYK_OPENSTACK_REGION={}\n",
                systemd_quote(region)?
            )
        }
        _ => String::new(),
    };

    let systemd_unit = format!(
        "[Unit]\n\
         Description=tachyk Worker Node Agent\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         {env_file_line}\
         {region_env_line}\
         ExecStart={exec_start}\n\
         Restart=always\n\
         RestartSec=3\n\
         LimitNOFILE=1048576\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    );

    let mut yaml = String::from("#cloud-config\npackage_update: false\nwrite_files:\n");

    if let Some(tok) = effective_token {
        let q_tok = shell_quote(tok)?;
        let env_content = format!("TACHYK_JOIN_TOKEN={q_tok}\n");
        yaml.push_str(
            "  - path: /etc/tachyk/join.env\n\
             \x20   owner: root:root\n\
             \x20   permissions: \"0600\"\n\
             \x20   content: |\n",
        );
        yaml.push_str(&indent_yaml_block(&env_content, 6));
    }

    yaml.push_str(
        "  - path: /etc/systemd/system/tachyk-agent.service\n\
         \x20   owner: root:root\n\
         \x20   permissions: \"0644\"\n\
         \x20   content: |\n",
    );
    yaml.push_str(&indent_yaml_block(&systemd_unit, 6));

    yaml.push_str(
        "  - path: /usr/local/sbin/tachyk-bootstrap.sh\n\
         \x20   owner: root:root\n\
         \x20   permissions: \"0755\"\n\
         \x20   content: |\n",
    );
    yaml.push_str(&indent_yaml_block(&bootstrap_script, 6));

    yaml.push_str("runcmd:\n  - [\"/usr/local/sbin/tachyk-bootstrap.sh\"]\n");
    Ok(yaml)
}

/// Representation of a cloud VM managed by a `CloudNodeProvider`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudNodeInstance {
    pub provider_id: String,
    pub name: String,
    pub pool_name: String,
    pub status: String,
    pub public_ipv4: Option<String>,
    pub private_ipv4: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub created_at_unix: u64,
}

/// Request passed to `CloudNodeProvider::create_node`.
#[derive(Clone)]
pub struct ProvisionNodeRequest {
    pub pool_name: String,
    pub node_name: String,
    pub server_type: String,
    pub location: String,
    pub image: String,
    pub user_data: String,
    pub labels: BTreeMap<String, String>,
    pub ssh_keys: Vec<String>,
    pub network_id: Option<String>,
    pub network_ids: Vec<String>,
    pub port_ids: Vec<String>,
    pub security_groups: Vec<String>,
    pub server_group_id: Option<String>,
    pub config_drive: bool,
}

impl fmt::Debug for ProvisionNodeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProvisionNodeRequest")
            .field("pool_name", &self.pool_name)
            .field("node_name", &self.node_name)
            .field("server_type", &self.server_type)
            .field("location", &self.location)
            .field("image", &self.image)
            .field("user_data_bytes", &self.user_data.len())
            .field("labels", &self.labels)
            .field("ssh_keys", &self.ssh_keys)
            .field("network_id", &self.network_id)
            .finish()
    }
}

/// Extensible cloud VM lifecycle trait implemented by cloud providers.
pub trait CloudNodeProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    fn list_nodes<'a>(
        &'a self,
        pool_name: &'a str,
    ) -> BoxFuture<'a, Result<Vec<CloudNodeInstance>, AutoscalerError>>;
    fn create_node<'a>(
        &'a self,
        req: ProvisionNodeRequest,
    ) -> BoxFuture<'a, Result<CloudNodeInstance, AutoscalerError>>;
    fn delete_node<'a>(
        &'a self,
        provider_id: &'a str,
    ) -> BoxFuture<'a, Result<(), AutoscalerError>>;
}

/// Hetzner Cloud REST API v1 provider (`POST/GET/DELETE /v1/servers`).
pub struct HetznerCloudProvider {
    client: reqwest::Client,
    api_base_url: String,
    token: String,
}

impl fmt::Debug for HetznerCloudProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HetznerCloudProvider")
            .field("api_base_url", &self.api_base_url)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl HetznerCloudProvider {
    pub fn new(token: String, api_base_url: Option<String>) -> Result<Self, AutoscalerError> {
        let trimmed_token = token.trim().to_string();
        if trimmed_token.is_empty() {
            return Err(AutoscalerError::MissingCredential(
                DEFAULT_HETZNER_TOKEN_ENV.to_string(),
            ));
        }
        let base = api_base_url
            .unwrap_or_else(|| DEFAULT_HETZNER_API_BASE_URL.to_string())
            .trim_end_matches('/')
            .to_string();
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            client,
            api_base_url: base,
            token: trimmed_token,
        })
    }

    pub fn from_env(
        token_env: Option<&str>,
        api_base_url: Option<String>,
    ) -> Result<Self, AutoscalerError> {
        let env_name = token_env.unwrap_or(DEFAULT_HETZNER_TOKEN_ENV);
        let token = std::env::var(env_name)
            .map_err(|_| AutoscalerError::MissingCredential(env_name.to_string()))?;
        Self::new(token, api_base_url)
    }

    fn parse_server(
        server: &Value,
        default_pool: &str,
    ) -> Result<CloudNodeInstance, AutoscalerError> {
        let id_val = server.get("id").ok_or_else(|| AutoscalerError::Provider {
            provider: "hetzner".to_string(),
            status: None,
            message: "missing server.id in Hetzner API response".to_string(),
        })?;
        let provider_id = if let Some(n) = id_val.as_u64() {
            n.to_string()
        } else if let Some(s) = id_val.as_str() {
            s.to_string()
        } else {
            return Err(AutoscalerError::Provider {
                provider: "hetzner".to_string(),
                status: None,
                message: "invalid server.id type in Hetzner API response".to_string(),
            });
        };
        let name = server
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let status = server
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let public_ipv4 = server
            .pointer("/public_net/ipv4/ip")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let private_ipv4 = server
            .pointer("/private_net/0/ip")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let mut labels = BTreeMap::new();
        if let Some(obj) = server.get("labels").and_then(Value::as_object) {
            for (k, v) in obj {
                if let Some(vs) = v.as_str() {
                    labels.insert(k.clone(), vs.to_string());
                }
            }
        }
        let pool_name = labels
            .get(NODE_POOL_LABEL)
            .cloned()
            .unwrap_or_else(|| default_pool.to_string());
        Ok(CloudNodeInstance {
            provider_id,
            name,
            pool_name,
            status,
            public_ipv4,
            private_ipv4,
            labels,
            created_at_unix: now_unix_secs(),
        })
    }
}

impl CloudNodeProvider for HetznerCloudProvider {
    fn provider_name(&self) -> &'static str {
        "hetzner"
    }

    fn list_nodes<'a>(
        &'a self,
        pool_name: &'a str,
    ) -> BoxFuture<'a, Result<Vec<CloudNodeInstance>, AutoscalerError>> {
        Box::pin(async move {
            let selector = format!("{NODE_POOL_LABEL}={pool_name}");
            let url = format!("{}/v1/servers", self.api_base_url);
            let resp = self
                .client
                .get(&url)
                .bearer_auth(&self.token)
                .query(&[("label_selector", selector.as_str()), ("per_page", "50")])
                .send()
                .await?;
            let status = resp.status();
            let body: Value = resp.json().await.map_err(|e| AutoscalerError::Provider {
                provider: "hetzner".to_string(),
                status: Some(status.as_u16()),
                message: format!("failed to decode list_nodes response: {e}"),
            })?;
            if !status.is_success() {
                let msg = body
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .unwrap_or("Hetzner list servers failed")
                    .to_string();
                return Err(AutoscalerError::Provider {
                    provider: "hetzner".to_string(),
                    status: Some(status.as_u16()),
                    message: msg,
                });
            }
            let servers = body
                .get("servers")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut out = Vec::with_capacity(servers.len());
            for s in &servers {
                out.push(Self::parse_server(s, pool_name)?);
            }
            Ok(out)
        })
    }

    fn create_node<'a>(
        &'a self,
        req: ProvisionNodeRequest,
    ) -> BoxFuture<'a, Result<CloudNodeInstance, AutoscalerError>> {
        Box::pin(async move {
            let url = format!("{}/v1/servers", self.api_base_url);
            let mut payload = json!({
                "name": req.node_name,
                "server_type": req.server_type,
                "location": req.location,
                "image": req.image,
                "user_data": req.user_data,
                "labels": req.labels,
                "start_after_create": true,
            });
            if !req.ssh_keys.is_empty()
                && let Some(obj) = payload.as_object_mut()
            {
                obj.insert("ssh_keys".to_string(), json!(req.ssh_keys));
            }
            if let Some(net_id) = req.network_id.as_deref()
                && let Some(obj) = payload.as_object_mut()
            {
                let parsed: u64 = net_id.parse().map_err(|_| {
                    AutoscalerError::InvalidConfig(format!(
                        "Hetzner network_id must be a numeric ID, got '{net_id}'"
                    ))
                })?;
                obj.insert("networks".to_string(), json!([parsed]));
            }
            let resp = self
                .client
                .post(&url)
                .bearer_auth(&self.token)
                .json(&payload)
                .send()
                .await?;
            let status = resp.status();
            let body: Value = resp.json().await.map_err(|e| AutoscalerError::Provider {
                provider: "hetzner".to_string(),
                status: Some(status.as_u16()),
                message: format!("failed to decode create_node response: {e}"),
            })?;
            if !status.is_success() {
                let msg = body
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .unwrap_or("Hetzner create server failed")
                    .to_string();
                return Err(AutoscalerError::Provider {
                    provider: "hetzner".to_string(),
                    status: Some(status.as_u16()),
                    message: msg,
                });
            }
            let server = body
                .get("server")
                .ok_or_else(|| AutoscalerError::Provider {
                    provider: "hetzner".to_string(),
                    status: Some(status.as_u16()),
                    message: "missing 'server' object in create response".to_string(),
                })?;
            Self::parse_server(server, &req.pool_name)
        })
    }

    fn delete_node<'a>(
        &'a self,
        provider_id: &'a str,
    ) -> BoxFuture<'a, Result<(), AutoscalerError>> {
        Box::pin(async move {
            let url = format!("{}/v1/servers/{}", self.api_base_url, provider_id);
            let resp = self
                .client
                .delete(&url)
                .bearer_auth(&self.token)
                .send()
                .await?;
            let status = resp.status();
            if status.is_success() || status.as_u16() == 404 {
                return Ok(());
            }
            let text = resp.text().await.unwrap_or_default();
            Err(AutoscalerError::Provider {
                provider: "hetzner".to_string(),
                status: Some(status.as_u16()),
                message: if text.is_empty() {
                    "Hetzner delete server failed".to_string()
                } else {
                    text
                },
            })
        })
    }
}

/// OpenStack Nova v2.1 compute provider authenticated via Keystone v3.
#[derive(Debug)]
pub struct OpenStackNovaProvider {
    nova: Arc<crate::openstack::NovaClient>,
}

impl OpenStackNovaProvider {
    pub fn new(nova: Arc<crate::openstack::NovaClient>) -> Self {
        Self { nova }
    }

    pub fn from_pool_config(pool: &NodePoolConfig) -> Result<Self, AutoscalerError> {
        let cfg = crate::openstack::OpenStackConfig::load(
            pool.openstack_clouds_file.as_deref().map(Path::new),
            pool.openstack_cloud.as_deref(),
            pool.openstack_region.as_deref(),
        )
        .map_err(|e| AutoscalerError::Provider {
            provider: "openstack".to_string(),
            status: None,
            message: e.to_string(),
        })?;
        let keystone = Arc::new(crate::openstack::KeystoneClient::new(cfg).map_err(|e| {
            AutoscalerError::Provider {
                provider: "openstack".to_string(),
                status: None,
                message: e.to_string(),
            }
        })?);
        Ok(Self {
            nova: Arc::new(crate::openstack::NovaClient::new(keystone)),
        })
    }

    fn map_err(err: crate::openstack::OpenStackError) -> AutoscalerError {
        let status = match &err {
            crate::openstack::OpenStackError::Auth { status, .. } => *status,
            crate::openstack::OpenStackError::QuotaExceeded { status, .. } => Some(*status),
            crate::openstack::OpenStackError::Nova { status, .. } => *status,
            _ => None,
        };
        AutoscalerError::Provider {
            provider: "openstack".to_string(),
            status,
            message: err.to_string(),
        }
    }

    fn to_cloud_instance(
        srv: crate::openstack::NovaServer,
        default_pool: &str,
    ) -> CloudNodeInstance {
        let nova_pool_key = crate::openstack::sanitize_nova_metadata_key(NODE_POOL_LABEL);
        let pool_name = srv
            .metadata
            .get(&nova_pool_key)
            .or_else(|| srv.metadata.get(NODE_POOL_LABEL))
            .cloned()
            .unwrap_or_else(|| default_pool.to_string());
        CloudNodeInstance {
            provider_id: format!("openstack:///{}", srv.id),
            name: srv.name,
            pool_name,
            status: srv.status.to_ascii_lowercase(),
            public_ipv4: srv.public_ipv4,
            private_ipv4: srv.private_ipv4,
            labels: srv.metadata,
            created_at_unix: now_unix_secs(),
        }
    }
}

impl CloudNodeProvider for OpenStackNovaProvider {
    fn provider_name(&self) -> &'static str {
        "openstack"
    }

    fn list_nodes<'a>(
        &'a self,
        pool_name: &'a str,
    ) -> BoxFuture<'a, Result<Vec<CloudNodeInstance>, AutoscalerError>> {
        Box::pin(async move {
            let servers = self.nova.list_servers().await.map_err(Self::map_err)?;
            let nova_pool_key = crate::openstack::sanitize_nova_metadata_key(NODE_POOL_LABEL);
            let out = servers
                .into_iter()
                .filter(|s| {
                    s.metadata
                        .get(&nova_pool_key)
                        .or_else(|| s.metadata.get(NODE_POOL_LABEL))
                        .map(String::as_str)
                        == Some(pool_name)
                        && !matches!(s.status.as_str(), "DELETED" | "SOFT_DELETED")
                })
                .map(|s| Self::to_cloud_instance(s, pool_name))
                .collect();
            Ok(out)
        })
    }

    fn create_node<'a>(
        &'a self,
        req: ProvisionNodeRequest,
    ) -> BoxFuture<'a, Result<CloudNodeInstance, AutoscalerError>> {
        Box::pin(async move {
            let mut network_ids = req.network_ids.clone();
            if network_ids.is_empty()
                && let Some(nid) = req.network_id.as_ref()
            {
                network_ids.push(nid.clone());
            }
            let nova_req = crate::openstack::CreateNovaServerRequest {
                name: req.node_name.clone(),
                flavor: req.server_type.clone(),
                image: req.image.clone(),
                network_ids,
                port_ids: req.port_ids.clone(),
                security_groups: req.security_groups.clone(),
                server_group_id: req.server_group_id.clone(),
                key_name: req.ssh_keys.first().cloned(),
                availability_zone: (!req.location.trim().is_empty()).then(|| req.location.clone()),
                user_data: req.user_data,
                metadata: req.labels,
                config_drive: req.config_drive,
            };
            let created = self
                .nova
                .create_server(nova_req)
                .await
                .map_err(Self::map_err)?;
            Ok(Self::to_cloud_instance(created, &req.pool_name))
        })
    }

    fn delete_node<'a>(
        &'a self,
        provider_id: &'a str,
    ) -> BoxFuture<'a, Result<(), AutoscalerError>> {
        Box::pin(async move {
            self.nova
                .delete_server(provider_id)
                .await
                .map_err(Self::map_err)
        })
    }
}

/// Deterministic in-memory cloud provider for tests and local dry runs.
#[derive(Debug, Default)]
pub struct MockCloudProvider {
    state: Mutex<MockCloudState>,
}

#[derive(Debug, Default)]
struct MockCloudState {
    next_id: u64,
    instances: Vec<CloudNodeInstance>,
    created_requests: Vec<ProvisionNodeRequest>,
    deleted_ids: Vec<String>,
}

impl MockCloudProvider {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn seed_instance(&self, inst: CloudNodeInstance) {
        self.state.lock().instances.push(inst);
    }
    pub fn created_count(&self) -> usize {
        self.state.lock().created_requests.len()
    }
    pub fn deleted_ids(&self) -> Vec<String> {
        self.state.lock().deleted_ids.clone()
    }
    pub fn all_instances(&self) -> Vec<CloudNodeInstance> {
        self.state.lock().instances.clone()
    }
}

impl CloudNodeProvider for MockCloudProvider {
    fn provider_name(&self) -> &'static str {
        "mock"
    }
    fn list_nodes<'a>(
        &'a self,
        pool_name: &'a str,
    ) -> BoxFuture<'a, Result<Vec<CloudNodeInstance>, AutoscalerError>> {
        Box::pin(async move {
            let st = self.state.lock();
            Ok(st
                .instances
                .iter()
                .filter(|i| i.pool_name == pool_name)
                .cloned()
                .collect())
        })
    }
    fn create_node<'a>(
        &'a self,
        req: ProvisionNodeRequest,
    ) -> BoxFuture<'a, Result<CloudNodeInstance, AutoscalerError>> {
        Box::pin(async move {
            let mut st = self.state.lock();
            st.next_id += 1;
            let id = format!("mock-vm-{}", st.next_id);
            let inst = CloudNodeInstance {
                provider_id: id,
                name: req.node_name.clone(),
                pool_name: req.pool_name.clone(),
                status: "initializing".to_string(),
                public_ipv4: Some(format!("192.0.2.{}", (st.next_id % 250).max(1))),
                private_ipv4: Some(format!("10.0.0.{}", (st.next_id % 250).max(1))),
                labels: req.labels.clone(),
                created_at_unix: now_unix_secs(),
            };
            st.created_requests.push(req);
            st.instances.push(inst.clone());
            Ok(inst)
        })
    }
    fn delete_node<'a>(
        &'a self,
        provider_id: &'a str,
    ) -> BoxFuture<'a, Result<(), AutoscalerError>> {
        Box::pin(async move {
            let mut st = self.state.lock();
            st.instances.retain(|i| i.provider_id != provider_id);
            st.deleted_ids.push(provider_id.to_string());
            Ok(())
        })
    }
}

/// Snapshot of a Kubernetes `v1/Node` object used by the autoscaler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterNode {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub unschedulable: bool,
    pub ready: bool,
    pub cpu_millis: u64,
    pub memory_mib: u64,
}

/// Snapshot of a Kubernetes `v1/Pod` object used by the autoscaler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterPod {
    pub namespace: String,
    pub name: String,
    pub phase: String,
    pub node_name: Option<String>,
    pub unschedulable: bool,
    pub is_daemonset: bool,
    pub is_mirror_or_static: bool,
    pub cpu_request_millis: u64,
    pub memory_request_mib: u64,
    pub node_selector: BTreeMap<String, String>,
}

/// Cluster state and drain operations required by `NodeAutoscaler`.
pub trait ClusterStateClient: Send + Sync {
    fn list_nodes(&self) -> BoxFuture<'_, Result<Vec<ClusterNode>, AutoscalerError>>;
    fn list_pods(&self) -> BoxFuture<'_, Result<Vec<ClusterPod>, AutoscalerError>>;
    fn cordon_node<'a>(&'a self, node_name: &'a str) -> BoxFuture<'a, Result<(), AutoscalerError>>;
    fn evict_pod<'a>(
        &'a self,
        namespace: &'a str,
        pod_name: &'a str,
    ) -> BoxFuture<'a, Result<(), AutoscalerError>>;
    fn delete_node<'a>(&'a self, node_name: &'a str) -> BoxFuture<'a, Result<(), AutoscalerError>>;
}

/// Kubernetes HTTP/JSON API client implementing `ClusterStateClient`.
pub struct HttpClusterClient {
    client: reqwest::Client,
    api_base_url: String,
    bearer_token: Option<String>,
}

impl fmt::Debug for HttpClusterClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClusterClient")
            .field("api_base_url", &self.api_base_url)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl HttpClusterClient {
    pub fn new(
        api_base_url: String,
        bearer_token: Option<String>,
    ) -> Result<Self, AutoscalerError> {
        let base = api_base_url.trim().trim_end_matches('/').to_string();
        if base.is_empty() {
            return Err(AutoscalerError::InvalidConfig(
                "cluster API URL must not be empty".to_string(),
            ));
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            client,
            api_base_url: base,
            bearer_token: bearer_token.filter(|t| !t.trim().is_empty()),
        })
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(tok) = &self.bearer_token {
            req.bearer_auth(tok)
        } else {
            req
        }
    }

    fn parse_node(item: &Value) -> ClusterNode {
        let name = item
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let mut labels = BTreeMap::new();
        if let Some(obj) = item.pointer("/metadata/labels").and_then(Value::as_object) {
            for (k, v) in obj {
                if let Some(vs) = v.as_str() {
                    labels.insert(k.clone(), vs.to_string());
                }
            }
        }
        let unschedulable = item
            .pointer("/spec/unschedulable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ready = item
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .is_some_and(|conds| {
                conds.iter().any(|c| {
                    c.get("type").and_then(Value::as_str) == Some("Ready")
                        && c.get("status").and_then(Value::as_str) == Some("True")
                })
            });
        let cpu_millis = item
            .pointer("/status/allocatable/cpu")
            .or_else(|| item.pointer("/status/capacity/cpu"))
            .and_then(Value::as_str)
            .and_then(parse_quantity_cpu_nanos)
            .map(|n| n / 1_000_000)
            .unwrap_or(DEFAULT_NODE_CPU_MILLIS);
        let memory_mib = item
            .pointer("/status/allocatable/memory")
            .or_else(|| item.pointer("/status/capacity/memory"))
            .and_then(Value::as_str)
            .and_then(parse_quantity_memory_bytes)
            .map(|b| b / (1024 * 1024))
            .unwrap_or(DEFAULT_NODE_MEMORY_MIB);
        ClusterNode {
            name,
            labels,
            unschedulable,
            ready,
            cpu_millis,
            memory_mib,
        }
    }

    fn parse_pod(item: &Value) -> ClusterPod {
        let namespace = item
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_string();
        let name = item
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let phase = item
            .pointer("/status/phase")
            .and_then(Value::as_str)
            .unwrap_or("Pending")
            .to_string();
        let node_name = item
            .pointer("/spec/nodeName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let unschedulable_cond = item
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .is_some_and(|conds| {
                conds.iter().any(|c| {
                    c.get("type").and_then(Value::as_str) == Some("PodScheduled")
                        && c.get("status").and_then(Value::as_str) == Some("False")
                        && c.get("reason").and_then(Value::as_str) == Some("Unschedulable")
                })
            });
        let unschedulable = unschedulable_cond || (phase == "Pending" && node_name.is_none());
        let is_daemonset = item
            .pointer("/metadata/ownerReferences")
            .and_then(Value::as_array)
            .is_some_and(|owners| {
                owners
                    .iter()
                    .any(|o| o.get("kind").and_then(Value::as_str) == Some("DaemonSet"))
            });
        let is_mirror_or_static = item
            .pointer("/metadata/annotations/kubernetes.io~1config.mirror")
            .is_some();
        let mut cpu_request_millis = 0u64;
        let mut memory_request_mib = 0u64;
        if let Some(containers) = item.pointer("/spec/containers").and_then(Value::as_array) {
            for c in containers {
                if let Some(cpu_str) = c.pointer("/resources/requests/cpu").and_then(Value::as_str)
                    && let Some(nanos) = parse_quantity_cpu_nanos(cpu_str)
                {
                    cpu_request_millis = cpu_request_millis.saturating_add(nanos / 1_000_000);
                }
                if let Some(mem_str) = c
                    .pointer("/resources/requests/memory")
                    .and_then(Value::as_str)
                    && let Some(bytes) = parse_quantity_memory_bytes(mem_str)
                {
                    memory_request_mib = memory_request_mib.saturating_add(bytes / (1024 * 1024));
                }
            }
        }
        let mut node_selector = BTreeMap::new();
        if let Some(obj) = item
            .pointer("/spec/nodeSelector")
            .and_then(Value::as_object)
        {
            for (k, v) in obj {
                if let Some(vs) = v.as_str() {
                    node_selector.insert(k.clone(), vs.to_string());
                }
            }
        }
        ClusterPod {
            namespace,
            name,
            phase,
            node_name,
            unschedulable,
            is_daemonset,
            is_mirror_or_static,
            cpu_request_millis,
            memory_request_mib,
            node_selector,
        }
    }
}

impl ClusterStateClient for HttpClusterClient {
    fn list_nodes(&self) -> BoxFuture<'_, Result<Vec<ClusterNode>, AutoscalerError>> {
        Box::pin(async move {
            let url = format!("{}/api/v1/nodes", self.api_base_url);
            let resp = self.apply_auth(self.client.get(&url)).send().await?;
            let status = resp.status();
            if !status.is_success() {
                return Err(AutoscalerError::ClusterApi {
                    status: Some(status.as_u16()),
                    message: format!("GET {url} failed"),
                });
            }
            let body: Value = resp.json().await?;
            let items = body
                .get("items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(items.iter().map(Self::parse_node).collect())
        })
    }

    fn list_pods(&self) -> BoxFuture<'_, Result<Vec<ClusterPod>, AutoscalerError>> {
        Box::pin(async move {
            let url = format!("{}/api/v1/pods", self.api_base_url);
            let resp = self.apply_auth(self.client.get(&url)).send().await?;
            let status = resp.status();
            if !status.is_success() {
                return Err(AutoscalerError::ClusterApi {
                    status: Some(status.as_u16()),
                    message: format!("GET {url} failed"),
                });
            }
            let body: Value = resp.json().await?;
            let items = body
                .get("items")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            Ok(items.iter().map(Self::parse_pod).collect())
        })
    }

    fn cordon_node<'a>(&'a self, node_name: &'a str) -> BoxFuture<'a, Result<(), AutoscalerError>> {
        Box::pin(async move {
            let url = format!("{}/api/v1/nodes/{}", self.api_base_url, node_name);
            let patch = json!({ "spec": { "unschedulable": true } });
            let resp = self
                .apply_auth(
                    self.client
                        .patch(&url)
                        .header("Content-Type", "application/merge-patch+json")
                        .json(&patch),
                )
                .send()
                .await?;
            let status = resp.status();
            if status.is_success() || status.as_u16() == 404 {
                return Ok(());
            }
            Err(AutoscalerError::ClusterApi {
                status: Some(status.as_u16()),
                message: format!("PATCH {url} (cordon) failed"),
            })
        })
    }

    fn evict_pod<'a>(
        &'a self,
        namespace: &'a str,
        pod_name: &'a str,
    ) -> BoxFuture<'a, Result<(), AutoscalerError>> {
        Box::pin(async move {
            let evict_url = format!(
                "{}/api/v1/namespaces/{}/pods/{}/eviction",
                self.api_base_url, namespace, pod_name
            );
            let body = json!({ "apiVersion": "policy/v1", "kind": "Eviction", "metadata": { "name": pod_name, "namespace": namespace } });
            let resp = self
                .apply_auth(self.client.post(&evict_url).json(&body))
                .send()
                .await?;
            let status = resp.status();
            if status.is_success() || status.as_u16() == 404 {
                return Ok(());
            }
            let del_url = format!(
                "{}/api/v1/namespaces/{}/pods/{}",
                self.api_base_url, namespace, pod_name
            );
            let del_resp = self.apply_auth(self.client.delete(&del_url)).send().await?;
            let del_status = del_resp.status();
            if del_status.is_success() || del_status.as_u16() == 404 {
                return Ok(());
            }
            Err(AutoscalerError::ClusterApi {
                status: Some(del_status.as_u16()),
                message: format!("failed to evict/delete pod {namespace}/{pod_name}"),
            })
        })
    }

    fn delete_node<'a>(&'a self, node_name: &'a str) -> BoxFuture<'a, Result<(), AutoscalerError>> {
        Box::pin(async move {
            let url = format!("{}/api/v1/nodes/{}", self.api_base_url, node_name);
            let resp = self.apply_auth(self.client.delete(&url)).send().await?;
            let status = resp.status();
            if status.is_success() || status.as_u16() == 404 {
                return Ok(());
            }
            Err(AutoscalerError::ClusterApi {
                status: Some(status.as_u16()),
                message: format!("DELETE {url} failed"),
            })
        })
    }
}

/// Prometheus-compatible atomic metrics for the Node Autoscaler.
#[derive(Debug, Default)]
pub struct AutoscalerMetrics {
    pub scale_up_total: AtomicU64,
    pub scale_down_total: AtomicU64,
    pub managed_nodes: AtomicU64,
    pub provisioning_nodes: AtomicU64,
    pub errors_total: AtomicU64,
}

impl AutoscalerMetrics {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn render_prometheus(&self) -> String {
        format!(
            "# HELP tachyk_autoscaler_scale_up_total Total number of worker nodes provisioned by the autoscaler.\n\
             # TYPE tachyk_autoscaler_scale_up_total counter\n\
             tachyk_autoscaler_scale_up_total {}\n\
             # HELP tachyk_autoscaler_scale_down_total Total number of idle worker nodes terminated by the autoscaler.\n\
             # TYPE tachyk_autoscaler_scale_down_total counter\n\
             tachyk_autoscaler_scale_down_total {}\n\
             # HELP tachyk_autoscaler_managed_nodes Current number of worker nodes managed across all pools.\n\
             # TYPE tachyk_autoscaler_managed_nodes gauge\n\
             tachyk_autoscaler_managed_nodes {}\n\
             # HELP tachyk_autoscaler_provisioning_nodes Current number of cloud VMs booting and not yet Ready.\n\
             # TYPE tachyk_autoscaler_provisioning_nodes gauge\n\
             tachyk_autoscaler_provisioning_nodes {}\n\
             # HELP tachyk_autoscaler_errors_total Total number of reconciliation or cloud provider errors.\n\
             # TYPE tachyk_autoscaler_errors_total counter\n\
             tachyk_autoscaler_errors_total {}\n",
            self.scale_up_total.load(Ordering::Relaxed),
            self.scale_down_total.load(Ordering::Relaxed),
            self.managed_nodes.load(Ordering::Relaxed),
            self.provisioning_nodes.load(Ordering::Relaxed),
            self.errors_total.load(Ordering::Relaxed),
        )
    }
}

/// Summary of one reconciliation pass across all configured node pools.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReconcileReport {
    pub scaled_up: Vec<String>,
    pub scaled_down: Vec<String>,
    pub managed_nodes: u64,
    pub provisioning_nodes: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
struct InFlightProvision {
    pool_name: String,
    #[allow(dead_code)]
    provider_id: String,
    started_at_unix: u64,
}

/// Active Node Autoscaler reconciler.
pub struct NodeAutoscaler {
    pools: Vec<NodePoolConfig>,
    providers: HashMap<String, Arc<dyn CloudNodeProvider>>,
    cluster: Arc<dyn ClusterStateClient>,
    metrics: Arc<AutoscalerMetrics>,
    dry_run: bool,
    in_flight: HashMap<String, InFlightProvision>,
    idle_since: HashMap<String, u64>,
    name_seq: u64,
}

impl NodeAutoscaler {
    pub fn new(
        pools: Vec<NodePoolConfig>,
        providers: HashMap<String, Arc<dyn CloudNodeProvider>>,
        cluster: Arc<dyn ClusterStateClient>,
        dry_run: bool,
    ) -> Result<Self, AutoscalerError> {
        if pools.is_empty() {
            return Err(AutoscalerError::InvalidConfig(
                "NodeAutoscaler requires at least one pool".to_string(),
            ));
        }
        for pool in &pools {
            pool.validate()?;
            if !providers.contains_key(&pool.name) {
                return Err(AutoscalerError::InvalidConfig(format!(
                    "no CloudNodeProvider registered for pool '{}'",
                    pool.name
                )));
            }
        }
        Ok(Self {
            pools,
            providers,
            cluster,
            metrics: Arc::new(AutoscalerMetrics::new()),
            dry_run,
            in_flight: HashMap::new(),
            idle_since: HashMap::new(),
            name_seq: 0,
        })
    }

    pub fn metrics(&self) -> Arc<AutoscalerMetrics> {
        Arc::clone(&self.metrics)
    }

    pub async fn reconcile_once(&mut self) -> ReconcileReport {
        self.reconcile_once_at(now_unix_secs()).await
    }

    pub async fn reconcile_once_at(&mut self, now_unix: u64) -> ReconcileReport {
        let mut report = ReconcileReport::default();
        let k8s_nodes = match self.cluster.list_nodes().await {
            Ok(nodes) => nodes,
            Err(e) => {
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                report.errors.push(format!("list_nodes failed: {e}"));
                return report;
            }
        };
        let k8s_pods = match self.cluster.list_pods().await {
            Ok(pods) => pods,
            Err(e) => {
                self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                report.errors.push(format!("list_pods failed: {e}"));
                return report;
            }
        };

        let ready_node_names: BTreeSet<&str> = k8s_nodes
            .iter()
            .filter(|n| n.ready)
            .map(|n| n.name.as_str())
            .collect();
        let mut total_managed = 0u64;
        let mut total_provisioning = 0u64;
        let pools = self.pools.clone();

        for pool in &pools {
            let Some(provider) = self.providers.get(&pool.name).cloned() else {
                continue;
            };
            self.in_flight.retain(|node_name, entry| {
                if entry.pool_name != pool.name {
                    return true;
                }
                if ready_node_names.contains(node_name.as_str()) {
                    return false;
                }
                now_unix.saturating_sub(entry.started_at_unix) < pool.provisioning_timeout_secs
            });

            let cloud_nodes = match provider.list_nodes(&pool.name).await {
                Ok(list) => list,
                Err(e) => {
                    self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                    report
                        .errors
                        .push(format!("pool '{}' list_nodes failed: {e}", pool.name));
                    continue;
                }
            };

            let cloud_by_name: HashMap<String, CloudNodeInstance> = cloud_nodes
                .iter()
                .map(|c| (c.name.clone(), c.clone()))
                .collect();
            let managed_k8s_nodes: Vec<&ClusterNode> = k8s_nodes
                .iter()
                .filter(|n| {
                    n.labels.get(NODE_POOL_LABEL).map(String::as_str) == Some(pool.name.as_str())
                        || cloud_by_name.contains_key(&n.name)
                })
                .collect();

            let mut all_pool_node_names: BTreeSet<String> = BTreeSet::new();
            for n in &managed_k8s_nodes {
                all_pool_node_names.insert(n.name.clone());
            }
            for c in &cloud_nodes {
                all_pool_node_names.insert(c.name.clone());
            }
            for (name, entry) in &self.in_flight {
                if entry.pool_name == pool.name {
                    all_pool_node_names.insert(name.clone());
                }
            }

            let mut current_total = all_pool_node_names.len() as u32;
            let mut provisioning_count = all_pool_node_names
                .iter()
                .filter(|name| !ready_node_names.contains(name.as_str()))
                .count() as u32;

            let pending_pods: Vec<&ClusterPod> = k8s_pods
                .iter()
                .filter(|p| {
                    p.phase == "Pending"
                        && p.node_name.is_none()
                        && p.unschedulable
                        && pool.matches_node_selector(&p.node_selector)
                })
                .collect();

            let floor_needed = pool.min_nodes.saturating_sub(current_total);
            let demand_needed = if pending_pods.is_empty() {
                0
            } else {
                let mut sum_cpu = 0u64;
                let mut sum_mem = 0u64;
                for p in &pending_pods {
                    sum_cpu = sum_cpu.saturating_add(p.cpu_request_millis.max(100));
                    sum_mem = sum_mem.saturating_add(p.memory_request_mib.max(64));
                }
                let by_cpu = sum_cpu.div_ceil(pool.node_cpu_millis);
                let by_mem = sum_mem.div_ceil(pool.node_memory_mib);
                let raw_needed = by_cpu.max(by_mem).max(1) as u32;
                raw_needed.saturating_sub(provisioning_count)
            };

            let headroom = pool.max_nodes.saturating_sub(current_total);
            let to_create = floor_needed.max(demand_needed).min(headroom);

            for _ in 0..to_create {
                let node_name = self.next_node_name(&pool.name, now_unix);
                let token = pool.resolve_join_token();
                let user_data =
                    match generate_cloud_init_user_data(pool, &node_name, token.as_deref()) {
                        Ok(ud) => ud,
                        Err(e) => {
                            self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                            report.errors.push(format!(
                                "pool '{}' cloud-init error for '{node_name}': {e}",
                                pool.name
                            ));
                            break;
                        }
                    };
                if self.dry_run {
                    report.scaled_up.push(node_name);
                    current_total += 1;
                    provisioning_count += 1;
                    continue;
                }
                let req = ProvisionNodeRequest {
                    pool_name: pool.name.clone(),
                    node_name: node_name.clone(),
                    server_type: pool.server_type.clone(),
                    location: pool.location.clone(),
                    image: pool.image.clone(),
                    user_data,
                    labels: pool.effective_labels(),
                    ssh_keys: pool.ssh_keys.clone(),
                    network_id: pool.network_id.clone(),
                    network_ids: pool.network_ids.clone(),
                    port_ids: pool.port_ids.clone(),
                    security_groups: pool.security_groups.clone(),
                    server_group_id: pool.server_group_id.clone(),
                    config_drive: pool.config_drive,
                };
                match provider.create_node(req).await {
                    Ok(inst) => {
                        self.in_flight.insert(
                            node_name.clone(),
                            InFlightProvision {
                                pool_name: pool.name.clone(),
                                provider_id: inst.provider_id,
                                started_at_unix: now_unix,
                            },
                        );
                        self.metrics.scale_up_total.fetch_add(1, Ordering::Relaxed);
                        report.scaled_up.push(node_name);
                        current_total += 1;
                        provisioning_count += 1;
                    }
                    Err(e) => {
                        self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                        report.errors.push(format!(
                            "pool '{}' create_node '{}' failed: {e}",
                            pool.name, node_name
                        ));
                        break;
                    }
                }
            }

            if pending_pods.is_empty() {
                for node in &managed_k8s_nodes {
                    let active_non_ds_pods: Vec<&ClusterPod> = k8s_pods
                        .iter()
                        .filter(|p| {
                            p.node_name.as_deref() == Some(node.name.as_str())
                                && p.phase != "Succeeded"
                                && p.phase != "Failed"
                                && !p.is_daemonset
                                && !p.is_mirror_or_static
                        })
                        .collect();
                    if !active_non_ds_pods.is_empty() {
                        self.idle_since.remove(&node.name);
                        continue;
                    }
                    let idle_start = *self.idle_since.entry(node.name.clone()).or_insert(now_unix);
                    if current_total <= pool.min_nodes {
                        continue;
                    }
                    if now_unix.saturating_sub(idle_start) < pool.scale_down_cooldown_secs {
                        continue;
                    }
                    if self.dry_run {
                        report.scaled_down.push(node.name.clone());
                        current_total = current_total.saturating_sub(1);
                        continue;
                    }
                    if let Err(e) = self.cluster.cordon_node(&node.name).await {
                        self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                        report
                            .errors
                            .push(format!("cordon_node '{}' failed: {e}", node.name));
                        continue;
                    }
                    let mut drain_ok = true;
                    for pod in k8s_pods.iter().filter(|p| {
                        p.node_name.as_deref() == Some(node.name.as_str())
                            && !p.is_daemonset
                            && !p.is_mirror_or_static
                    }) {
                        if let Err(e) = self.cluster.evict_pod(&pod.namespace, &pod.name).await {
                            self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                            report.errors.push(format!(
                                "evict_pod '{}/{}' on '{}' failed: {e}",
                                pod.namespace, pod.name, node.name
                            ));
                            drain_ok = false;
                        }
                    }
                    if !drain_ok {
                        continue;
                    }
                    if let Err(e) = self.cluster.delete_node(&node.name).await {
                        self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                        report
                            .errors
                            .push(format!("delete_node '{}' failed: {e}", node.name));
                        continue;
                    }
                    if let Some(cloud_inst) = cloud_by_name.get(&node.name)
                        && let Err(e) = provider.delete_node(&cloud_inst.provider_id).await
                    {
                        self.metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                        report.errors.push(format!(
                            "provider delete_node '{}' ({}) failed: {e}",
                            node.name, cloud_inst.provider_id
                        ));
                        continue;
                    }
                    self.idle_since.remove(&node.name);
                    self.in_flight.remove(&node.name);
                    self.metrics
                        .scale_down_total
                        .fetch_add(1, Ordering::Relaxed);
                    report.scaled_down.push(node.name.clone());
                    current_total = current_total.saturating_sub(1);
                }
            } else {
                for node in &managed_k8s_nodes {
                    self.idle_since.remove(&node.name);
                }
            }
            total_managed += u64::from(current_total);
            total_provisioning += u64::from(provisioning_count);
        }

        self.metrics
            .managed_nodes
            .store(total_managed, Ordering::Relaxed);
        self.metrics
            .provisioning_nodes
            .store(total_provisioning, Ordering::Relaxed);
        report.managed_nodes = total_managed;
        report.provisioning_nodes = total_provisioning;
        report
    }

    fn next_node_name(&mut self, pool_name: &str, now_unix: u64) -> String {
        self.name_seq = self.name_seq.wrapping_add(1);
        let suffix = format!("{:x}-{}", now_unix & 0xFFFFF, self.name_seq);
        let max_prefix = 63usize.saturating_sub(suffix.len() + 1);
        let prefix = pool_name[..pool_name.len().min(max_prefix)].trim_end_matches('-');
        format!("{prefix}-{suffix}")
    }
}

/// Builds a `CloudNodeProvider` map from an `AutoscalerConfig`.
pub fn build_providers_from_config(
    cfg: &AutoscalerConfig,
) -> Result<HashMap<String, Arc<dyn CloudNodeProvider>>, AutoscalerError> {
    let mut map: HashMap<String, Arc<dyn CloudNodeProvider>> = HashMap::new();
    for pool in &cfg.pools {
        let provider: Arc<dyn CloudNodeProvider> = match pool.provider {
            CloudProviderKind::Hetzner => Arc::new(HetznerCloudProvider::from_env(
                pool.hetzner_token_env.as_deref(),
                pool.hetzner_api_base_url.clone(),
            )?),
            CloudProviderKind::OpenStack => {
                Arc::new(OpenStackNovaProvider::from_pool_config(pool)?)
            }
            CloudProviderKind::Mock => Arc::new(MockCloudProvider::new()),
        };
        map.insert(pool.name.clone(), provider);
    }
    Ok(map)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_pool() -> NodePoolConfig {
        NodePoolConfig {
            name: "workers-fsn1".to_string(),
            provider: CloudProviderKind::Mock,
            min_nodes: 0,
            max_nodes: 4,
            server_type: "cx23".to_string(),
            location: "fsn1".to_string(),
            image: "ubuntu-24.04".to_string(),
            ssh_keys: vec!["ops-key".to_string()],
            network_id: Some("42".to_string()),
            network_ids: vec![],
            port_ids: vec![],
            security_groups: vec![],
            server_group_id: None,
            config_drive: true,
            join_url: "10.0.0.10:7443".to_string(),
            join_token: Some("tok-secret-123".to_string()),
            join_token_env: None,
            tachyk_version: "v0.3.0".to_string(),
            download_base_url: None,
            sha256_amd64: Some("a".repeat(64)),
            sha256_arm64: Some("b".repeat(64)),
            runtime: "auto".to_string(),
            enable_seccomp: true,
            enable_landlock: true,
            overlay_mode: "wireguard".to_string(),
            labels: BTreeMap::from([("tier".to_string(), "compute".to_string())]),
            taints: vec![],
            scale_down_cooldown_secs: 300,
            provisioning_timeout_secs: 300,
            node_cpu_millis: 2_000,
            node_memory_mib: 4_096,
            hetzner_api_base_url: None,
            hetzner_token_env: None,
            openstack_clouds_file: None,
            openstack_cloud: None,
            openstack_region: None,
        }
    }

    #[derive(Default)]
    struct InMemoryCluster {
        state: Mutex<InMemoryClusterState>,
    }

    #[derive(Default)]
    struct InMemoryClusterState {
        nodes: Vec<ClusterNode>,
        pods: Vec<ClusterPod>,
        cordoned: Vec<String>,
        evicted: Vec<(String, String)>,
        deleted_nodes: Vec<String>,
    }

    impl InMemoryCluster {
        fn add_node(&self, node: ClusterNode) {
            self.state.lock().nodes.push(node);
        }
        fn add_pod(&self, pod: ClusterPod) {
            self.state.lock().pods.push(pod);
        }
        fn clear_pods(&self) {
            self.state.lock().pods.clear();
        }
    }

    impl ClusterStateClient for InMemoryCluster {
        fn list_nodes(&self) -> BoxFuture<'_, Result<Vec<ClusterNode>, AutoscalerError>> {
            Box::pin(async move { Ok(self.state.lock().nodes.clone()) })
        }
        fn list_pods(&self) -> BoxFuture<'_, Result<Vec<ClusterPod>, AutoscalerError>> {
            Box::pin(async move { Ok(self.state.lock().pods.clone()) })
        }
        fn cordon_node<'a>(
            &'a self,
            node_name: &'a str,
        ) -> BoxFuture<'a, Result<(), AutoscalerError>> {
            Box::pin(async move {
                let mut st = self.state.lock();
                if let Some(n) = st.nodes.iter_mut().find(|n| n.name == node_name) {
                    n.unschedulable = true;
                }
                st.cordoned.push(node_name.to_string());
                Ok(())
            })
        }
        fn evict_pod<'a>(
            &'a self,
            namespace: &'a str,
            pod_name: &'a str,
        ) -> BoxFuture<'a, Result<(), AutoscalerError>> {
            Box::pin(async move {
                let mut st = self.state.lock();
                st.pods
                    .retain(|p| !(p.namespace == namespace && p.name == pod_name));
                st.evicted
                    .push((namespace.to_string(), pod_name.to_string()));
                Ok(())
            })
        }
        fn delete_node<'a>(
            &'a self,
            node_name: &'a str,
        ) -> BoxFuture<'a, Result<(), AutoscalerError>> {
            Box::pin(async move {
                let mut st = self.state.lock();
                st.nodes.retain(|n| n.name != node_name);
                st.deleted_nodes.push(node_name.to_string());
                Ok(())
            })
        }
    }

    #[test]
    fn cloud_init_generates_valid_blank_os_bootstrap_with_checksums_and_systemd() {
        let pool = sample_pool();
        let ud = generate_cloud_init_user_data(&pool, "workers-fsn1-1", Some("tok-secret-123"))
            .expect("cloud-init generation should succeed");
        assert!(ud.starts_with("#cloud-config\n"));
        let parsed: Value = serde_saphyr::from_str(&ud).expect("cloud-init must be valid YAML");
        assert!(
            parsed
                .get("write_files")
                .and_then(Value::as_array)
                .is_some()
        );
        assert!(parsed.get("runcmd").and_then(Value::as_array).is_some());
        assert!(ud.contains("x86_64|amd64"));
        assert!(ud.contains("aarch64|arm64"));
        assert!(ud.contains(&"a".repeat(64)));
        assert!(ud.contains(&"b".repeat(64)));
        assert!(ud.contains("sha256sum -c -"));
        assert!(ud.contains("/etc/tachyk/join.env"));
        assert!(ud.contains("permissions: \"0600\""));
        assert!(ud.contains("/etc/systemd/system/tachyk-agent.service"));
        assert!(ud.contains("Restart=always"));
        assert!(ud.contains("--url \"10.0.0.10:7443\""));
        assert!(ud.contains("--node-name \"workers-fsn1-1\""));
        assert!(ud.contains("--runtime \"auto\""));
        assert!(ud.contains("--overlay-mode \"wireguard\""));
        assert!(ud.contains("--seccomp"));
        assert!(ud.contains("--landlock"));
        assert!(!ud.contains("--token"));
        assert!(ud.contains("EnvironmentFile=/etc/tachyk/join.env"));
        assert!(ud.contains("tachyk.dev/node-pool=workers-fsn1"));
    }

    #[test]
    fn cloud_init_rejects_injection_in_node_name_and_escapes_special_token() {
        let pool = sample_pool();
        assert!(generate_cloud_init_user_data(&pool, "node; rm -rf /", Some("tok")).is_err());
        let tricky_token = "tok'$(whoami)`id`";
        let ud = generate_cloud_init_user_data(&pool, "worker-safe-1", Some(tricky_token))
            .expect("tricky token should be safely escaped");
        assert!(ud.contains("TACHYK_JOIN_TOKEN='tok'\\''$(whoami)`id`'"));
        let _: Value = serde_saphyr::from_str(&ud).expect("escaped cloud-init must be valid YAML");
        let mut bad_pool = pool.clone();
        bad_pool.join_url = "10.0.0.10:7443\nExecStartPre=/bin/evil".to_string();
        assert!(generate_cloud_init_user_data(&bad_pool, "worker-1", None).is_err());
    }

    #[test]
    fn cloud_init_supports_latest_version_and_omits_optional_flags_when_disabled() {
        let mut pool = sample_pool();
        pool.tachyk_version = "latest".to_string();
        pool.enable_seccomp = false;
        pool.enable_landlock = false;
        pool.overlay_mode = "none".to_string();
        pool.sha256_amd64 = None;
        pool.sha256_arm64 = None;
        let ud = generate_cloud_init_user_data(&pool, "worker-min-1", None).unwrap();
        assert!(ud.contains("VERSION='latest'"));
        assert!(!ud.contains("/etc/tachyk/join.env"));
        assert!(!ud.contains("--token"));
        assert!(!ud.contains("--seccomp"));
        assert!(!ud.contains("--landlock"));
        assert!(!ud.contains("--overlay-mode"));
    }

    #[tokio::test]
    async fn reconciler_scales_up_for_pending_pods_dedups_in_flight_and_caps_max_nodes() {
        let mut pool = sample_pool();
        pool.min_nodes = 0;
        pool.max_nodes = 3;
        pool.node_cpu_millis = 2_000;
        pool.node_memory_mib = 4_096;
        let provider = Arc::new(MockCloudProvider::new());
        let cluster = Arc::new(InMemoryCluster::default());
        for i in 0..3 {
            cluster.add_pod(ClusterPod {
                namespace: "default".to_string(),
                name: format!("web-{i}"),
                phase: "Pending".to_string(),
                node_name: None,
                unschedulable: true,
                is_daemonset: false,
                is_mirror_or_static: false,
                cpu_request_millis: 1_500,
                memory_request_mib: 512,
                node_selector: BTreeMap::new(),
            });
        }
        let mut providers: HashMap<String, Arc<dyn CloudNodeProvider>> = HashMap::new();
        providers.insert(pool.name.clone(), provider.clone());
        let mut autoscaler =
            NodeAutoscaler::new(vec![pool], providers, cluster.clone(), false).unwrap();
        let r1 = autoscaler.reconcile_once_at(1_000).await;
        assert_eq!(r1.scaled_up.len(), 3);
        assert!(r1.errors.is_empty());
        assert_eq!(provider.created_count(), 3);
        assert_eq!(r1.provisioning_nodes, 3);
        assert_eq!(
            autoscaler.metrics().scale_up_total.load(Ordering::Relaxed),
            3
        );
        let r2 = autoscaler.reconcile_once_at(1_010).await;
        assert!(r2.scaled_up.is_empty());
        assert_eq!(provider.created_count(), 3);
        cluster.add_pod(ClusterPod {
            namespace: "default".to_string(),
            name: "web-extra".to_string(),
            phase: "Pending".to_string(),
            node_name: None,
            unschedulable: true,
            is_daemonset: false,
            is_mirror_or_static: false,
            cpu_request_millis: 2_000,
            memory_request_mib: 2_048,
            node_selector: BTreeMap::new(),
        });
        let r3 = autoscaler.reconcile_once_at(1_020).await;
        assert!(r3.scaled_up.is_empty());
        assert_eq!(provider.created_count(), 3);
    }

    #[tokio::test]
    async fn reconciler_scales_down_idle_node_after_cooldown_respecting_min_nodes_and_daemonsets() {
        let mut pool = sample_pool();
        pool.min_nodes = 1;
        pool.max_nodes = 4;
        pool.scale_down_cooldown_secs = 300;
        let provider = Arc::new(MockCloudProvider::new());
        let cluster = Arc::new(InMemoryCluster::default());
        for idx in 1..=2 {
            let name = format!("workers-fsn1-n{idx}");
            provider.seed_instance(CloudNodeInstance {
                provider_id: format!("vm-{idx}"),
                name: name.clone(),
                pool_name: pool.name.clone(),
                status: "running".to_string(),
                public_ipv4: Some(format!("192.0.2.{idx}")),
                private_ipv4: None,
                labels: pool.effective_labels(),
                created_at_unix: 100,
            });
            cluster.add_node(ClusterNode {
                name: name.clone(),
                labels: pool.effective_labels(),
                unschedulable: false,
                ready: true,
                cpu_millis: 2_000,
                memory_mib: 4_096,
            });
            cluster.add_pod(ClusterPod {
                namespace: "kube-system".to_string(),
                name: format!("node-exporter-{idx}"),
                phase: "Running".to_string(),
                node_name: Some(name),
                unschedulable: false,
                is_daemonset: true,
                is_mirror_or_static: false,
                cpu_request_millis: 50,
                memory_request_mib: 64,
                node_selector: BTreeMap::new(),
            });
        }
        let mut providers: HashMap<String, Arc<dyn CloudNodeProvider>> = HashMap::new();
        providers.insert(pool.name.clone(), provider.clone());
        let mut autoscaler =
            NodeAutoscaler::new(vec![pool], providers, cluster.clone(), false).unwrap();
        let r1 = autoscaler.reconcile_once_at(1_000).await;
        assert!(r1.scaled_down.is_empty());
        let r2 = autoscaler.reconcile_once_at(1_299).await;
        assert!(r2.scaled_down.is_empty());
        let r3 = autoscaler.reconcile_once_at(1_300).await;
        assert_eq!(r3.scaled_down.len(), 1);
        assert_eq!(r3.managed_nodes, 1);
        assert_eq!(provider.deleted_ids().len(), 1);
        assert_eq!(cluster.state.lock().cordoned.len(), 1);
        assert_eq!(cluster.state.lock().deleted_nodes.len(), 1);
        let r4 = autoscaler.reconcile_once_at(2_000).await;
        assert!(r4.scaled_down.is_empty());
        assert_eq!(r4.managed_nodes, 1);
        let prom = autoscaler.metrics().render_prometheus();
        assert!(prom.contains("tachyk_autoscaler_scale_down_total 1"));
        assert!(prom.contains("tachyk_autoscaler_managed_nodes 1"));
        assert!(prom.contains("tachyk_autoscaler_errors_total 0"));
    }

    #[tokio::test]
    async fn reconciler_enforces_min_nodes_floor_and_respects_node_selector() {
        let mut pool = sample_pool();
        pool.min_nodes = 1;
        pool.max_nodes = 3;
        pool.labels.insert("gpu".to_string(), "false".to_string());
        let provider = Arc::new(MockCloudProvider::new());
        let cluster = Arc::new(InMemoryCluster::default());
        cluster.add_pod(ClusterPod {
            namespace: "ml".to_string(),
            name: "train-1".to_string(),
            phase: "Pending".to_string(),
            node_name: None,
            unschedulable: true,
            is_daemonset: false,
            is_mirror_or_static: false,
            cpu_request_millis: 4_000,
            memory_request_mib: 8_192,
            node_selector: BTreeMap::from([("gpu".to_string(), "true".to_string())]),
        });
        let mut providers: HashMap<String, Arc<dyn CloudNodeProvider>> = HashMap::new();
        providers.insert(pool.name.clone(), provider.clone());
        let mut autoscaler =
            NodeAutoscaler::new(vec![pool], providers, cluster.clone(), false).unwrap();
        let report = autoscaler.reconcile_once_at(500).await;
        assert_eq!(report.scaled_up.len(), 1);
        cluster.clear_pods();
    }

    #[tokio::test]
    async fn hetzner_provider_live_mock_http_crud_and_auth_header() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = Arc::clone(&captured);
        let server_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 65_536];
                let n = sock.read(&mut buf).await.unwrap();
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                let first_line = raw.lines().next().unwrap_or("").to_string();
                let auth_ok = raw
                    .lines()
                    .any(|l| l.eq_ignore_ascii_case("authorization: bearer test-hcloud-token"));
                let body_part = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                captured_srv
                    .lock()
                    .push((first_line.clone(), auth_ok.to_string(), body_part));
                let (status_line, resp_body) = if !auth_ok {
                    (
                        "HTTP/1.1 401 Unauthorized",
                        r#"{"error":{"code":"unauthorized","message":"invalid token"}}"#,
                    )
                } else if first_line.starts_with("POST /v1/servers ") {
                    (
                        "HTTP/1.1 201 Created",
                        r#"{"server":{"id":99123,"name":"workers-fsn1-1","status":"initializing","public_net":{"ipv4":{"ip":"203.0.113.10"}},"private_net":[{"ip":"10.0.0.21"}],"labels":{"tachyk.dev/node-pool":"workers-fsn1"}}}"#,
                    )
                } else if first_line.starts_with("GET /v1/servers?") {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"servers":[{"id":99123,"name":"workers-fsn1-1","status":"running","public_net":{"ipv4":{"ip":"203.0.113.10"}},"private_net":[{"ip":"10.0.0.21"}],"labels":{"tachyk.dev/node-pool":"workers-fsn1"}}]}"#,
                    )
                } else if first_line.starts_with("DELETE /v1/servers/99123 ") {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"action":{"id":1,"status":"success"}}"#,
                    )
                } else {
                    (
                        "HTTP/1.1 404 Not Found",
                        r#"{"error":{"message":"not found"}}"#,
                    )
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let provider = HetznerCloudProvider::new(
            "test-hcloud-token".to_string(),
            Some(format!("http://{addr}")),
        )
        .unwrap();
        let dbg = format!("{provider:?}");
        assert!(!dbg.contains("test-hcloud-token"));
        assert!(dbg.contains("[REDACTED]"));
        let pool = sample_pool();
        let ud = generate_cloud_init_user_data(&pool, "workers-fsn1-1", Some("tok-1")).unwrap();
        let created = provider
            .create_node(ProvisionNodeRequest {
                pool_name: pool.name.clone(),
                node_name: "workers-fsn1-1".to_string(),
                server_type: pool.server_type.clone(),
                location: pool.location.clone(),
                image: pool.image.clone(),
                user_data: ud,
                labels: pool.effective_labels(),
                ssh_keys: pool.ssh_keys.clone(),
                network_id: pool.network_id.clone(),
                network_ids: pool.network_ids.clone(),
                port_ids: pool.port_ids.clone(),
                security_groups: pool.security_groups.clone(),
                server_group_id: pool.server_group_id.clone(),
                config_drive: pool.config_drive,
            })
            .await
            .expect("POST /v1/servers should succeed");
        assert_eq!(created.provider_id, "99123");
        assert_eq!(created.public_ipv4.as_deref(), Some("203.0.113.10"));
        assert_eq!(created.private_ipv4.as_deref(), Some("10.0.0.21"));
        let listed = provider
            .list_nodes("workers-fsn1")
            .await
            .expect("GET /v1/servers should succeed");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].provider_id, "99123");
        assert_eq!(listed[0].status, "running");
        provider
            .delete_node("99123")
            .await
            .expect("DELETE /v1/servers/99123 should succeed");
        server_task.await.unwrap();
        let reqs = captured.lock();
        assert_eq!(reqs.len(), 3);
        assert!(reqs.iter().all(|(_, auth, _)| auth == "true"));
        assert!(reqs[0].0.starts_with("POST /v1/servers "));
        assert!(reqs[0].2.contains("#cloud-config"));
        assert!(reqs[0].2.contains("workers-fsn1"));
        assert!(reqs[1].0.contains("label_selector="));
        assert!(reqs[2].0.starts_with("DELETE /v1/servers/99123 "));
    }

    #[test]
    fn config_parses_both_json_and_yaml() {
        let json_str = r#"{"pools":[{"name":"workers-nbg1","provider":"hetzner","min_nodes":1,"max_nodes":5,"server_type":"cx23","location":"nbg1","join_url":"10.0.0.10:7443"}]}"#;
        let cfg = AutoscalerConfig::from_json_str(json_str).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.pools[0].name, "workers-nbg1");
        assert_eq!(cfg.pools[0].provider, CloudProviderKind::Hetzner);
        let yaml_str = "name: workers-hel1\nprovider: mock\nmin_nodes: 0\nmax_nodes: 2\nserver_type: cpx21\nlocation: hel1\njoin_url: 10.0.0.10:7443\n";
        let ycfg = AutoscalerConfig::from_yaml_str(yaml_str).unwrap();
        ycfg.validate().unwrap();
        assert_eq!(ycfg.pools[0].name, "workers-hel1");
        assert_eq!(ycfg.pools[0].provider, CloudProviderKind::Mock);
    }
}
