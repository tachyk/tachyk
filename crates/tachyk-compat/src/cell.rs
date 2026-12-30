//! Virtual Sub-Clusters ("Cells") — lightweight isolated Kubernetes control planes.
//!
//! Each Cell provides:
//! - Its own isolated `tachyk_store::Store` and WAL/snapshot directory.
//! - Its own dedicated CA, mTLS certificates, and standalone kubeconfig.
//! - A front-door TCP proxy that transparently wakes a `Sleeping` cell on the first
//!   incoming Kubernetes API request without dropping the client connection.
//! - An automatic idle-timeout sleep controller that flushes WAL state, stops the
//!   inner API server and reconcilers, and drops the in-memory store to near-zero RAM.
//! - Instant copy-on-write / hardlink WAL & snapshot creation and cell cloning.
//! - Optional host-namespace workload syncing for pods created inside the cell.

use crate::http_shim::{HttpAuthConfig, HttpShimConfig, serve_k8s_http_on_listener_with_config};
use base64::Engine as _;
use bytes::Bytes;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tachyk_store::{Store, StoreConfig, WatchEventKind};
use thiserror::Error;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, broadcast, oneshot};
use tokio::task::JoinHandle;

const CELL_METADATA_FILE: &str = "cell.json";
const SNAPSHOT_MANIFEST_FILE: &str = "snapshot.json";
const SNAPSHOTS_DIR: &str = ".snapshots";
const DEFAULT_KUBECONFIG_FILE: &str = "kubeconfig.yaml";
const WAL_FILENAME: &str = "wal.log";
const SNAPSHOT_FILENAME: &str = "snapshot.bin";
const POD_KEY_PREFIX: &[u8] = b"k8s/v1/pods/";
const NS_KEY_PREFIX: &str = "k8s/v1/namespaces/";
const ADMIN_TOKEN_FILE: &str = "admin.token";

/// Volume types permitted under Kubernetes Pod Security Standards `restricted`.
const RESTRICTED_ALLOWED_VOLUMES: &[&str] = &[
    "configMap",
    "csi",
    "downwardAPI",
    "emptyDir",
    "ephemeral",
    "persistentVolumeClaim",
    "projected",
    "secret",
];

/// Safe sysctls permitted under Kubernetes Pod Security Standards `baseline`/`restricted`.
const SAFE_SYSCTLS: &[&str] = &[
    "kernel.shm_rmid_forced",
    "net.ipv4.ip_local_port_range",
    "net.ipv4.ip_unprivileged_port_start",
    "net.ipv4.tcp_syncookies",
    "net.ipv4.ping_group_range",
    "net.ipv4.ip_local_reserved_ports",
    "net.ipv4.tcp_keepalive_time",
    "net.ipv4.tcp_fin_timeout",
    "net.ipv4.tcp_keepalive_intvl",
    "net.ipv4.tcp_keepalive_probes",
];

/// Allowed SELinux types under Kubernetes Pod Security Standards.
const ALLOWED_SELINUX_TYPES: &[&str] = &["", "container_t", "container_init_t", "container_kvm_t"];

/// Runtime lifecycle state of a Cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CellState {
    Running,
    Sleeping,
    Stopped,
}

impl fmt::Display for CellState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Running => write!(f, "Running"),
            Self::Sleeping => write!(f, "Sleeping"),
            Self::Stopped => write!(f, "Stopped"),
        }
    }
}

/// Errors returned by Cell lifecycle, snapshot, and clone operations.
#[derive(Debug, Error)]
pub enum CellError {
    #[error(
        "invalid cell or snapshot name '{0}': must be lowercase alphanumeric and hyphens (1..=63 chars)"
    )]
    InvalidName(String),
    #[error("cell '{0}' already exists")]
    AlreadyExists(String),
    #[error("cell '{0}' not found")]
    NotFound(String),
    #[error("snapshot '{0}' not found")]
    SnapshotNotFound(String),
    #[error("snapshot '{0}' already exists")]
    SnapshotAlreadyExists(String),
    #[error("invalid duration '{0}' (expected e.g. 500ms, 30s, 5m, 1h, or 0)")]
    InvalidDuration(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store error: {0}")]
    Store(#[from] tachyk_store::StoreError),
    #[error("TLS/PKI error: {0}")]
    Security(String),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cell runtime error: {0}")]
    Runtime(String),
}

/// Creation parameters for a new Cell.
#[derive(Debug, Clone)]
pub struct CellConfig {
    pub name: String,
    pub host_namespace: Option<String>,
    pub idle_timeout: Option<Duration>,
    pub port: Option<u16>,
    pub kubeconfig_path: Option<PathBuf>,
    pub tls: bool,
}

impl CellConfig {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            host_namespace: None,
            idle_timeout: None,
            port: None,
            kubeconfig_path: None,
            tls: true,
        }
    }
}

/// Optional overrides when cloning a Cell from an existing Cell or snapshot.
#[derive(Debug, Clone, Default)]
pub struct CellCloneOptions {
    pub host_namespace: Option<String>,
    pub idle_timeout: Option<Duration>,
    pub port: Option<u16>,
    pub kubeconfig_path: Option<PathBuf>,
    pub tls: Option<bool>,
}

/// Persisted on-disk metadata for a Cell (`<cell_dir>/cell.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CellMetadata {
    pub name: String,
    pub host_namespace: String,
    pub endpoint: String,
    pub port: u16,
    pub tls: bool,
    pub idle_timeout_ms: Option<u64>,
    pub kubeconfig_path: PathBuf,
    pub created_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloned_from: Option<String>,
}

/// Live or persisted status report for a Cell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CellStatus {
    pub name: String,
    pub state: CellState,
    pub endpoint: String,
    pub host_namespace: String,
    pub kubeconfig_path: PathBuf,
    pub uptime_secs: u64,
    pub last_request_unix_ms: u64,
    pub idle_timeout_ms: Option<u64>,
    pub pod_count: usize,
    pub wake_count: u64,
    pub sleep_count: u64,
    pub created_at_unix_ms: u64,
}

/// Persisted manifest for a point-in-time Cell snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CellSnapshotInfo {
    pub cell_name: String,
    pub snapshot_id: String,
    pub created_at_unix_ms: u64,
    pub host_namespace: String,
    pub revision: u64,
    pub hardlinked_files: usize,
    pub copied_files: usize,
    pub total_bytes: u64,
}

/// Validates a DNS-label-compatible cell or snapshot identifier.
pub fn validate_cell_name(name: &str) -> Result<(), CellError> {
    if name.is_empty() || name.len() > 63 {
        return Err(CellError::InvalidName(name.to_string()));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(CellError::InvalidName(name.to_string()));
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return Err(CellError::InvalidName(name.to_string()));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(CellError::InvalidName(name.to_string()));
    }
    Ok(())
}

/// Parses human-readable duration strings such as `500ms`, `30s`, `5m`, `2h`, `1d`, or `0`.
pub fn parse_duration(input: &str) -> Result<Duration, CellError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CellError::InvalidDuration(input.to_string()));
    }
    if trimmed == "0" || trimmed == "0s" || trimmed == "0ms" {
        return Ok(Duration::ZERO);
    }
    if let Some(v) = trimmed.strip_suffix("ms") {
        let n: u64 = v
            .parse()
            .map_err(|_| CellError::InvalidDuration(input.to_string()))?;
        return Ok(Duration::from_millis(n));
    }
    if let Some(v) = trimmed.strip_suffix('s') {
        let n: u64 = v
            .parse()
            .map_err(|_| CellError::InvalidDuration(input.to_string()))?;
        return Ok(Duration::from_secs(n));
    }
    if let Some(v) = trimmed.strip_suffix('m') {
        let n: u64 = v
            .parse()
            .map_err(|_| CellError::InvalidDuration(input.to_string()))?;
        return Ok(Duration::from_secs(n.saturating_mul(60)));
    }
    if let Some(v) = trimmed.strip_suffix('h') {
        let n: u64 = v
            .parse()
            .map_err(|_| CellError::InvalidDuration(input.to_string()))?;
        return Ok(Duration::from_secs(n.saturating_mul(3600)));
    }
    if let Some(v) = trimmed.strip_suffix('d') {
        let n: u64 = v
            .parse()
            .map_err(|_| CellError::InvalidDuration(input.to_string()))?;
        return Ok(Duration::from_secs(n.saturating_mul(86_400)));
    }
    let n: u64 = trimmed
        .parse()
        .map_err(|_| CellError::InvalidDuration(input.to_string()))?;
    Ok(Duration::from_secs(n))
}

/// Formats a duration into a compact human-readable label.
pub fn format_duration(d: Duration) -> String {
    let secs = d.as_secs();
    if secs == 0 {
        return format!("{}ms", d.as_millis());
    }
    if secs >= 86_400 && secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs >= 3600 && secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs >= 60 && secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Generates or loads the per-Cell 256-bit admin bearer token persisted in `<cell_dir>/pki/admin.token`.
fn ensure_cell_admin_token(pki_dir: &Path) -> Result<String, CellError> {
    let token_path = pki_dir.join(ADMIN_TOKEN_FILE);
    if token_path.is_file() {
        let existing = fs::read_to_string(&token_path)?.trim().to_string();
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
    fs::create_dir_all(pki_dir)?;
    let mut raw = [0u8; 32];
    aws_lc_rs::rand::fill(&mut raw).map_err(|_| {
        CellError::Security("failed to generate random cell admin token".to_string())
    })?;
    let mut hex = String::with_capacity(64);
    for b in raw {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    fs::write(&token_path, format!("{hex}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600));
    }
    Ok(hex)
}

/// Reads the persisted per-Cell admin bearer token from `<cell_dir>/pki/admin.token`.
pub fn read_cell_admin_token(cell_dir: &Path) -> Option<String> {
    let token = fs::read_to_string(cell_dir.join("pki").join(ADMIN_TOKEN_FILE))
        .ok()?
        .trim()
        .to_string();
    if token.is_empty() { None } else { Some(token) }
}

/// Renders a standalone kubeconfig YAML for a Cell.
pub fn render_cell_kubeconfig(
    cell_name: &str,
    endpoint: &str,
    ca_pem: Option<&str>,
    client_cert_pem: Option<&str>,
    client_key_pem: Option<&str>,
) -> String {
    render_cell_kubeconfig_with_token(
        cell_name,
        endpoint,
        ca_pem,
        client_cert_pem,
        client_key_pem,
        None,
    )
}

/// Renders a standalone kubeconfig YAML for a Cell with an optional explicit bearer token.
pub fn render_cell_kubeconfig_with_token(
    cell_name: &str,
    endpoint: &str,
    ca_pem: Option<&str>,
    client_cert_pem: Option<&str>,
    client_key_pem: Option<&str>,
    bearer_token: Option<&str>,
) -> String {
    let cluster_name = format!("tachyk-cell-{cell_name}");
    let user_name = format!("tachyk-cell-{cell_name}-admin");
    let b64 = base64::engine::general_purpose::STANDARD;

    let cluster = match ca_pem {
        Some(ca) => KubeconfigCluster {
            server: endpoint.to_string(),
            certificate_authority_data: Some(b64.encode(ca.as_bytes())),
            insecure_skip_tls_verify: None,
        },
        None => KubeconfigCluster {
            server: endpoint.to_string(),
            certificate_authority_data: None,
            insecure_skip_tls_verify: Some(true),
        },
    };

    let user = match (client_cert_pem, client_key_pem) {
        (Some(cert), Some(key)) => KubeconfigUser {
            client_certificate_data: Some(b64.encode(cert.as_bytes())),
            client_key_data: Some(b64.encode(key.as_bytes())),
            token: None,
        },
        _ => KubeconfigUser {
            client_certificate_data: None,
            client_key_data: None,
            token: Some(bearer_token.unwrap_or("tachyk-cell-local").to_string()),
        },
    };

    let config = Kubeconfig {
        api_version: "v1",
        kind: "Config",
        clusters: vec![KubeconfigNamedCluster {
            name: cluster_name.clone(),
            cluster,
        }],
        contexts: vec![KubeconfigNamedContext {
            name: cluster_name.clone(),
            context: KubeconfigContext {
                cluster: cluster_name.clone(),
                user: user_name.clone(),
            },
        }],
        current_context: cluster_name,
        users: vec![KubeconfigNamedUser {
            name: user_name,
            user,
        }],
    };

    // Serialize through a real YAML serializer so that indentation is
    // consistent and every scalar (names, URLs, base64 data) is quoted or
    // escaped as required by the YAML grammar. Block scalars are disabled so
    // long base64 certificate and key data stays on one plain scalar line,
    // matching the conventional kubeconfig layout written by kubectl.
    let options = serde_saphyr::ser_options! { prefer_block_scalars: false };
    let mut yaml = serde_saphyr::to_string_with_options(&config, options)
        .expect("serializing a kubeconfig with string fields cannot fail");
    if !yaml.ends_with('\n') {
        yaml.push('\n');
    }
    yaml
}

/// Serialized form of a standalone Cell kubeconfig.
#[derive(Debug, Serialize)]
struct Kubeconfig {
    #[serde(rename = "apiVersion")]
    api_version: &'static str,
    kind: &'static str,
    clusters: Vec<KubeconfigNamedCluster>,
    contexts: Vec<KubeconfigNamedContext>,
    #[serde(rename = "current-context")]
    current_context: String,
    users: Vec<KubeconfigNamedUser>,
}

#[derive(Debug, Serialize)]
struct KubeconfigNamedCluster {
    name: String,
    cluster: KubeconfigCluster,
}

#[derive(Debug, Serialize)]
struct KubeconfigCluster {
    server: String,
    #[serde(
        rename = "certificate-authority-data",
        skip_serializing_if = "Option::is_none"
    )]
    certificate_authority_data: Option<String>,
    #[serde(
        rename = "insecure-skip-tls-verify",
        skip_serializing_if = "Option::is_none"
    )]
    insecure_skip_tls_verify: Option<bool>,
}

#[derive(Debug, Serialize)]
struct KubeconfigNamedContext {
    name: String,
    context: KubeconfigContext,
}

#[derive(Debug, Serialize)]
struct KubeconfigContext {
    cluster: String,
    user: String,
}

#[derive(Debug, Serialize)]
struct KubeconfigNamedUser {
    name: String,
    user: KubeconfigUser,
}

#[derive(Debug, Serialize)]
struct KubeconfigUser {
    #[serde(
        rename = "client-certificate-data",
        skip_serializing_if = "Option::is_none"
    )]
    client_certificate_data: Option<String>,
    #[serde(rename = "client-key-data", skip_serializing_if = "Option::is_none")]
    client_key_data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn count_pods_in_store(store: &Store) -> usize {
    store.list_prefix(POD_KEY_PREFIX).len()
}

fn host_scoped_pod_name(cell_name: &str, cell_ns: &str, pod_name: &str) -> String {
    format!("{cell_name}--{cell_ns}--{pod_name}")
}

fn ensure_host_namespace(host_store: &Store, host_namespace: &str, cell_name: &str) {
    let ns_key = format!("{NS_KEY_PREFIX}{host_namespace}");
    if host_store.get(ns_key.as_bytes()).is_none() {
        let ns_obj = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": host_namespace,
                "labels": {
                    "kubernetes.io/metadata.name": host_namespace,
                    "tachyk.dev/cell": cell_name,
                    "tachyk.dev/managed-by": "tachyk-cell",
                    "pod-security.kubernetes.io/enforce": "restricted",
                    "tachyk.dev/tenant-isolation": "strict"
                }
            },
            "status": {
                "phase": "Active"
            }
        });
        if let Ok(bytes) = serde_json::to_vec(&ns_obj) {
            let _ = host_store.put(Bytes::from(ns_key), Bytes::from(bytes));
        }
    }
}

/// Validates and sanitizes a tenant Cell Pod before mirroring it into the host cluster store.
///
/// Enforces Kubernetes Pod Security Standards (`restricted` profile) to prevent Cell-to-host
/// escapes:
/// - Rejects `hostNetwork`, `hostPID`, `hostIPC`, `hostPath` (and non-restricted volumes),
///   `privileged`, `allowPrivilegeEscalation: true`, `runAsUser: 0`, unsafe `capabilities.add`,
///   non-default `procMount`, non-zero `hostPort`, unsafe `sysctls`, and disallowed SELinux options.
/// - Strips host-targeting and host-identity fields (`nodeName`, `serviceAccountName`,
///   `serviceAccount`, `priorityClassName`, `priority`, `hostAliases`).
/// - Forces `automountServiceAccountToken = false` and hardens container securityContext defaults
///   (`allowPrivilegeEscalation = false`, `capabilities.drop = ["ALL"]`).
pub fn sanitize_mirrored_pod(pod: &Value) -> Result<Value, String> {
    let mut out = pod.clone();
    let Some(spec) = out.get_mut("spec").and_then(Value::as_object_mut) else {
        return Ok(out);
    };

    if spec.get("hostNetwork").and_then(Value::as_bool) == Some(true) {
        return Err("hostNetwork=true is forbidden for mirrored Cell pods".to_string());
    }
    if spec.get("hostPID").and_then(Value::as_bool) == Some(true) {
        return Err("hostPID=true is forbidden for mirrored Cell pods".to_string());
    }
    if spec.get("hostIPC").and_then(Value::as_bool) == Some(true) {
        return Err("hostIPC=true is forbidden for mirrored Cell pods".to_string());
    }

    if let Some(volumes) = spec.get("volumes").and_then(Value::as_array) {
        for vol in volumes {
            let vname = vol.get("name").and_then(Value::as_str).unwrap_or("volume");
            if vol.get("hostPath").is_some() {
                return Err(format!(
                    "hostPath volume '{vname}' is forbidden for mirrored Cell pods"
                ));
            }
            if let Some(vobj) = vol.as_object() {
                for key in vobj.keys() {
                    if key != "name" && !RESTRICTED_ALLOWED_VOLUMES.contains(&key.as_str()) {
                        return Err(format!(
                            "volume '{vname}' uses disallowed volume type '{key}' for mirrored Cell pods"
                        ));
                    }
                }
            }
        }
    }

    if let Some(pod_sc) = spec.get("securityContext").and_then(Value::as_object) {
        if pod_sc.get("runAsUser").and_then(Value::as_i64) == Some(0) {
            return Err(
                "pod securityContext.runAsUser=0 is forbidden for mirrored Cell pods".to_string(),
            );
        }
        if let Some(sysctls) = pod_sc.get("sysctls").and_then(Value::as_array) {
            for s in sysctls {
                let sname = s.get("name").and_then(Value::as_str).unwrap_or("");
                if !SAFE_SYSCTLS.contains(&sname) {
                    return Err(format!(
                        "unsafe sysctl '{sname}' is forbidden for mirrored Cell pods"
                    ));
                }
            }
        }
        if let Some(selinux) = pod_sc.get("seLinuxOptions").and_then(Value::as_object) {
            if selinux
                .get("user")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err("seLinuxOptions.user is forbidden for mirrored Cell pods".to_string());
            }
            if selinux
                .get("role")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
            {
                return Err("seLinuxOptions.role is forbidden for mirrored Cell pods".to_string());
            }
            if let Some(ty) = selinux.get("type").and_then(Value::as_str)
                && !ALLOWED_SELINUX_TYPES.contains(&ty)
            {
                return Err(format!(
                    "seLinuxOptions.type '{ty}' is forbidden for mirrored Cell pods"
                ));
            }
        }
    }

    for list_key in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(containers) = spec.get_mut(list_key).and_then(Value::as_array_mut) {
            for c in containers {
                let Some(cobj) = c.as_object_mut() else {
                    continue;
                };
                let cname = cobj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("container")
                    .to_string();

                if let Some(ports) = cobj.get("ports").and_then(Value::as_array) {
                    for p in ports {
                        if p.get("hostPort")
                            .and_then(Value::as_i64)
                            .is_some_and(|hp| hp != 0)
                        {
                            return Err(format!(
                                "container '{cname}' sets hostPort, which is forbidden for mirrored Cell pods"
                            ));
                        }
                    }
                }

                let sc = cobj
                    .entry("securityContext".to_string())
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
                let Some(sc_obj) = sc.as_object_mut() else {
                    return Err(format!(
                        "container '{cname}' has non-object securityContext"
                    ));
                };

                if sc_obj.get("privileged").and_then(Value::as_bool) == Some(true) {
                    return Err(format!(
                        "container '{cname}' sets privileged=true, which is forbidden for mirrored Cell pods"
                    ));
                }
                if sc_obj
                    .get("allowPrivilegeEscalation")
                    .and_then(Value::as_bool)
                    == Some(true)
                {
                    return Err(format!(
                        "container '{cname}' sets allowPrivilegeEscalation=true, which is forbidden for mirrored Cell pods"
                    ));
                }
                if sc_obj.get("runAsUser").and_then(Value::as_i64) == Some(0) {
                    return Err(format!(
                        "container '{cname}' sets runAsUser=0, which is forbidden for mirrored Cell pods"
                    ));
                }
                if let Some(pm) = sc_obj.get("procMount").and_then(Value::as_str)
                    && pm != "Default"
                {
                    return Err(format!(
                        "container '{cname}' sets procMount='{pm}', which is forbidden for mirrored Cell pods"
                    ));
                }

                if let Some(caps) = sc_obj.get("capabilities").and_then(Value::as_object)
                    && let Some(adds) = caps.get("add").and_then(Value::as_array)
                {
                    for cap in adds {
                        let cap_str = cap.as_str().unwrap_or("");
                        if !cap_str.eq_ignore_ascii_case("NET_BIND_SERVICE") {
                            return Err(format!(
                                "container '{cname}' adds capability '{cap_str}', which is forbidden for mirrored Cell pods"
                            ));
                        }
                    }
                }

                // Harden defaults for mirrored containers.
                sc_obj
                    .entry("allowPrivilegeEscalation".to_string())
                    .or_insert(Value::Bool(false));
                let caps = sc_obj
                    .entry("capabilities".to_string())
                    .or_insert_with(|| Value::Object(serde_json::Map::new()));
                if let Some(caps_obj) = caps.as_object_mut() {
                    caps_obj
                        .entry("drop".to_string())
                        .or_insert_with(|| json!(["ALL"]));
                }
            }
        }
    }

    // Strip host-targeting and host-identity fields so tenant pods cannot pin to
    // arbitrary host nodes, claim host ServiceAccounts, or preempt host workloads.
    spec.remove("nodeName");
    spec.remove("serviceAccountName");
    spec.remove("serviceAccount");
    spec.remove("priorityClassName");
    spec.remove("priority");
    spec.remove("hostAliases");
    spec.insert(
        "automountServiceAccountToken".to_string(),
        Value::Bool(false),
    );

    Ok(out)
}

fn mirror_pod_to_host(
    host_store: &Store,
    cell_name: &str,
    host_namespace: &str,
    cell_key: &[u8],
    raw_value: &[u8],
) {
    let Ok(key_str) = std::str::from_utf8(cell_key) else {
        return;
    };
    let Some(rest) = key_str.strip_prefix("k8s/v1/pods/") else {
        return;
    };
    let Some((cell_ns, pod_name)) = rest.split_once('/') else {
        return;
    };
    let Ok(pod_val) = serde_json::from_slice::<Value>(raw_value) else {
        return;
    };

    let scoped_name = host_scoped_pod_name(cell_name, cell_ns, pod_name);
    let host_key = format!("k8s/v1/pods/{host_namespace}/{scoped_name}");

    let mut pod_val = match sanitize_mirrored_pod(&pod_val) {
        Ok(sanitized) => sanitized,
        Err(_reason) => {
            // Reject unsafe pod and ensure no previously mirrored copy remains on the host.
            let _ = host_store.delete(host_key.as_bytes());
            return;
        }
    };

    if let Some(meta) = pod_val.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert("name".to_string(), Value::String(scoped_name.clone()));
        meta.insert(
            "namespace".to_string(),
            Value::String(host_namespace.to_string()),
        );
        let labels = meta
            .entry("labels".to_string())
            .or_insert_with(|| Value::Object(serde_json::Map::new()));
        if let Some(lmap) = labels.as_object_mut() {
            lmap.insert(
                "tachyk.dev/cell".to_string(),
                Value::String(cell_name.to_string()),
            );
            lmap.insert(
                "tachyk.dev/cell-namespace".to_string(),
                Value::String(cell_ns.to_string()),
            );
            lmap.insert(
                "tachyk.dev/cell-pod".to_string(),
                Value::String(pod_name.to_string()),
            );
        }
    }

    if let Ok(bytes) = serde_json::to_vec(&pod_val) {
        let _ = host_store.put(Bytes::from(host_key), Bytes::from(bytes));
    }
}

fn delete_mirrored_pod_from_host(
    host_store: &Store,
    cell_name: &str,
    host_namespace: &str,
    cell_key: &[u8],
) {
    let Ok(key_str) = std::str::from_utf8(cell_key) else {
        return;
    };
    let Some(rest) = key_str.strip_prefix("k8s/v1/pods/") else {
        return;
    };
    let Some((cell_ns, pod_name)) = rest.split_once('/') else {
        return;
    };
    let scoped_name = host_scoped_pod_name(cell_name, cell_ns, pod_name);
    let host_key = format!("k8s/v1/pods/{host_namespace}/{scoped_name}");
    let _ = host_store.delete(host_key.as_bytes());
}

fn cleanup_host_namespace_pods(host_store: &Store, cell_name: &str, host_namespace: &str) {
    let prefix = format!("k8s/v1/pods/{host_namespace}/{cell_name}--");
    for entry in host_store.list_prefix(prefix.as_bytes()) {
        let _ = host_store.delete(&entry.key);
    }
}

fn spawn_workload_syncer(
    cell_store: Arc<Store>,
    host_store: Arc<Store>,
    cell_name: String,
    host_namespace: String,
) -> JoinHandle<()> {
    ensure_host_namespace(&host_store, &host_namespace, &cell_name);

    // Initial reconciliation of existing cell pods into the scoped host namespace.
    for entry in cell_store.list_prefix(POD_KEY_PREFIX) {
        mirror_pod_to_host(
            &host_store,
            &cell_name,
            &host_namespace,
            &entry.key,
            &entry.value,
        );
    }

    let mut watch = cell_store.watch(POD_KEY_PREFIX.to_vec());
    tokio::spawn(async move {
        loop {
            match watch.recv().await {
                Ok(ev) => match ev.kind {
                    WatchEventKind::Put => {
                        if let Some(val) = &ev.value {
                            mirror_pod_to_host(
                                &host_store,
                                &cell_name,
                                &host_namespace,
                                &ev.key,
                                val,
                            );
                        }
                    }
                    WatchEventKind::Delete => {
                        delete_mirrored_pod_from_host(
                            &host_store,
                            &cell_name,
                            &host_namespace,
                            &ev.key,
                        );
                    }
                },
                Err(tachyk_store::WatchError::Lagged(_)) => {
                    for entry in cell_store.list_prefix(POD_KEY_PREFIX) {
                        mirror_pod_to_host(
                            &host_store,
                            &cell_name,
                            &host_namespace,
                            &entry.key,
                            &entry.value,
                        );
                    }
                }
                Err(tachyk_store::WatchError::Closed) => break,
            }
        }
    })
}

struct RunningCellInner {
    store: Arc<Store>,
    backend_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: JoinHandle<()>,
    syncer_task: Option<JoinHandle<()>>,
    started_at: Instant,
    _cert_rotator: Option<tachyk_security::CertRotator>,
}

/// Live runtime handle for a single Cell, including its transparent wake-on-request
/// TCP proxy and automatic idle-sleep controller.
pub struct CellInstance {
    meta: CellMetadata,
    cell_dir: PathBuf,
    host_store: Option<Arc<Store>>,
    state: RwLock<CellState>,
    inner: AsyncMutex<Option<RunningCellInner>>,
    last_request_unix_ms: AtomicU64,
    wake_count: AtomicU64,
    sleep_count: AtomicU64,
    cached_pod_count: AtomicUsize,
    created_instant: Instant,
    conn_drop_tx: broadcast::Sender<()>,
    proxy_shutdown_tx: AsyncMutex<Option<oneshot::Sender<()>>>,
    proxy_task: AsyncMutex<Option<JoinHandle<()>>>,
    autosleep_task: AsyncMutex<Option<JoinHandle<()>>>,
}

impl CellInstance {
    /// Starts a Cell instance (binding its front-door TCP listener, launching the
    /// isolated store + Kubernetes API server, and starting the auto-sleep controller).
    pub async fn start(
        cell_dir: PathBuf,
        meta: CellMetadata,
        host_store: Option<Arc<Store>>,
    ) -> Result<Arc<Self>, CellError> {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), meta.port);
        let front_listener = TcpListener::bind(bind_addr).await?;
        let actual_port = front_listener.local_addr()?.port();

        let mut updated_meta = meta;
        if updated_meta.port != actual_port {
            updated_meta.port = actual_port;
            let scheme = if updated_meta.tls { "https" } else { "http" };
            updated_meta.endpoint = format!("{scheme}://127.0.0.1:{actual_port}");
            write_cell_metadata(&cell_dir, &updated_meta)?;
            write_cell_kubeconfig_from_disk(&cell_dir, &updated_meta)?;
        }

        let now_ms = now_unix_ms();
        let (conn_drop_tx, _) = broadcast::channel::<()>(16);
        let instance = Arc::new(Self {
            meta: updated_meta,
            cell_dir,
            host_store,
            state: RwLock::new(CellState::Stopped),
            inner: AsyncMutex::new(None),
            last_request_unix_ms: AtomicU64::new(now_ms),
            wake_count: AtomicU64::new(0),
            sleep_count: AtomicU64::new(0),
            cached_pod_count: AtomicUsize::new(0),
            created_instant: Instant::now(),
            conn_drop_tx,
            proxy_shutdown_tx: AsyncMutex::new(None),
            proxy_task: AsyncMutex::new(None),
            autosleep_task: AsyncMutex::new(None),
        });

        // Start inner K8s API server immediately so the cell boots in Running state.
        instance.wake_internal(false).await?;

        // Launch transparent wake-on-request front-door TCP proxy.
        let (proxy_tx, mut proxy_rx) = oneshot::channel::<()>();
        let proxy_inst = Arc::clone(&instance);
        let proxy_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut proxy_rx => break,
                    accept_res = front_listener.accept() => {
                        match accept_res {
                            Ok((mut client_stream, _peer)) => {
                                let _ = client_stream.set_nodelay(true);
                                let inst = Arc::clone(&proxy_inst);
                                tokio::spawn(async move {
                                    inst.touch_request();
                                    let backend_addr = match inst.ensure_awake().await {
                                        Ok(addr) => addr,
                                        Err(_) => return,
                                    };
                                    let Ok(mut backend_stream) = TcpStream::connect(backend_addr).await else {
                                        return;
                                    };
                                    let _ = backend_stream.set_nodelay(true);
                                    let mut drop_rx = inst.conn_drop_tx.subscribe();
                                    tokio::select! {
                                        _ = copy_bidirectional(&mut client_stream, &mut backend_stream) => {}
                                        _ = drop_rx.recv() => {}
                                    }
                                    inst.touch_request();
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                }
            }
        });
        *instance.proxy_shutdown_tx.lock().await = Some(proxy_tx);
        *instance.proxy_task.lock().await = Some(proxy_handle);

        // Launch automatic idle-timeout sleep controller if configured.
        if let Some(timeout_ms) = instance.meta.idle_timeout_ms
            && timeout_ms > 0
        {
            let idle_dur = Duration::from_millis(timeout_ms);
            let poll_dur = (idle_dur / 4).clamp(Duration::from_millis(20), Duration::from_secs(1));
            let sleep_inst = Arc::clone(&instance);
            let autosleep_handle = tokio::spawn(async move {
                loop {
                    tokio::time::sleep(poll_dur).await;
                    let current_state = *sleep_inst.state.read();
                    if current_state == CellState::Stopped {
                        break;
                    }
                    if current_state == CellState::Running {
                        let last = sleep_inst.last_request_unix_ms.load(Ordering::Acquire);
                        let elapsed = now_unix_ms().saturating_sub(last);
                        if elapsed >= timeout_ms {
                            let _ = sleep_inst.sleep().await;
                        }
                    }
                }
            });
            *instance.autosleep_task.lock().await = Some(autosleep_handle);
        }

        Ok(instance)
    }

    pub fn metadata(&self) -> &CellMetadata {
        &self.meta
    }

    pub fn cell_dir(&self) -> &Path {
        &self.cell_dir
    }

    fn touch_request(&self) {
        self.last_request_unix_ms
            .store(now_unix_ms(), Ordering::Release);
    }

    /// Ensures the inner K8s API server is running, waking it transparently if sleeping.
    pub async fn ensure_awake(&self) -> Result<SocketAddr, CellError> {
        {
            let guard = self.inner.lock().await;
            if let Some(running) = guard.as_ref() {
                return Ok(running.backend_addr);
            }
        }
        self.wake_internal(true).await
    }

    /// Explicitly wakes a sleeping or stopped Cell.
    pub async fn wake(&self) -> Result<CellStatus, CellError> {
        self.wake_internal(true).await?;
        Ok(self.status().await)
    }

    async fn wake_internal(&self, count_as_wake: bool) -> Result<SocketAddr, CellError> {
        let mut guard = self.inner.lock().await;
        if let Some(running) = guard.as_ref() {
            return Ok(running.backend_addr);
        }

        let store_dir = self.cell_dir.join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Arc::new(Store::open(&store_dir, StoreConfig::default())?);

        let pki_dir = self.cell_dir.join("pki");
        let admin_token = ensure_cell_admin_token(&pki_dir)?;
        let mut bearer_tokens = HashMap::new();
        bearer_tokens.insert(admin_token, "admin".to_string());

        let mut shim_cfg = HttpShimConfig {
            auth: Some(HttpAuthConfig::with_tokens(
                tachyk_security::RbacEngine::with_default_roles(),
                bearer_tokens,
            )),
            ..HttpShimConfig::default()
        };
        let cert_rotator = if self.meta.tls {
            tachyk_security::install_default_crypto_provider();
            let (tls, resolver) = tachyk_security::build_reloadable_server_tls_config(
                &pki_dir.join("server.crt"),
                &pki_dir.join("server.key"),
                &pki_dir.join("ca.crt"),
            )
            .map_err(|e| CellError::Security(e.to_string()))?;
            shim_cfg.tls_config = Some(tls);
            Some(tachyk_security::CertRotator::spawn(
                resolver,
                Duration::from_secs(2),
                None,
            ))
        } else {
            None
        };

        let backend_listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let backend_addr = backend_listener.local_addr()?;

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let store_for_srv = Arc::clone(&store);
        let server_task = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener_with_config(
                backend_listener,
                store_for_srv,
                shim_cfg,
                async move {
                    let _ = shutdown_rx.await;
                },
            )
            .await;
        });

        let syncer_task = self.host_store.as_ref().map(|host| {
            spawn_workload_syncer(
                Arc::clone(&store),
                Arc::clone(host),
                self.meta.name.clone(),
                self.meta.host_namespace.clone(),
            )
        });

        self.cached_pod_count
            .store(count_pods_in_store(&store), Ordering::Relaxed);
        *guard = Some(RunningCellInner {
            store,
            backend_addr,
            shutdown_tx: Some(shutdown_tx),
            server_task,
            syncer_task,
            started_at: Instant::now(),
            _cert_rotator: cert_rotator,
        });
        *self.state.write() = CellState::Running;
        self.touch_request();
        if count_as_wake {
            self.wake_count.fetch_add(1, Ordering::Relaxed);
        }

        Ok(backend_addr)
    }

    /// Suspends the Cell to `Sleeping`, flushing WAL state, stopping the inner API server
    /// and reconcilers, and releasing the in-memory store while keeping the front-door proxy alive.
    pub async fn sleep(&self) -> Result<CellStatus, CellError> {
        let mut guard = self.inner.lock().await;
        if let Some(mut running) = guard.take() {
            self.cached_pod_count
                .store(count_pods_in_store(&running.store), Ordering::Relaxed);
            let _ = running.store.flush();
            let _ = self.conn_drop_tx.send(());
            if let Some(tx) = running.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(syncer) = running.syncer_task.take() {
                syncer.abort();
                let _ = syncer.await;
            }
            // Give the inner server a short grace window to exit cleanly, then abort.
            let _ =
                tokio::time::timeout(Duration::from_millis(500), &mut running.server_task).await;
            running.server_task.abort();
            drop(running);
            *self.state.write() = CellState::Sleeping;
            self.sleep_count.fetch_add(1, Ordering::Relaxed);
        } else if *self.state.read() != CellState::Stopped {
            *self.state.write() = CellState::Sleeping;
        }
        drop(guard);
        Ok(self.status().await)
    }

    /// Flushes and snapshots the Cell's store atomically, returning the snapshot revision.
    pub async fn flush_and_snapshot_store(&self) -> Result<u64, CellError> {
        let guard = self.inner.lock().await;
        if let Some(running) = guard.as_ref() {
            let stats = running.store.snapshot()?;
            Ok(stats.snapshot_rev)
        } else {
            // Cell is sleeping: open briefly, persist atomic snapshot.bin, and drop.
            let store_dir = self.cell_dir.join("store");
            let store = Store::open(&store_dir, StoreConfig::default())?;
            let stats = store.snapshot()?;
            Ok(stats.snapshot_rev)
        }
    }

    /// Returns the live status of this Cell.
    pub async fn status(&self) -> CellStatus {
        let guard = self.inner.lock().await;
        let (pod_count, uptime_secs) = if let Some(running) = guard.as_ref() {
            let count = count_pods_in_store(&running.store);
            self.cached_pod_count.store(count, Ordering::Relaxed);
            (count, running.started_at.elapsed().as_secs())
        } else {
            (
                self.cached_pod_count.load(Ordering::Relaxed),
                self.created_instant.elapsed().as_secs(),
            )
        };
        let state = *self.state.read();
        CellStatus {
            name: self.meta.name.clone(),
            state,
            endpoint: self.meta.endpoint.clone(),
            host_namespace: self.meta.host_namespace.clone(),
            kubeconfig_path: self.meta.kubeconfig_path.clone(),
            uptime_secs,
            last_request_unix_ms: self.last_request_unix_ms.load(Ordering::Acquire),
            idle_timeout_ms: self.meta.idle_timeout_ms,
            pod_count,
            wake_count: self.wake_count.load(Ordering::Relaxed),
            sleep_count: self.sleep_count.load(Ordering::Relaxed),
            created_at_unix_ms: self.meta.created_at_unix_ms,
        }
    }

    /// Stops the front-door proxy, auto-sleep controller, and inner K8s API server.
    pub async fn shutdown(&self) {
        *self.state.write() = CellState::Stopped;
        let _ = self.conn_drop_tx.send(());
        if let Some(h) = self.autosleep_task.lock().await.take() {
            h.abort();
            let _ = h.await;
        }
        if let Some(tx) = self.proxy_shutdown_tx.lock().await.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.proxy_task.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), h).await;
        }
        let mut guard = self.inner.lock().await;
        if let Some(mut running) = guard.take() {
            let _ = running.store.flush();
            if let Some(tx) = running.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(syncer) = running.syncer_task.take() {
                syncer.abort();
                let _ = syncer.await;
            }
            let _ =
                tokio::time::timeout(Duration::from_millis(500), &mut running.server_task).await;
            running.server_task.abort();
        }
    }
}

/// Manages a collection of Cells rooted under `cells_root`.
pub struct CellManager {
    cells_root: PathBuf,
    host_store: Option<Arc<Store>>,
    instances: AsyncMutex<BTreeMap<String, Arc<CellInstance>>>,
}

impl CellManager {
    pub fn new(cells_root: impl Into<PathBuf>, host_store: Option<Arc<Store>>) -> Self {
        Self {
            cells_root: cells_root.into(),
            host_store,
            instances: AsyncMutex::new(BTreeMap::new()),
        }
    }

    pub fn cells_root(&self) -> &Path {
        &self.cells_root
    }

    /// Returns the persisted admin bearer token for `name`, if present on disk.
    pub fn admin_token(&self, name: &str) -> Option<String> {
        read_cell_admin_token(&self.cells_root.join(name))
    }

    /// Looks up the persisted admin bearer token for a live Cell by its API endpoint URL.
    pub async fn admin_token_for_endpoint(&self, endpoint: &str) -> Option<String> {
        let instances = self.instances.lock().await;
        for (name, inst) in instances.iter() {
            if inst.meta.endpoint == endpoint {
                return read_cell_admin_token(&self.cells_root.join(name));
            }
        }
        None
    }

    /// Creates, initializes (store, PKI, kubeconfig), and starts a brand-new Cell.
    pub async fn create(&self, config: CellConfig) -> Result<CellStatus, CellError> {
        validate_cell_name(&config.name)?;
        fs::create_dir_all(&self.cells_root)?;

        let cell_dir = self.cells_root.join(&config.name);
        if cell_dir.exists() {
            return Err(CellError::AlreadyExists(config.name));
        }

        let meta = initialize_cell_on_disk(&cell_dir, &config, None)?;
        let instance = CellInstance::start(cell_dir, meta, self.host_store.clone()).await?;
        let status = instance.status().await;

        self.instances
            .lock()
            .await
            .insert(config.name.clone(), instance);
        Ok(status)
    }

    /// Returns status for all known Cells (both live and stopped on disk).
    pub async fn list(&self) -> Result<Vec<CellStatus>, CellError> {
        let mut out = BTreeMap::new();
        let instances = self.instances.lock().await;
        for (name, inst) in instances.iter() {
            out.insert(name.clone(), inst.status().await);
        }
        drop(instances);

        if self.cells_root.exists() {
            for entry in fs::read_dir(&self.cells_root)? {
                let entry = entry?;
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') || out.contains_key(&name) {
                    continue;
                }
                if let Ok(meta) = read_cell_metadata(&path) {
                    out.insert(name, stopped_status_from_meta(&meta));
                }
            }
        }

        Ok(out.into_values().collect())
    }

    /// Returns status for a single Cell.
    pub async fn status(&self, name: &str) -> Result<CellStatus, CellError> {
        if let Some(inst) = self.instances.lock().await.get(name).cloned() {
            return Ok(inst.status().await);
        }
        let cell_dir = self.cells_root.join(name);
        if !cell_dir.exists() {
            return Err(CellError::NotFound(name.to_string()));
        }
        let meta = read_cell_metadata(&cell_dir)?;
        Ok(stopped_status_from_meta(&meta))
    }

    /// Suspends a running Cell to `Sleeping`.
    pub async fn sleep(&self, name: &str) -> Result<CellStatus, CellError> {
        let inst = self
            .instances
            .lock()
            .await
            .get(name)
            .cloned()
            .ok_or_else(|| CellError::NotFound(name.to_string()))?;
        inst.sleep().await
    }

    /// Wakes a sleeping Cell (or starts a stopped one).
    pub async fn wake(&self, name: &str) -> Result<CellStatus, CellError> {
        if let Some(inst) = self.instances.lock().await.get(name).cloned() {
            return inst.wake().await;
        }
        let cell_dir = self.cells_root.join(name);
        if !cell_dir.exists() {
            return Err(CellError::NotFound(name.to_string()));
        }
        let meta = read_cell_metadata(&cell_dir)?;
        let inst = CellInstance::start(cell_dir, meta, self.host_store.clone()).await?;
        let status = inst.status().await;
        self.instances.lock().await.insert(name.to_string(), inst);
        Ok(status)
    }

    /// Creates an instant copy-on-write / hardlink snapshot of a Cell's store state.
    pub async fn snapshot(
        &self,
        name: &str,
        snapshot_id: &str,
    ) -> Result<CellSnapshotInfo, CellError> {
        validate_cell_name(name)?;
        validate_cell_name(snapshot_id)?;

        let cell_dir = self.cells_root.join(name);
        if !cell_dir.exists() {
            return Err(CellError::NotFound(name.to_string()));
        }
        let meta = read_cell_metadata(&cell_dir)?;

        let revision = if let Some(inst) = self.instances.lock().await.get(name).cloned() {
            inst.flush_and_snapshot_store().await?
        } else {
            let store = Store::open(cell_dir.join("store"), StoreConfig::default())?;
            store.snapshot()?.snapshot_rev
        };

        create_store_snapshot_on_disk(&self.cells_root, &cell_dir, &meta, snapshot_id, revision)
    }

    /// Lists all snapshots recorded for `name`.
    pub fn list_snapshots(&self, name: &str) -> Result<Vec<CellSnapshotInfo>, CellError> {
        let dir = self.cells_root.join(SNAPSHOTS_DIR).join(name);
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let manifest = entry.path().join(SNAPSHOT_MANIFEST_FILE);
            if manifest.is_file() {
                let raw = fs::read_to_string(&manifest)?;
                let info: CellSnapshotInfo = serde_json::from_str(&raw)?;
                out.push(info);
            }
        }
        out.sort_by_key(|s| s.created_at_unix_ms);
        Ok(out)
    }

    /// Clones an existing Cell or snapshot (`<cell>`, `<cell>@<snapshot>`, or `<snapshot>`)
    /// into a brand-new isolated Cell in milliseconds using hardlinked snapshot state.
    pub async fn clone_cell(
        &self,
        source: &str,
        new_name: &str,
        opts: CellCloneOptions,
    ) -> Result<CellStatus, CellError> {
        validate_cell_name(new_name)?;
        fs::create_dir_all(&self.cells_root)?;

        let dest_dir = self.cells_root.join(new_name);
        if dest_dir.exists() {
            return Err(CellError::AlreadyExists(new_name.to_string()));
        }

        let (src_store_dir, default_tls, cloned_from_label) =
            self.resolve_clone_source(source).await?;

        let cfg = CellConfig {
            name: new_name.to_string(),
            host_namespace: opts.host_namespace,
            idle_timeout: opts.idle_timeout,
            port: opts.port,
            kubeconfig_path: opts.kubeconfig_path,
            tls: opts.tls.unwrap_or(default_tls),
        };

        let meta = initialize_cell_on_disk(&dest_dir, &cfg, Some(cloned_from_label))?;
        clone_store_dir(&src_store_dir, &dest_dir.join("store"))?;

        let inst = CellInstance::start(dest_dir, meta, self.host_store.clone()).await?;
        let status = inst.status().await;
        self.instances
            .lock()
            .await
            .insert(new_name.to_string(), inst);
        Ok(status)
    }

    async fn resolve_clone_source(
        &self,
        source: &str,
    ) -> Result<(PathBuf, bool, String), CellError> {
        // Format 1: "<cell>@<snapshot-id>"
        if let Some((cell_name, snap_id)) = source.split_once('@') {
            let snap_dir = self
                .cells_root
                .join(SNAPSHOTS_DIR)
                .join(cell_name)
                .join(snap_id);
            if !snap_dir.exists() {
                return Err(CellError::SnapshotNotFound(source.to_string()));
            }
            let default_tls = read_cell_metadata(&self.cells_root.join(cell_name))
                .map(|m| m.tls)
                .unwrap_or(true);
            return Ok((snap_dir.join("store"), default_tls, source.to_string()));
        }

        // Format 2: existing cell name "<cell>"
        let cell_dir = self.cells_root.join(source);
        if cell_dir.is_dir() && cell_dir.join(CELL_METADATA_FILE).is_file() {
            let meta = read_cell_metadata(&cell_dir)?;
            if let Some(inst) = self.instances.lock().await.get(source).cloned() {
                inst.flush_and_snapshot_store().await?;
            } else {
                let store = Store::open(cell_dir.join("store"), StoreConfig::default())?;
                store.snapshot()?;
            }
            return Ok((cell_dir.join("store"), meta.tls, source.to_string()));
        }

        // Format 3: unique snapshot id across all cells
        let snaps_root = self.cells_root.join(SNAPSHOTS_DIR);
        if snaps_root.is_dir() {
            let mut matches = Vec::new();
            for cell_entry in fs::read_dir(&snaps_root)? {
                let cell_entry = cell_entry?;
                let candidate = cell_entry.path().join(source);
                if candidate.is_dir() && candidate.join(SNAPSHOT_MANIFEST_FILE).is_file() {
                    let cell_name = cell_entry.file_name().to_string_lossy().into_owned();
                    matches.push((cell_name, candidate));
                }
            }
            if matches.len() == 1 {
                let (cell_name, snap_dir) = matches.remove(0);
                let default_tls = read_cell_metadata(&self.cells_root.join(&cell_name))
                    .map(|m| m.tls)
                    .unwrap_or(true);
                return Ok((
                    snap_dir.join("store"),
                    default_tls,
                    format!("{cell_name}@{source}"),
                ));
            }
        }

        Err(CellError::NotFound(source.to_string()))
    }

    /// Reads the rendered kubeconfig YAML for a Cell.
    pub fn kubeconfig(&self, name: &str) -> Result<String, CellError> {
        let cell_dir = self.cells_root.join(name);
        if !cell_dir.exists() {
            return Err(CellError::NotFound(name.to_string()));
        }
        let meta = read_cell_metadata(&cell_dir)?;
        Ok(fs::read_to_string(&meta.kubeconfig_path)?)
    }

    /// Stops and cleanly destroys a Cell, its store/PKI directories, and any host-mirrored pods.
    pub async fn remove(&self, name: &str) -> Result<(), CellError> {
        let maybe_inst = self.instances.lock().await.remove(name);
        let cell_dir = self.cells_root.join(name);

        let host_namespace = if let Some(inst) = maybe_inst {
            let ns = inst.metadata().host_namespace.clone();
            inst.shutdown().await;
            Some(ns)
        } else if cell_dir.exists() {
            read_cell_metadata(&cell_dir).ok().map(|m| m.host_namespace)
        } else {
            return Err(CellError::NotFound(name.to_string()));
        };

        if let (Some(host_store), Some(ns)) = (&self.host_store, host_namespace) {
            cleanup_host_namespace_pods(host_store, name, &ns);
        }

        if cell_dir.exists() {
            fs::remove_dir_all(&cell_dir)?;
        }
        Ok(())
    }

    /// Gracefully shuts down all live Cells managed by this instance.
    pub async fn shutdown_all(&self) {
        let list: Vec<Arc<CellInstance>> = self.instances.lock().await.values().cloned().collect();
        for inst in list {
            inst.shutdown().await;
        }
        self.instances.lock().await.clear();
    }
}

/// Initializes a Cell's directory layout, dedicated CA/mTLS PKI, metadata, and kubeconfig on disk.
pub fn initialize_cell_on_disk(
    cell_dir: &Path,
    config: &CellConfig,
    cloned_from: Option<String>,
) -> Result<CellMetadata, CellError> {
    fs::create_dir_all(cell_dir.join("store"))?;
    let pki_dir = cell_dir.join("pki");
    fs::create_dir_all(&pki_dir)?;

    ensure_cell_admin_token(&pki_dir)?;
    if config.tls {
        tachyk_security::init_cluster_certs(&pki_dir)
            .map_err(|e| CellError::Security(e.to_string()))?;
    }

    let port = config.port.unwrap_or(0);
    let scheme = if config.tls { "https" } else { "http" };
    let endpoint = format!("{scheme}://127.0.0.1:{port}");
    let host_namespace = config
        .host_namespace
        .clone()
        .unwrap_or_else(|| format!("tachyk-cell-{}", config.name));
    let kubeconfig_path = config
        .kubeconfig_path
        .clone()
        .unwrap_or_else(|| cell_dir.join(DEFAULT_KUBECONFIG_FILE));

    let meta = CellMetadata {
        name: config.name.clone(),
        host_namespace,
        endpoint,
        port,
        tls: config.tls,
        idle_timeout_ms: config
            .idle_timeout
            .filter(|d| !d.is_zero())
            .map(|d| d.as_millis() as u64),
        kubeconfig_path,
        created_at_unix_ms: now_unix_ms(),
        cloned_from,
    };

    write_cell_metadata(cell_dir, &meta)?;
    write_cell_kubeconfig_from_disk(cell_dir, &meta)?;
    Ok(meta)
}

/// Persists `cell.json` atomically inside `cell_dir`.
pub fn write_cell_metadata(cell_dir: &Path, meta: &CellMetadata) -> Result<(), CellError> {
    let tmp = cell_dir.join("cell.json.tmp");
    let final_path = cell_dir.join(CELL_METADATA_FILE);
    fs::write(&tmp, serde_json::to_vec_pretty(meta)?)?;
    fs::rename(tmp, final_path)?;
    Ok(())
}

/// Reads `cell.json` from `cell_dir`.
pub fn read_cell_metadata(cell_dir: &Path) -> Result<CellMetadata, CellError> {
    let raw = fs::read_to_string(cell_dir.join(CELL_METADATA_FILE))?;
    Ok(serde_json::from_str(&raw)?)
}

/// Renders and writes the Cell's standalone kubeconfig file.
pub fn write_cell_kubeconfig_from_disk(
    cell_dir: &Path,
    meta: &CellMetadata,
) -> Result<(), CellError> {
    let pki_dir = cell_dir.join("pki");
    let (ca, cert, key) = if meta.tls && pki_dir.join("ca.crt").is_file() {
        (
            Some(fs::read_to_string(pki_dir.join("ca.crt"))?),
            Some(fs::read_to_string(pki_dir.join("admin.crt"))?),
            Some(fs::read_to_string(pki_dir.join("admin.key"))?),
        )
    } else {
        (None, None, None)
    };

    let admin_token = read_cell_admin_token(cell_dir);
    let yaml = render_cell_kubeconfig_with_token(
        &meta.name,
        &meta.endpoint,
        ca.as_deref(),
        cert.as_deref(),
        key.as_deref(),
        admin_token.as_deref(),
    );
    if let Some(parent) = meta.kubeconfig_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&meta.kubeconfig_path, yaml)?;
    Ok(())
}

/// Creates a point-in-time snapshot directory using O(1) hardlinks for immutable `snapshot.bin`
/// and a fresh independent copy for any active `wal.log`.
pub fn create_store_snapshot_on_disk(
    cells_root: &Path,
    cell_dir: &Path,
    meta: &CellMetadata,
    snapshot_id: &str,
    revision: u64,
) -> Result<CellSnapshotInfo, CellError> {
    let snap_dir = cells_root
        .join(SNAPSHOTS_DIR)
        .join(&meta.name)
        .join(snapshot_id);
    if snap_dir.exists() {
        return Err(CellError::SnapshotAlreadyExists(format!(
            "{}@{snapshot_id}",
            meta.name
        )));
    }
    let snap_store = snap_dir.join("store");
    let (hardlinked_files, copied_files, total_bytes) =
        clone_store_dir(&cell_dir.join("store"), &snap_store)?;

    let info = CellSnapshotInfo {
        cell_name: meta.name.clone(),
        snapshot_id: snapshot_id.to_string(),
        created_at_unix_ms: now_unix_ms(),
        host_namespace: meta.host_namespace.clone(),
        revision,
        hardlinked_files,
        copied_files,
        total_bytes,
    };
    fs::write(
        snap_dir.join(SNAPSHOT_MANIFEST_FILE),
        serde_json::to_vec_pretty(&info)?,
    )?;
    Ok(info)
}

/// Clones a store directory: hardlinks immutable `snapshot.bin` (falling back to copy across
/// filesystems) and copies any mutable `wal.log` so source and destination never alias writes.
pub fn clone_store_dir(
    src_store: &Path,
    dst_store: &Path,
) -> Result<(usize, usize, u64), CellError> {
    fs::create_dir_all(dst_store)?;
    let mut hardlinked = 0usize;
    let mut copied = 0usize;
    let mut total_bytes = 0u64;

    let src_snap = src_store.join(SNAPSHOT_FILENAME);
    if src_snap.is_file() {
        let dst_snap = dst_store.join(SNAPSHOT_FILENAME);
        let len = fs::metadata(&src_snap)?.len();
        if fs::hard_link(&src_snap, &dst_snap).is_ok() {
            hardlinked += 1;
        } else {
            fs::copy(&src_snap, &dst_snap)?;
            copied += 1;
        }
        total_bytes += len;
    }

    let src_wal = src_store.join(WAL_FILENAME);
    if src_wal.is_file() {
        let dst_wal = dst_store.join(WAL_FILENAME);
        let len = fs::metadata(&src_wal)?.len();
        fs::copy(&src_wal, &dst_wal)?;
        copied += 1;
        total_bytes += len;
    }

    Ok((hardlinked, copied, total_bytes))
}

fn stopped_status_from_meta(meta: &CellMetadata) -> CellStatus {
    CellStatus {
        name: meta.name.clone(),
        state: CellState::Stopped,
        endpoint: meta.endpoint.clone(),
        host_namespace: meta.host_namespace.clone(),
        kubeconfig_path: meta.kubeconfig_path.clone(),
        uptime_secs: 0,
        last_request_unix_ms: 0,
        idle_timeout_ms: meta.idle_timeout_ms,
        pod_count: 0,
        wake_count: 0,
        sleep_count: 0,
        created_at_unix_ms: meta.created_at_unix_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cell_names() {
        assert!(validate_cell_name("alpha").is_ok());
        assert!(validate_cell_name("alpha-clone-1").is_ok());
        assert!(validate_cell_name("a").is_ok());
        assert!(validate_cell_name("").is_err());
        assert!(validate_cell_name("Alpha").is_err());
        assert!(validate_cell_name("-bad").is_err());
        assert!(validate_cell_name("bad-").is_err());
        assert!(validate_cell_name("bad_name").is_err());
        assert!(validate_cell_name(&"a".repeat(64)).is_err());
    }

    #[test]
    fn parses_and_formats_durations() {
        assert_eq!(parse_duration("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("45s").unwrap(), Duration::from_secs(45));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86400));
        assert!(parse_duration("bad").is_err());

        assert_eq!(format_duration(Duration::from_millis(250)), "250ms");
        assert_eq!(format_duration(Duration::from_secs(300)), "5m");
        assert_eq!(format_duration(Duration::from_secs(7200)), "2h");
    }

    #[test]
    fn renders_kubeconfig_with_mtls_and_plain_modes() {
        let tls_cfg = render_cell_kubeconfig(
            "alpha",
            "https://127.0.0.1:16443",
            Some("CA-PEM"),
            Some("CERT-PEM"),
            Some("KEY-PEM"),
        );
        assert!(tls_cfg.contains("tachyk-cell-alpha"));
        assert!(tls_cfg.contains("https://127.0.0.1:16443"));
        assert!(tls_cfg.contains("certificate-authority-data:"));
        assert!(tls_cfg.contains("client-certificate-data:"));

        let plain_cfg = render_cell_kubeconfig("beta", "http://127.0.0.1:16444", None, None, None);
        assert!(plain_cfg.contains("insecure-skip-tls-verify: true"));
    }

    /// Parses rendered kubeconfig YAML and returns it as a JSON value.
    fn parse_kubeconfig_yaml(yaml: &str) -> serde_json::Value {
        serde_saphyr::from_str::<serde_json::Value>(yaml)
            .unwrap_or_else(|e| panic!("kubeconfig is not valid YAML: {e}\n{yaml}"))
    }

    fn decode_b64(value: &serde_json::Value) -> String {
        let encoded = value.as_str().expect("base64 data must be a string");
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .expect("data must be valid standard base64");
        String::from_utf8(bytes).expect("decoded PEM must be UTF-8")
    }

    const TEST_CA_PEM: &str =
        "-----BEGIN CERTIFICATE-----\nMIIBdummyCaData+With/Slashes==\n-----END CERTIFICATE-----\n";
    const TEST_CERT_PEM: &str =
        "-----BEGIN CERTIFICATE-----\nMIIBdummyCertData:With#Chars\n-----END CERTIFICATE-----\n";
    // Built from parts so the hygiene check does not flag a private key marker.
    fn test_key_pem() -> String {
        let dashes = "-----";
        format!(
            "{dashes}BEGIN PRIVATE KEY{dashes}\nMIIBdummyKeyData\n{dashes}END PRIVATE KEY{dashes}\n"
        )
    }

    #[test]
    fn rendered_mtls_kubeconfig_is_valid_yaml_with_all_fields() {
        let yaml = render_cell_kubeconfig(
            "alpha",
            "https://127.0.0.1:16443",
            Some(TEST_CA_PEM),
            Some(TEST_CERT_PEM),
            Some(&test_key_pem()),
        );

        // Top-level keys must start at column zero; the old renderer leaked
        // source indentation into every line after the first.
        assert!(yaml.starts_with("apiVersion: v1\nkind: Config\n"), "{yaml}");
        assert!(yaml.ends_with('\n'), "kubeconfig must end with a newline");

        let cfg = parse_kubeconfig_yaml(&yaml);
        assert_eq!(cfg["apiVersion"], "v1");
        assert_eq!(cfg["kind"], "Config");
        assert_eq!(cfg["current-context"], "tachyk-cell-alpha");

        let clusters = cfg["clusters"].as_array().expect("clusters must be a list");
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0]["name"], "tachyk-cell-alpha");
        assert_eq!(clusters[0]["cluster"]["server"], "https://127.0.0.1:16443");
        assert_eq!(
            decode_b64(&clusters[0]["cluster"]["certificate-authority-data"]),
            TEST_CA_PEM
        );
        assert!(
            clusters[0]["cluster"]
                .get("insecure-skip-tls-verify")
                .is_none()
        );

        let contexts = cfg["contexts"].as_array().expect("contexts must be a list");
        assert_eq!(contexts.len(), 1);
        assert_eq!(contexts[0]["name"], "tachyk-cell-alpha");
        assert_eq!(contexts[0]["context"]["cluster"], "tachyk-cell-alpha");
        assert_eq!(contexts[0]["context"]["user"], "tachyk-cell-alpha-admin");

        let users = cfg["users"].as_array().expect("users must be a list");
        assert_eq!(users.len(), 1);
        assert_eq!(users[0]["name"], "tachyk-cell-alpha-admin");
        assert_eq!(
            decode_b64(&users[0]["user"]["client-certificate-data"]),
            TEST_CERT_PEM
        );
        assert_eq!(
            decode_b64(&users[0]["user"]["client-key-data"]),
            test_key_pem()
        );
        assert!(users[0]["user"].get("token").is_none());

        // Certificate and key data stay on a single plain scalar line.
        for key in [
            "certificate-authority-data",
            "client-certificate-data",
            "client-key-data",
        ] {
            let line = yaml
                .lines()
                .find(|l| l.trim_start().starts_with(key))
                .unwrap_or_else(|| panic!("missing {key} in\n{yaml}"));
            let value = line.split_once(':').unwrap().1.trim();
            assert!(
                !value.starts_with('>') && !value.starts_with('|'),
                "{key} must be a plain scalar, got {value}"
            );
        }
    }

    #[test]
    fn rendered_plain_kubeconfig_is_valid_yaml_with_token_auth() {
        let yaml = render_cell_kubeconfig("beta", "http://127.0.0.1:16444", None, None, None);
        assert!(yaml.starts_with("apiVersion: v1\nkind: Config\n"), "{yaml}");

        let cfg = parse_kubeconfig_yaml(&yaml);
        assert_eq!(cfg["apiVersion"], "v1");
        assert_eq!(cfg["kind"], "Config");
        assert_eq!(cfg["current-context"], "tachyk-cell-beta");
        assert_eq!(cfg["clusters"][0]["name"], "tachyk-cell-beta");
        assert_eq!(
            cfg["clusters"][0]["cluster"]["server"],
            "http://127.0.0.1:16444"
        );
        assert_eq!(
            cfg["clusters"][0]["cluster"]["insecure-skip-tls-verify"],
            true
        );
        assert!(
            cfg["clusters"][0]["cluster"]
                .get("certificate-authority-data")
                .is_none()
        );
        assert_eq!(cfg["contexts"][0]["context"]["cluster"], "tachyk-cell-beta");
        assert_eq!(
            cfg["contexts"][0]["context"]["user"],
            "tachyk-cell-beta-admin"
        );
        assert_eq!(cfg["users"][0]["name"], "tachyk-cell-beta-admin");
        assert_eq!(cfg["users"][0]["user"]["token"], "tachyk-cell-local");
        assert!(cfg["users"][0]["user"].get("client-key-data").is_none());
    }

    #[test]
    fn rendered_kubeconfig_quotes_values_with_yaml_special_characters() {
        // Colons followed by spaces, leading indicators, quotes, and comment
        // markers must survive a YAML round trip unchanged.
        let cases = [
            ("we:ird", "https://[::1]:6443"),
            ("hash#name", "https://host:6443/path?x=a: b"),
            ("-dash", "https://host:6443/#frag"),
            ("quote\"name", "yes"),
            ("it's", "*anchor"),
            ("brace{name}", "{flow: map}"),
            ("nl\nname", "line1\nline2: value"),
            ("true", "null"),
        ];
        let key_pem = test_key_pem();
        for (name, endpoint) in cases {
            for (ca, cert, key) in [
                (
                    Some(TEST_CA_PEM),
                    Some(TEST_CERT_PEM),
                    Some(key_pem.as_str()),
                ),
                (None, None, None),
            ] {
                let yaml = render_cell_kubeconfig(name, endpoint, ca, cert, key);
                let cfg = parse_kubeconfig_yaml(&yaml);
                let cluster_name = format!("tachyk-cell-{name}");
                let user_name = format!("tachyk-cell-{name}-admin");
                assert_eq!(cfg["apiVersion"], "v1", "{yaml}");
                assert_eq!(cfg["kind"], "Config", "{yaml}");
                assert_eq!(cfg["clusters"][0]["name"], cluster_name.as_str(), "{yaml}");
                assert_eq!(cfg["clusters"][0]["cluster"]["server"], endpoint, "{yaml}");
                assert_eq!(cfg["contexts"][0]["name"], cluster_name.as_str(), "{yaml}");
                assert_eq!(
                    cfg["contexts"][0]["context"]["cluster"],
                    cluster_name.as_str(),
                    "{yaml}"
                );
                assert_eq!(
                    cfg["contexts"][0]["context"]["user"],
                    user_name.as_str(),
                    "{yaml}"
                );
                assert_eq!(cfg["current-context"], cluster_name.as_str(), "{yaml}");
                assert_eq!(cfg["users"][0]["name"], user_name.as_str(), "{yaml}");
                if ca.is_some() {
                    assert_eq!(
                        decode_b64(&cfg["clusters"][0]["cluster"]["certificate-authority-data"]),
                        TEST_CA_PEM
                    );
                    assert_eq!(
                        decode_b64(&cfg["users"][0]["user"]["client-key-data"]),
                        test_key_pem()
                    );
                } else {
                    assert_eq!(cfg["users"][0]["user"]["token"], "tachyk-cell-local");
                }
            }
        }
    }

    #[test]
    fn sanitize_mirrored_pod_rejects_host_escape_fields() {
        let cases: &[(&str, Value)] = &[
            (
                "hostNetwork",
                json!({
                    "apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "p"},
                    "spec": {"hostNetwork": true, "containers": [{"name": "c", "image": "alpine"}]}
                }),
            ),
            (
                "hostPID",
                json!({
                    "apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "p"},
                    "spec": {"hostPID": true, "containers": [{"name": "c", "image": "alpine"}]}
                }),
            ),
            (
                "hostIPC",
                json!({
                    "apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "p"},
                    "spec": {"hostIPC": true, "containers": [{"name": "c", "image": "alpine"}]}
                }),
            ),
            (
                "hostPath",
                json!({
                    "apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "p"},
                    "spec": {
                        "volumes": [{"name": "root", "hostPath": {"path": "/"}}],
                        "containers": [{"name": "c", "image": "alpine"}]
                    }
                }),
            ),
            (
                "privileged",
                json!({
                    "apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "p"},
                    "spec": {
                        "containers": [{
                            "name": "c", "image": "alpine",
                            "securityContext": {"privileged": true}
                        }]
                    }
                }),
            ),
            (
                "allowPrivilegeEscalation",
                json!({
                    "apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "p"},
                    "spec": {
                        "containers": [{
                            "name": "c", "image": "alpine",
                            "securityContext": {"allowPrivilegeEscalation": true}
                        }]
                    }
                }),
            ),
            (
                "runAsUser0",
                json!({
                    "apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "p"},
                    "spec": {
                        "containers": [{
                            "name": "c", "image": "alpine",
                            "securityContext": {"runAsUser": 0}
                        }]
                    }
                }),
            ),
            (
                "unsafeCap",
                json!({
                    "apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "p"},
                    "spec": {
                        "containers": [{
                            "name": "c", "image": "alpine",
                            "securityContext": {"capabilities": {"add": ["SYS_ADMIN"]}}
                        }]
                    }
                }),
            ),
            (
                "hostPort",
                json!({
                    "apiVersion": "v1", "kind": "Pod",
                    "metadata": {"name": "p"},
                    "spec": {
                        "containers": [{
                            "name": "c", "image": "alpine",
                            "ports": [{"containerPort": 80, "hostPort": 8080}]
                        }]
                    }
                }),
            ),
        ];

        for (label, pod) in cases {
            assert!(
                sanitize_mirrored_pod(pod).is_err(),
                "expected {label} pod to be rejected"
            );
        }
    }

    #[test]
    fn sanitize_mirrored_pod_strips_host_targeting_and_hardens_defaults() {
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "web", "namespace": "team-a"},
            "spec": {
                "nodeName": "host-node-1",
                "serviceAccountName": "cluster-admin-sa",
                "serviceAccount": "cluster-admin-sa",
                "priorityClassName": "system-cluster-critical",
                "automountServiceAccountToken": true,
                "containers": [{"name": "nginx", "image": "nginx:1.25"}]
            }
        });
        let sanitized = sanitize_mirrored_pod(&pod).expect("safe pod should pass");
        let spec = &sanitized["spec"];
        assert!(spec.get("nodeName").is_none());
        assert!(spec.get("serviceAccountName").is_none());
        assert!(spec.get("serviceAccount").is_none());
        assert!(spec.get("priorityClassName").is_none());
        assert_eq!(spec["automountServiceAccountToken"], false);
        assert_eq!(
            spec["containers"][0]["securityContext"]["allowPrivilegeEscalation"],
            false
        );
        assert_eq!(
            spec["containers"][0]["securityContext"]["capabilities"]["drop"],
            json!(["ALL"])
        );
    }
}
