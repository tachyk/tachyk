use base64::Engine as _;
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_on_listener_with_config};
use tachyk_scheduler::{DeploymentReconciler, Node, ReconcilerConfig, Scheduler, SchedulerConfig};
use tachyk_store::{Store, StoreConfig};
use tokio::net::TcpListener;
use tokio::sync::broadcast;

const DAEMON_CHILD_ENV: &str = "TACHYK_DEV_DAEMON_CHILD";
const DEFAULT_API_PORT: u16 = 6443;
const STATE_FILE_NAME: &str = "dev-state.json";
const DEFAULT_KUBECONFIG_FILE: &str = "kubeconfig.yaml";
const LOG_FILE_NAME: &str = "dev.log";

#[derive(Subcommand, Debug, Clone)]
pub enum DevAction {
    /// Boot a local single-node Kubernetes development cluster.
    Up(DevUpArgs),
    /// Stop a running local dev cluster and clean up its kubeconfig context.
    Down(DevNameArgs),
    /// Show running status, PID, API endpoint, kubeconfig path, uptime, and readiness.
    Status(DevStatusArgs),
    /// Print the cluster kubeconfig YAML to stdout for piping in scripts and CI.
    Kubeconfig(DevNameArgs),
    /// Stop the cluster (if running), remove its kubeconfig context, and wipe all state.
    Reset(DevNameArgs),
}

#[derive(Args, Debug, Clone, Default)]
pub struct DevUpArgs {
    /// Cluster instance name for running multiple isolated local dev clusters side-by-side.
    #[arg(long)]
    pub name: Option<String>,
    /// Local port to bind the Kubernetes API server on 127.0.0.1 (defaults to 6443 if free).
    #[arg(long)]
    pub port: Option<u16>,
    /// Run the local dev cluster in the background as a detached daemon.
    #[arg(long)]
    pub detach: bool,
    /// Use an ephemeral temporary data directory removed automatically on exit.
    #[arg(long)]
    pub ephemeral: bool,
    /// Apply one or more Kubernetes YAML/JSON manifest files or directories on boot.
    #[arg(long = "apply", value_name = "PATH")]
    pub apply: Vec<PathBuf>,
    /// Wait until /readyz returns 200 OK before reporting ready.
    #[arg(long)]
    pub wait_ready: bool,
    /// Write the standalone kubeconfig to a specific path.
    #[arg(long)]
    pub kubeconfig: Option<PathBuf>,
    /// Do not merge the tachyk-dev context into ~/.kube/config.
    #[arg(long)]
    pub no_kubeconfig_merge: bool,
}

#[derive(Args, Debug, Clone)]
pub struct DevNameArgs {
    /// Cluster instance name.
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusOutput {
    Text,
    Json,
}

#[derive(Args, Debug, Clone)]
pub struct DevStatusArgs {
    /// Cluster instance name.
    #[arg(long)]
    pub name: Option<String>,
    /// Output format (text or json).
    #[arg(long, value_enum, default_value_t = StatusOutput::Text)]
    pub output: StatusOutput,
}

#[derive(Debug, Clone)]
pub struct DevTopFlags {
    pub name: String,
    pub port: Option<u16>,
    pub detach: bool,
    pub ephemeral: bool,
    pub apply: Vec<PathBuf>,
    pub wait_ready: bool,
    pub kubeconfig: Option<PathBuf>,
    pub no_kubeconfig_merge: bool,
    pub explicit_data_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DevState {
    name: String,
    pid: u32,
    port: u16,
    endpoint: String,
    context: String,
    data_dir: PathBuf,
    registry_dir: PathBuf,
    kubeconfig_path: PathBuf,
    ca_cert_path: PathBuf,
    merged_kubeconfig: bool,
    previous_context: Option<String>,
    ephemeral: bool,
    started_at_unix: u64,
    ready: bool,
}

#[derive(Debug, Serialize)]
struct DevStatusReport {
    name: String,
    running: bool,
    ready: bool,
    pid: Option<u32>,
    endpoint: Option<String>,
    port: Option<u16>,
    context: String,
    kubeconfig: Option<PathBuf>,
    data_dir: PathBuf,
    ephemeral: bool,
    started_at_unix: Option<u64>,
    uptime_secs: Option<u64>,
}

/// Entry point for `tachyk dev [up|down|status|kubeconfig|reset]`.
pub async fn run_dev_cmd(
    top: DevTopFlags,
    action: Option<DevAction>,
) -> Result<(), Box<dyn std::error::Error>> {
    tachyk_security::install_default_crypto_provider();

    match action {
        None => run_up(top).await,
        Some(DevAction::Up(sub)) => {
            let mut merged = top;
            if let Some(n) = sub.name {
                merged.name = n;
            }
            if sub.port.is_some() {
                merged.port = sub.port;
            }
            merged.detach |= sub.detach;
            merged.ephemeral |= sub.ephemeral;
            merged.apply.extend(sub.apply);
            merged.wait_ready |= sub.wait_ready;
            if sub.kubeconfig.is_some() {
                merged.kubeconfig = sub.kubeconfig;
            }
            merged.no_kubeconfig_merge |= sub.no_kubeconfig_merge;
            run_up(merged).await
        }
        Some(DevAction::Down(sub)) => {
            let name = sub.name.unwrap_or(top.name);
            run_down(&name, top.explicit_data_dir.as_deref()).await
        }
        Some(DevAction::Status(sub)) => {
            let name = sub.name.unwrap_or(top.name);
            run_status(&name, top.explicit_data_dir.as_deref(), sub.output).await
        }
        Some(DevAction::Kubeconfig(sub)) => {
            let name = sub.name.unwrap_or(top.name);
            run_kubeconfig(&name, top.explicit_data_dir.as_deref())
        }
        Some(DevAction::Reset(sub)) => {
            let name = sub.name.unwrap_or(top.name);
            run_reset(&name, top.explicit_data_dir.as_deref()).await
        }
    }
}

fn validate_cluster_name(name: &str) -> Result<(), Box<dyn std::error::Error>> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "invalid dev cluster name '{name}': use ASCII letters, digits, '-', '_', or '.'"
        )
        .into());
    }
    Ok(())
}

fn context_name_for(name: &str) -> String {
    if name == "default" {
        "tachyk-dev".to_string()
    } else {
        format!("tachyk-dev-{name}")
    }
}

fn resolve_registry_dir(name: &str, explicit_data_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit_data_dir {
        return dir.to_path_buf();
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("tachyk").join("dev").join(name);
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("tachyk")
            .join("dev")
            .join(name);
    }
    std::env::temp_dir().join("tachyk-dev").join(name)
}

fn user_kubeconfig_path() -> Option<PathBuf> {
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(PathBuf::from(home).join(".kube").join("config"));
    }
    None
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn state_file_path(registry_dir: &Path) -> PathBuf {
    registry_dir.join(STATE_FILE_NAME)
}

fn read_state(registry_dir: &Path) -> Option<DevState> {
    let raw = fs::read_to_string(state_file_path(registry_dir)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_state(state: &DevState) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(&state.registry_dir)?;
    let path = state_file_path(&state.registry_dir);
    let tmp = state
        .registry_dir
        .join(format!("{STATE_FILE_NAME}.tmp.{}", std::process::id()));
    let json = serde_json::to_string_pretty(state)?;
    fs::write(&tmp, json)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: kill(pid, 0) checks process existence without delivering a signal.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        err.raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn stop_pid(pid: u32) {
    if !is_pid_alive(pid) {
        return;
    }
    #[cfg(unix)]
    {
        // SAFETY: Sending SIGTERM to the recorded tachyk dev daemon PID.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if !is_pid_alive(pid) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        // SAFETY: Escalate to SIGKILL if the process did not exit after graceful grace period.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
        let kill_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < kill_deadline && is_pid_alive(pid) {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

fn set_owner_only_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

async fn bind_api_listener(
    requested_port: Option<u16>,
) -> Result<(TcpListener, u16, bool), Box<dyn std::error::Error>> {
    match requested_port {
        Some(0) => {
            let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            let listener = TcpListener::bind(addr).await?;
            let port = listener.local_addr()?.port();
            Ok((listener, port, false))
        }
        Some(port) => {
            let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
            match TcpListener::bind(addr).await {
                Ok(listener) => Ok((listener, port, false)),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(format!(
                    "port {port} on 127.0.0.1 is already in use; pass --port <other> or omit --port for automatic port selection"
                )
                .into()),
                Err(e) => Err(e.into()),
            }
        }
        None => {
            let default_addr =
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, DEFAULT_API_PORT));
            match TcpListener::bind(default_addr).await {
                Ok(listener) => Ok((listener, DEFAULT_API_PORT, false)),
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    let fallback = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
                    let listener = TcpListener::bind(fallback).await?;
                    let port = listener.local_addr()?.port();
                    Ok((listener, port, true))
                }
                Err(e) => Err(e.into()),
            }
        }
    }
}

fn ensure_dev_pki(pki_dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let required = [
        "ca.crt",
        "server.crt",
        "server.key",
        "admin.crt",
        "admin.key",
    ];
    let all_present = required.iter().all(|f| pki_dir.join(f).is_file());
    if !all_present {
        tachyk_security::init_cluster_certs(pki_dir)?;
        for key in ["ca.key", "server.key", "admin.key", "viewer.key"] {
            let p = pki_dir.join(key);
            if p.is_file() {
                set_owner_only_permissions(&p);
            }
        }
    }
    Ok(())
}

fn render_kubeconfig(
    context: &str,
    endpoint: &str,
    ca_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> String {
    let b64 = base64::engine::general_purpose::STANDARD;
    let ca_b64 = b64.encode(ca_pem.as_bytes());
    let cert_b64 = b64.encode(client_cert_pem.as_bytes());
    let key_b64 = b64.encode(client_key_pem.as_bytes());
    let user_name = format!("{context}-admin");
    [
        "apiVersion: v1".to_string(),
        "kind: Config".to_string(),
        "preferences: {}".to_string(),
        "clusters:".to_string(),
        format!("  - name: {context}"),
        "    cluster:".to_string(),
        format!("      server: {endpoint}"),
        format!("      certificate-authority-data: {ca_b64}"),
        "users:".to_string(),
        format!("  - name: {user_name}"),
        "    user:".to_string(),
        format!("      client-certificate-data: {cert_b64}"),
        format!("      client-key-data: {key_b64}"),
        "contexts:".to_string(),
        format!("  - name: {context}"),
        "    context:".to_string(),
        format!("      cluster: {context}"),
        format!("      user: {user_name}"),
        format!("current-context: {context}"),
        String::new(),
    ]
    .join("\n")
}

fn upsert_named_entry(arr: &mut Vec<Value>, name: &str, entry: Value) {
    if let Some(pos) = arr
        .iter()
        .position(|v| v.get("name").and_then(Value::as_str) == Some(name))
    {
        arr[pos] = entry;
    } else {
        arr.push(entry);
    }
}

fn remove_named_entry(arr: &mut Vec<Value>, name: &str) {
    arr.retain(|v| v.get("name").and_then(Value::as_str) != Some(name));
}

fn merge_kubeconfig_into(
    target_path: &Path,
    context: &str,
    endpoint: &str,
    ca_pem: &str,
    client_cert_pem: &str,
    client_key_pem: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if let Some(parent) = target_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut root: Map<String, Value> = if target_path.is_file() {
        let raw = fs::read_to_string(target_path)?;
        if raw.trim().is_empty() {
            Map::new()
        } else {
            match serde_saphyr::from_str::<Value>(&raw)? {
                Value::Object(m) => m,
                _ => Map::new(),
            }
        }
    } else {
        Map::new()
    };

    let previous_context = root
        .get("current-context")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty() && *c != context)
        .map(ToString::to_string);

    root.entry("apiVersion".to_string())
        .or_insert_with(|| Value::String("v1".to_string()));
    root.entry("kind".to_string())
        .or_insert_with(|| Value::String("Config".to_string()));
    root.entry("preferences".to_string())
        .or_insert_with(|| Value::Object(Map::new()));

    let b64 = base64::engine::general_purpose::STANDARD;
    let user_name = format!("{context}-admin");

    let mut clusters = match root.remove("clusters") {
        Some(Value::Array(a)) => a,
        _ => Vec::new(),
    };
    upsert_named_entry(
        &mut clusters,
        context,
        json!({
            "name": context,
            "cluster": {
                "server": endpoint,
                "certificate-authority-data": b64.encode(ca_pem.as_bytes()),
            }
        }),
    );
    root.insert("clusters".to_string(), Value::Array(clusters));

    let mut users = match root.remove("users") {
        Some(Value::Array(a)) => a,
        _ => Vec::new(),
    };
    upsert_named_entry(
        &mut users,
        &user_name,
        json!({
            "name": user_name,
            "user": {
                "client-certificate-data": b64.encode(client_cert_pem.as_bytes()),
                "client-key-data": b64.encode(client_key_pem.as_bytes()),
            }
        }),
    );
    root.insert("users".to_string(), Value::Array(users));

    let mut contexts = match root.remove("contexts") {
        Some(Value::Array(a)) => a,
        _ => Vec::new(),
    };
    upsert_named_entry(
        &mut contexts,
        context,
        json!({
            "name": context,
            "context": {
                "cluster": context,
                "user": user_name,
            }
        }),
    );
    root.insert("contexts".to_string(), Value::Array(contexts));
    root.insert(
        "current-context".to_string(),
        Value::String(context.to_string()),
    );

    let yaml = serde_saphyr::to_string(&Value::Object(root))?;
    let tmp = target_path.with_extension(format!("tachyk-tmp-{}", std::process::id()));
    fs::write(&tmp, yaml)?;
    set_owner_only_permissions(&tmp);
    fs::rename(&tmp, target_path)?;
    set_owner_only_permissions(target_path);
    Ok(previous_context)
}

fn remove_context_from_kubeconfig(
    target_path: &Path,
    context: &str,
    previous_context: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !target_path.is_file() {
        return Ok(());
    }
    let raw = fs::read_to_string(target_path)?;
    if raw.trim().is_empty() {
        return Ok(());
    }
    let mut root = match serde_saphyr::from_str::<Value>(&raw)? {
        Value::Object(m) => m,
        _ => return Ok(()),
    };
    let user_name = format!("{context}-admin");

    if let Some(Value::Array(clusters)) = root.get_mut("clusters") {
        remove_named_entry(clusters, context);
    }
    if let Some(Value::Array(users)) = root.get_mut("users") {
        remove_named_entry(users, &user_name);
    }
    if let Some(Value::Array(contexts)) = root.get_mut("contexts") {
        remove_named_entry(contexts, context);
    }

    let is_our_current = root
        .get("current-context")
        .and_then(Value::as_str)
        .is_some_and(|c| c == context);
    if is_our_current {
        let prev_exists = previous_context.is_some_and(|prev| {
            root.get("contexts")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|v| v.get("name").and_then(Value::as_str) == Some(prev))
                })
        });
        if prev_exists && let Some(prev) = previous_context {
            root.insert(
                "current-context".to_string(),
                Value::String(prev.to_string()),
            );
        } else {
            root.remove("current-context");
        }
    }

    let yaml = serde_saphyr::to_string(&Value::Object(root))?;
    let tmp = target_path.with_extension(format!("tachyk-tmp-{}", std::process::id()));
    fs::write(&tmp, yaml)?;
    set_owner_only_permissions(&tmp);
    fs::rename(&tmp, target_path)?;
    set_owner_only_permissions(target_path);
    Ok(())
}

fn build_ca_http_client(
    ca_cert_path: &Path,
) -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    let ca_pem = fs::read(ca_cert_path)?;
    let cert = reqwest::Certificate::from_pem(&ca_pem)?;
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(cert)
        .timeout(Duration::from_secs(10))
        .build()?;
    Ok(client)
}

async fn probe_readyz(client: &reqwest::Client, endpoint: &str) -> bool {
    let url = format!("{endpoint}/readyz");
    match client.get(&url).send().await {
        Ok(resp) => resp.status().is_success(),
        Err(_) => false,
    }
}

async fn wait_for_readyz(
    client: &reqwest::Client,
    endpoint: &str,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error>> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if probe_readyz(client, endpoint).await {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Err(format!("timed out waiting for {endpoint}/readyz to become ready").into())
}

fn collect_manifest_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    let mut files = Vec::new();
    for p in paths {
        if !p.exists() {
            return Err(format!("--apply path does not exist: {}", p.display()).into());
        }
        if p.is_file() {
            files.push(p.clone());
        } else if p.is_dir() {
            collect_dir_manifests(p, &mut files)?;
        }
    }
    Ok(files)
}

fn collect_dir_manifests(
    dir: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|d| d.path()))
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_dir_manifests(&path, out)?;
        } else if path.is_file()
            && let Some(ext) = path.extension().and_then(|s| s.to_str())
            && matches!(ext.to_ascii_lowercase().as_str(), "yaml" | "yml" | "json")
        {
            out.push(path);
        }
    }
    Ok(())
}

fn k8s_resource_paths(doc: &Value) -> Result<(String, String), Box<dyn std::error::Error>> {
    let api_version = doc
        .get("apiVersion")
        .and_then(Value::as_str)
        .ok_or("manifest missing apiVersion")?;
    let kind = doc
        .get("kind")
        .and_then(Value::as_str)
        .ok_or("manifest missing kind")?;
    let meta = doc.get("metadata").and_then(Value::as_object);
    let name = meta
        .and_then(|m| m.get("name"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("manifest kind={kind} missing metadata.name"))?;
    let ns = meta
        .and_then(|m| m.get("namespace"))
        .and_then(Value::as_str)
        .unwrap_or("default");

    let (plural, cluster_scoped) = match kind {
        "Namespace" => ("namespaces", true),
        "Node" => ("nodes", true),
        "ClusterRole" => ("clusterroles", true),
        "ClusterRoleBinding" => ("clusterrolebindings", true),
        "CustomResourceDefinition" => ("customresourcedefinitions", true),
        "PriorityClass" => ("priorityclasses", true),
        "StorageClass" => ("storageclasses", true),
        "PersistentVolume" => ("persistentvolumes", true),
        "IngressClass" => ("ingressclasses", true),
        "Pod" => ("pods", false),
        "Service" => ("services", false),
        "ConfigMap" => ("configmaps", false),
        "Secret" => ("secrets", false),
        "ServiceAccount" => ("serviceaccounts", false),
        "Endpoints" => ("endpoints", false),
        "PersistentVolumeClaim" => ("persistentvolumeclaims", false),
        "LimitRange" => ("limitranges", false),
        "ResourceQuota" => ("resourcequotas", false),
        "Deployment" => ("deployments", false),
        "StatefulSet" => ("statefulsets", false),
        "DaemonSet" => ("daemonsets", false),
        "ReplicaSet" => ("replicasets", false),
        "Job" => ("jobs", false),
        "CronJob" => ("cronjobs", false),
        "Ingress" => ("ingresses", false),
        "NetworkPolicy" => ("networkpolicies", false),
        "EndpointSlice" => ("endpointslices", false),
        "Role" => ("roles", false),
        "RoleBinding" => ("rolebindings", false),
        "HorizontalPodAutoscaler" => ("horizontalpodautoscalers", false),
        "PodDisruptionBudget" => ("poddisruptionbudgets", false),
        other => {
            return Err(format!(
                "unsupported Kubernetes kind '{other}' (apiVersion={api_version}) in --apply"
            )
            .into());
        }
    };

    let base = if api_version == "v1" {
        "/api/v1".to_string()
    } else {
        format!("/apis/{api_version}")
    };

    let collection = if cluster_scoped {
        format!("{base}/{plural}")
    } else {
        format!("{base}/namespaces/{ns}/{plural}")
    };
    let item = format!("{collection}/{name}");
    Ok((collection, item))
}

async fn apply_manifest_paths(
    client: &reqwest::Client,
    endpoint: &str,
    paths: &[PathBuf],
) -> Result<usize, Box<dyn std::error::Error>> {
    let files = collect_manifest_files(paths)?;
    let mut applied = 0usize;
    for file in files {
        let raw = fs::read_to_string(&file)?;
        if raw.trim().is_empty() {
            continue;
        }
        let docs: Vec<Value> = serde_saphyr::from_multiple(&raw)
            .map_err(|e| format!("failed to parse {}: {e}", file.display()))?;
        for doc in docs {
            if doc.is_null() {
                continue;
            }
            let (collection, item) = k8s_resource_paths(&doc)?;
            let post_url = format!("{endpoint}{collection}");
            let resp = client.post(&post_url).json(&doc).send().await?;
            if resp.status().is_success() {
                applied += 1;
                continue;
            }
            if resp.status() == reqwest::StatusCode::CONFLICT {
                let put_url = format!("{endpoint}{item}");
                let put_resp = client.put(&put_url).json(&doc).send().await?;
                if put_resp.status().is_success() {
                    applied += 1;
                    continue;
                }
                let status = put_resp.status();
                let body = put_resp.text().await.unwrap_or_default();
                return Err(format!(
                    "failed to update {} via PUT {item} ({status}): {body}",
                    file.display()
                )
                .into());
            }
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(format!(
                "failed to apply {} via POST {collection} ({status}): {body}",
                file.display()
            )
            .into());
        }
    }
    Ok(applied)
}

fn seed_dev_node(store: &Store, cluster_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let node_name = format!("tachyk-dev-{cluster_name}");
    let key = tachyk_scheduler::node_key(&node_name);
    if store.get(key.as_bytes()).is_some() {
        return Ok(());
    }
    let mut labels = BTreeMap::new();
    labels.insert("kubernetes.io/hostname".to_string(), node_name.clone());
    labels.insert("kubernetes.io/os".to_string(), "linux".to_string());
    labels.insert(
        "kubernetes.io/arch".to_string(),
        std::env::consts::ARCH.to_string(),
    );
    labels.insert(
        "node-role.kubernetes.io/control-plane".to_string(),
        String::new(),
    );
    let node = Node {
        name: node_name,
        cpu_capacity_millis: 16_000,
        mem_capacity_mib: 32_768,
        cpu_allocatable_millis: 16_000,
        mem_allocatable_mib: 32_768,
        labels,
        taints: Vec::new(),
        ready: true,
        extended_allocatable: BTreeMap::new(),
    };
    let rec = store.put(key, node.encode().to_vec())?;
    store.wait_durable_blocking(rec.revision)?;
    Ok(())
}

async fn run_up(opts: DevTopFlags) -> Result<(), Box<dyn std::error::Error>> {
    validate_cluster_name(&opts.name)?;
    let is_daemon_child = std::env::var(DAEMON_CHILD_ENV).as_deref() == Ok("1");

    if opts.detach && !is_daemon_child {
        return spawn_detached_daemon(&opts).await;
    }

    let t0 = Instant::now();

    // Register the SIGTERM/Ctrl+C handlers before the API server starts and before the
    // state file is written. `tachyk dev status` reports ready as soon as the state file
    // exists and /readyz succeeds, which happens before this function reaches the point
    // where it publishes ready=true. A SIGTERM sent in that window used to hit the default
    // signal action, killing the process and skipping ephemeral cleanup.
    let shutdown_signals = ShutdownSignals::install();

    let registry_dir = resolve_registry_dir(&opts.name, opts.explicit_data_dir.as_deref());

    if let Some(existing) = read_state(&registry_dir) {
        if is_pid_alive(existing.pid) {
            return Err(format!(
                "dev cluster '{}' is already running (pid={}, endpoint={}); run `tachyk dev down --name {}` first",
                opts.name, existing.pid, existing.endpoint, opts.name
            )
            .into());
        }
        let _ = fs::remove_file(state_file_path(&registry_dir));
    }

    fs::create_dir_all(&registry_dir)?;

    let data_dir = if opts.ephemeral {
        let dir = std::env::temp_dir().join(format!(
            "tachyk-dev-{}-{}-{}",
            opts.name,
            std::process::id(),
            unix_now_secs()
        ));
        fs::create_dir_all(&dir)?;
        dir
    } else {
        registry_dir.clone()
    };

    let pki_dir = data_dir.join("pki");
    ensure_dev_pki(&pki_dir)?;

    let (listener, port, auto_rebound) = bind_api_listener(opts.port).await?;
    let endpoint = format!("https://127.0.0.1:{port}");
    let context = context_name_for(&opts.name);

    let server_tls = tachyk_security::build_optional_mtls_server_tls_config(
        &pki_dir.join("server.crt"),
        &pki_dir.join("server.key"),
        &pki_dir.join("ca.crt"),
    )?;

    let store_dir = data_dir.join("store");
    let store = Arc::new(Store::open(
        &store_dir,
        StoreConfig {
            watch_capacity: 32_768,
            ..StoreConfig::default()
        },
    )?);
    seed_dev_node(&store, &opts.name)?;

    let (stop_tx, _) = broadcast::channel::<()>(8);
    let mut bg_tasks = Vec::new();

    // Start in-memory scheduler & deployment reconciler
    {
        let st = Arc::clone(&store);
        let mut rx = stop_tx.subscribe();
        bg_tasks.push(tokio::spawn(async move {
            let sched = Scheduler::new(
                st,
                SchedulerConfig {
                    durable_bindings: false,
                },
            );
            let _ = sched
                .run(async move {
                    let _ = rx.recv().await;
                })
                .await;
        }));
    }
    {
        let st = Arc::clone(&store);
        let mut rx = stop_tx.subscribe();
        bg_tasks.push(tokio::spawn(async move {
            let rec = DeploymentReconciler::new(st, ReconcilerConfig::default());
            let _ = rec
                .run(async move {
                    let _ = rx.recv().await;
                })
                .await;
        }));
    }

    // Start Kubernetes HTTPS API server on pre-bound listener
    {
        let st = Arc::clone(&store);
        let mut rx = stop_tx.subscribe();
        let shim_cfg = HttpShimConfig {
            tls_config: Some(server_tls),
            auth: None,
            ..HttpShimConfig::default()
        };
        bg_tasks.push(tokio::spawn(async move {
            if let Err(e) =
                serve_k8s_http_on_listener_with_config(listener, st, shim_cfg, async move {
                    let _ = rx.recv().await;
                })
                .await
            {
                eprintln!("tachyk dev API server error: {e}");
            }
        }));
    }

    let ca_pem = fs::read_to_string(pki_dir.join("ca.crt"))?;
    let client_cert_pem = fs::read_to_string(pki_dir.join("admin.crt"))?;
    let client_key_pem = fs::read_to_string(pki_dir.join("admin.key"))?;
    let kubeconfig_yaml = render_kubeconfig(
        &context,
        &endpoint,
        &ca_pem,
        &client_cert_pem,
        &client_key_pem,
    );

    let kubeconfig_path = opts
        .kubeconfig
        .clone()
        .unwrap_or_else(|| data_dir.join(DEFAULT_KUBECONFIG_FILE));
    if let Some(parent) = kubeconfig_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&kubeconfig_path, &kubeconfig_yaml)?;
    set_owner_only_permissions(&kubeconfig_path);

    let mut merged_kubeconfig = false;
    let mut previous_context = None;
    if !opts.no_kubeconfig_merge
        && let Some(user_kc) = user_kubeconfig_path()
    {
        previous_context = merge_kubeconfig_into(
            &user_kc,
            &context,
            &endpoint,
            &ca_pem,
            &client_cert_pem,
            &client_key_pem,
        )?;
        merged_kubeconfig = true;
    }

    let mut state = DevState {
        name: opts.name.clone(),
        pid: std::process::id(),
        port,
        endpoint: endpoint.clone(),
        context: context.clone(),
        data_dir: data_dir.clone(),
        registry_dir: registry_dir.clone(),
        kubeconfig_path: kubeconfig_path.clone(),
        ca_cert_path: pki_dir.join("ca.crt"),
        merged_kubeconfig,
        previous_context: previous_context.clone(),
        ephemeral: opts.ephemeral,
        started_at_unix: unix_now_secs(),
        ready: false,
    };
    write_state(&state)?;

    let client = build_ca_http_client(&state.ca_cert_path)?;
    if (opts.wait_ready || !opts.apply.is_empty() || is_daemon_child)
        && let Err(e) = wait_for_readyz(&client, &endpoint, Duration::from_secs(10)).await
    {
        let _ = stop_tx.send(());
        for t in bg_tasks {
            let _ = t.await;
        }
        cleanup_on_exit(&state);
        return Err(e);
    }

    let applied_count = if !opts.apply.is_empty() {
        match apply_manifest_paths(&client, &endpoint, &opts.apply).await {
            Ok(n) => n,
            Err(e) => {
                let _ = stop_tx.send(());
                for t in bg_tasks {
                    let _ = t.await;
                }
                cleanup_on_exit(&state);
                return Err(e);
            }
        }
    } else {
        0
    };

    state.ready = true;
    write_state(&state)?;

    let boot_ms = t0.elapsed().as_secs_f64() * 1000.0;
    if !is_daemon_child {
        println!(
            "tachyk dev cluster '{}' ready in {:.1} ms",
            state.name, boot_ms
        );
        if auto_rebound {
            println!(
                "  note:       default port {} was busy; automatically selected {}",
                DEFAULT_API_PORT, state.port
            );
        }
        println!("  endpoint:   {}", state.endpoint);
        println!("  context:    {}", state.context);
        println!("  kubeconfig: {}", state.kubeconfig_path.display());
        println!("  data_dir:   {}", state.data_dir.display());
        if applied_count > 0 {
            println!("  applied:    {applied_count} manifest(s)");
        }
        println!(
            "  use:        export KUBECONFIG={}",
            state.kubeconfig_path.display()
        );
        println!("Press Ctrl+C to stop.");
        let _ = std::io::stdout().flush();
    }

    shutdown_signals.wait().await;

    let _ = stop_tx.send(());
    for t in bg_tasks {
        let _ = t.await;
    }
    cleanup_on_exit(&state);
    Ok(())
}

fn cleanup_on_exit(state: &DevState) {
    if state.merged_kubeconfig
        && let Some(user_kc) = user_kubeconfig_path()
    {
        let _ = remove_context_from_kubeconfig(
            &user_kc,
            &state.context,
            state.previous_context.as_deref(),
        );
    }
    let _ = fs::remove_file(state_file_path(&state.registry_dir));
    if state.ephemeral {
        let _ = fs::remove_dir_all(&state.data_dir);
        if state.registry_dir != state.data_dir {
            let _ = fs::remove_dir(&state.registry_dir);
        }
    }
}

/// Shutdown signal listeners for foreground `tachyk dev`.
///
/// Installing the listeners registers the process signal handlers, so create
/// them before the cluster is reported ready and await them afterwards.
struct ShutdownSignals {
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
}

impl ShutdownSignals {
    fn install() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Self {
                sigterm: signal(SignalKind::terminate()).ok(),
                sigint: signal(SignalKind::interrupt()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    async fn wait(self) {
        #[cfg(unix)]
        {
            let mut sigterm = self.sigterm;
            let mut sigint = self.sigint;
            let interrupt = async {
                match sigint.as_mut() {
                    Some(int) => {
                        let _ = int.recv().await;
                    }
                    None => {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                }
            };
            match sigterm.as_mut() {
                Some(term) => {
                    tokio::select! {
                        () = interrupt => {}
                        _ = term.recv() => {}
                    }
                }
                None => interrupt.await,
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

async fn spawn_detached_daemon(opts: &DevTopFlags) -> Result<(), Box<dyn std::error::Error>> {
    let t0 = Instant::now();
    let registry_dir = resolve_registry_dir(&opts.name, opts.explicit_data_dir.as_deref());
    if let Some(existing) = read_state(&registry_dir) {
        if is_pid_alive(existing.pid) {
            return Err(format!(
                "dev cluster '{}' is already running (pid={}, endpoint={}); run `tachyk dev down --name {}` first",
                opts.name, existing.pid, existing.endpoint, opts.name
            )
            .into());
        }
        let _ = fs::remove_file(state_file_path(&registry_dir));
    }
    fs::create_dir_all(&registry_dir)?;

    let log_path = registry_dir.join(LOG_FILE_NAME);
    let log_out = fs::File::create(&log_path)?;
    let log_err = log_out.try_clone()?;

    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.env(DAEMON_CHILD_ENV, "1");
    if let Some(dir) = &opts.explicit_data_dir {
        cmd.arg("--data-dir").arg(dir);
    }
    cmd.arg("dev").arg("up").arg("--name").arg(&opts.name);
    if let Some(port) = opts.port {
        cmd.arg("--port").arg(port.to_string());
    }
    if opts.ephemeral {
        cmd.arg("--ephemeral");
    }
    if opts.wait_ready {
        cmd.arg("--wait-ready");
    }
    if let Some(kc) = &opts.kubeconfig {
        cmd.arg("--kubeconfig").arg(kc);
    }
    if opts.no_kubeconfig_merge {
        cmd.arg("--no-kubeconfig-merge");
    }
    for path in &opts.apply {
        cmd.arg("--apply").arg(path);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setsid() is async-signal-safe and detaches the daemon into its own session.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn()?;
    let child_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(15);
    let ready_state = loop {
        if let Some(st) = read_state(&registry_dir)
            && st.pid == child_pid
            && st.ready
        {
            break st;
        }
        if let Some(status) = child.try_wait()? {
            let log_tail = fs::read_to_string(&log_path).unwrap_or_default();
            return Err(format!(
                "tachyk dev daemon exited prematurely ({status}): {}",
                log_tail.trim()
            )
            .into());
        }
        if Instant::now() >= deadline {
            stop_pid(child_pid);
            let log_tail = fs::read_to_string(&log_path).unwrap_or_default();
            return Err(format!(
                "timed out waiting for tachyk dev daemon to become ready: {}",
                log_tail.trim()
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    let boot_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "tachyk dev cluster '{}' started in {:.1} ms (detached)",
        ready_state.name, boot_ms
    );
    println!("  pid:        {}", ready_state.pid);
    println!("  endpoint:   {}", ready_state.endpoint);
    println!("  context:    {}", ready_state.context);
    println!("  kubeconfig: {}", ready_state.kubeconfig_path.display());
    println!("  data_dir:   {}", ready_state.data_dir.display());
    println!("  log:        {}", log_path.display());
    println!(
        "  use:        export KUBECONFIG={}",
        ready_state.kubeconfig_path.display()
    );
    Ok(())
}

async fn run_status(
    name: &str,
    explicit_data_dir: Option<&Path>,
    output: StatusOutput,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_cluster_name(name)?;
    let registry_dir = resolve_registry_dir(name, explicit_data_dir);
    let context = context_name_for(name);

    let report = if let Some(st) = read_state(&registry_dir) {
        let running = is_pid_alive(st.pid);
        let ready = if running {
            match build_ca_http_client(&st.ca_cert_path) {
                Ok(client) => probe_readyz(&client, &st.endpoint).await,
                Err(_) => false,
            }
        } else {
            false
        };
        let uptime_secs = if running {
            Some(unix_now_secs().saturating_sub(st.started_at_unix))
        } else {
            None
        };
        DevStatusReport {
            name: st.name,
            running,
            ready,
            pid: Some(st.pid),
            endpoint: Some(st.endpoint),
            port: Some(st.port),
            context: st.context,
            kubeconfig: Some(st.kubeconfig_path),
            data_dir: st.data_dir,
            ephemeral: st.ephemeral,
            started_at_unix: Some(st.started_at_unix),
            uptime_secs,
        }
    } else {
        DevStatusReport {
            name: name.to_string(),
            running: false,
            ready: false,
            pid: None,
            endpoint: None,
            port: None,
            context,
            kubeconfig: None,
            data_dir: registry_dir,
            ephemeral: false,
            started_at_unix: None,
            uptime_secs: None,
        }
    };

    match output {
        StatusOutput::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        StatusOutput::Text => {
            println!("cluster:    {}", report.name);
            println!(
                "status:     {}",
                if report.running { "running" } else { "stopped" }
            );
            println!("ready:      {}", report.ready);
            if let Some(pid) = report.pid {
                println!("pid:        {pid}");
            }
            if let Some(ep) = &report.endpoint {
                println!("endpoint:   {ep}");
            }
            println!("context:    {}", report.context);
            if let Some(kc) = &report.kubeconfig {
                println!("kubeconfig: {}", kc.display());
            }
            println!("data_dir:   {}", report.data_dir.display());
            if let Some(up) = report.uptime_secs {
                println!("uptime:     {up}s");
            }
        }
    }
    Ok(())
}

fn run_kubeconfig(
    name: &str,
    explicit_data_dir: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_cluster_name(name)?;
    let registry_dir = resolve_registry_dir(name, explicit_data_dir);
    let kc_path = if let Some(st) = read_state(&registry_dir) {
        st.kubeconfig_path
    } else {
        registry_dir.join(DEFAULT_KUBECONFIG_FILE)
    };
    if !kc_path.is_file() {
        return Err(format!(
            "no kubeconfig found for dev cluster '{name}' at {}; start the cluster with `tachyk dev --name {name}` first",
            kc_path.display()
        )
        .into());
    }
    let content = fs::read_to_string(&kc_path)?;
    print!("{content}");
    Ok(())
}

async fn run_down(
    name: &str,
    explicit_data_dir: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_cluster_name(name)?;
    let registry_dir = resolve_registry_dir(name, explicit_data_dir);
    let context = context_name_for(name);

    if let Some(st) = read_state(&registry_dir) {
        stop_pid(st.pid);
        if st.merged_kubeconfig
            && let Some(user_kc) = user_kubeconfig_path()
        {
            let _ = remove_context_from_kubeconfig(
                &user_kc,
                &st.context,
                st.previous_context.as_deref(),
            );
        }
        let _ = fs::remove_file(state_file_path(&registry_dir));
        if st.ephemeral {
            let _ = fs::remove_dir_all(&st.data_dir);
            if st.registry_dir != st.data_dir {
                let _ = fs::remove_dir_all(&st.registry_dir);
            }
        }
        println!("stopped dev cluster '{name}' (pid={})", st.pid);
    } else {
        if let Some(user_kc) = user_kubeconfig_path() {
            let _ = remove_context_from_kubeconfig(&user_kc, &context, None);
        }
        println!("dev cluster '{name}' is not running");
    }
    Ok(())
}

async fn run_reset(
    name: &str,
    explicit_data_dir: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_cluster_name(name)?;
    let registry_dir = resolve_registry_dir(name, explicit_data_dir);
    let context = context_name_for(name);

    if let Some(st) = read_state(&registry_dir) {
        stop_pid(st.pid);
        if st.merged_kubeconfig
            && let Some(user_kc) = user_kubeconfig_path()
        {
            let _ = remove_context_from_kubeconfig(
                &user_kc,
                &st.context,
                st.previous_context.as_deref(),
            );
        }
        if st.data_dir.exists() {
            fs::remove_dir_all(&st.data_dir)?;
        }
    } else if let Some(user_kc) = user_kubeconfig_path() {
        let _ = remove_context_from_kubeconfig(&user_kc, &context, None);
    }

    if registry_dir.exists() {
        fs::remove_dir_all(&registry_dir)?;
    }
    println!("reset dev cluster '{name}' (removed all state and context '{context}')");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_name_validation_rejects_traversal() {
        assert!(validate_cluster_name("default").is_ok());
        assert!(validate_cluster_name("ci-run_1.2").is_ok());
        assert!(validate_cluster_name("").is_err());
        assert!(validate_cluster_name("..").is_err());
        assert!(validate_cluster_name("foo/bar").is_err());
    }

    #[test]
    fn kubeconfig_merge_and_remove_preserves_other_contexts() {
        let dir = tempfile::TempDir::new().unwrap();
        let kc = dir.path().join("config");
        fs::write(
            &kc,
            "apiVersion: v1\nkind: Config\nclusters:\n  - name: prod\n    cluster:\n      server: https://prod.example:6443\nusers:\n  - name: prod-admin\n    user:\n      token: secret\ncontexts:\n  - name: prod\n    context:\n      cluster: prod\n      user: prod-admin\ncurrent-context: prod\n",
        )
        .unwrap();

        let prev = merge_kubeconfig_into(
            &kc,
            "tachyk-dev",
            "https://127.0.0.1:6443",
            "CA-PEM",
            "CERT-PEM",
            "KEY-PEM",
        )
        .unwrap();
        assert_eq!(prev.as_deref(), Some("prod"));

        let merged: Value = serde_saphyr::from_str(&fs::read_to_string(&kc).unwrap()).unwrap();
        assert_eq!(
            merged.get("current-context").and_then(Value::as_str),
            Some("tachyk-dev")
        );
        assert_eq!(merged["contexts"].as_array().unwrap().len(), 2);

        remove_context_from_kubeconfig(&kc, "tachyk-dev", prev.as_deref()).unwrap();
        let restored: Value = serde_saphyr::from_str(&fs::read_to_string(&kc).unwrap()).unwrap();
        assert_eq!(
            restored.get("current-context").and_then(Value::as_str),
            Some("prod")
        );
        assert_eq!(restored["contexts"].as_array().unwrap().len(), 1);
    }
}
