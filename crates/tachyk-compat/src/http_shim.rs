use crate::admission::{
    ADMISSION_BETA_GROUP_VERSION, ADMISSION_GROUP_VERSION, AdmissionDecision, AdmissionOperation,
    AdmissionRegistry, AdmissionRequest, WebhookClientConfig, call_conversion_webhook,
    proxy_apiservice_request,
};
use crate::api_machinery::{
    accepts_only_table, accepts_table, build_aggregated_discovery_apis,
    build_aggregated_discovery_core, build_table_response, continue_token_ttl_secs,
    current_unix_secs, decode_continue_token_full, encode_continue_token_with_key,
    is_continue_token_expired, negotiate_aggregated_discovery, parse_dry_run,
    validate_strict_fields,
};
use crate::auth_review::{
    TokenSigner, build_token_request_response_with_store, evaluate_k8s_rbac_from_store,
    evaluate_self_subject_rules_review, evaluate_subject_access_review,
    evaluate_token_review_with_oidc,
};
use crate::bootstrap::{
    bootstrap_cluster_resources, ensure_default_service_account, ensure_kube_root_ca_configmap,
    spawn_native_node_projector,
};
use crate::controllers::{
    build_scale_object, extract_scale_replicas, reconcile_on_job_deleted, reconcile_on_node_event,
    reconcile_on_pod_deleted, reconcile_on_pod_event, reconcile_on_replicaset_deleted,
    reconcile_rc_and_rs_in_namespace, reconcile_workload, tick_cronjobs,
};
use crate::crd::{
    CRD_GROUP_VERSION, CRD_PLURAL, CrdRegistry, apply_schema_defaults, migrate_crd_storage_version,
    populate_crd_status, prune_unknown_fields, validate_cr_against_schema,
};
use crate::hpa::{HpaControllerState, spawn_hpa_controller};
use crate::lifecycle::{
    FOREGROUND_DELETION_FINALIZER, PropagationPolicy, add_finalizer, cascade_delete_dependents,
    extract_owner_uids, extract_uid, has_deletion_timestamp, has_finalizers,
    has_namespace_finalizers, is_protected_namespace, orphan_dependents, purge_namespace_resources,
    remove_namespace_spec_finalizer, set_deletion_timestamp, set_namespace_deletion_conditions,
    set_namespace_phase, try_finalize_foreground_owners, try_finalize_terminating_namespace,
};
use crate::networking::{
    DEFAULT_SERVICE_CIDR, ServiceNetworkAllocator, bootstrap_net_registry,
    delete_mirrored_endpoint_slice, mirror_custom_endpoints, on_pod_changed, on_pod_deleted,
    on_service_deleted, reconcile_service,
};
use crate::openapi::{
    build_openapi_v2, build_openapi_v3_gv, build_openapi_v3_index, compute_openapi_etag,
};
use crate::patch::{
    ApplyError, PatchKind, apply_merge_patch, apply_server_side, apply_strategic_merge_patch,
    parse_patch_payload,
};
use crate::pod_bridge::{
    NoExecuteTaintManager, delete_bridged_native_pod, list_pods_for_node_proxy,
    reconcile_no_execute_taints, refresh_all_pod_volumes, refresh_namespace_pod_volumes,
    schedule_and_bridge_k8s_pod, schedule_pending_pods, spawn_native_pod_status_projector,
};
pub use crate::policy_resources::{
    DEFAULT_PSA_EXEMPT_NAMESPACES, PodSecurityLevel, probe_user_namespaces_supported,
};
use crate::policy_resources::{
    apply_and_validate_limit_ranges, apply_and_validate_pvc_limit_ranges,
    apply_pod_security_defaults, check_pod_eviction_allowed, check_resource_quota,
    check_resource_quota_with_existing, reconcile_pdbs_in_namespace, reconcile_resource_quotas,
    record_pod_disruption, resolve_pod_priority, validate_k8s_security_invariants,
    validate_mountable_secrets, validate_pod_security_standards,
};
use crate::protobuf::decode_request_body;
use crate::resources::{
    ResourceMeta, builtin_api_groups, builtin_resource_list, lookup_builtin_resource,
};
use crate::storage::{LocalStorageConfig, LocalStorageController, SNAPSHOT_API_VERSION};
use crate::streaming::{
    handle_pod_exec_or_attach, handle_pod_log, handle_pod_portforward, handle_resource_proxy,
};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Limited};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use parking_lot::RwLock;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::fmt::Write as _;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tachyk_agent::metrics::MetricsRegistry;
use tachyk_agent::streams::PodLogRegistry;
use tachyk_net::EndpointRegistry;
use tachyk_security::{RbacEngine, Verb};
use tachyk_store::{Store, WatchEventKind};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_rustls::TlsAcceptor;

static UID_SEQ: AtomicU64 = AtomicU64::new(1);

const K8S_PREFIX: &str = "k8s/";
const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;

async fn read_limited_body(body: Incoming) -> Result<Bytes, (StatusCode, String)> {
    match Limited::new(body, MAX_REQUEST_BODY_BYTES).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(err) => {
            let msg = err.to_string();
            if msg.contains("length limit exceeded") {
                Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body too large".to_string(),
                ))
            } else {
                Err((StatusCode::BAD_REQUEST, format!("body read failed: {msg}")))
            }
        }
    }
}
const WATCH_BROADCAST_CAPACITY: usize = 4096;
const WATCH_HISTORY_CAPACITY: usize = 32768;
const WATCH_CLIENT_CHANNEL_CAPACITY: usize = 512;

/// Optional authentication and RBAC policy configuration for the Kubernetes HTTP shim.
#[derive(Clone)]
pub struct HttpAuthConfig {
    /// RBAC policy engine used to authorize every Kubernetes API request.
    pub rbac: Arc<RbacEngine>,
    /// Static bearer token -> subject mapping (e.g. `"tok-admin" -> "admin"`).
    pub bearer_tokens: HashMap<String, String>,
    /// Whether to trust the `X-Remote-User` header for authenticating proxies or local tests.
    pub trust_remote_user: bool,
    /// Optional OIDC JWT authenticator (`--oidc-issuer-url` / `--oidc-client-id`).
    pub oidc: Option<Arc<tachyk_security::OidcAuthenticator>>,
}

impl HttpAuthConfig {
    /// Creates an auth configuration using `rbac` with static bearer tokens.
    pub fn with_tokens(rbac: Arc<RbacEngine>, bearer_tokens: HashMap<String, String>) -> Self {
        Self {
            rbac,
            bearer_tokens,
            trust_remote_user: false,
            oidc: None,
        }
    }

    /// Creates an auth configuration using `rbac` and an OIDC JWT authenticator.
    pub fn with_oidc(rbac: Arc<RbacEngine>, oidc: Arc<tachyk_security::OidcAuthenticator>) -> Self {
        Self {
            rbac,
            bearer_tokens: HashMap::new(),
            trust_remote_user: false,
            oidc: Some(oidc),
        }
    }
}

/// Runtime configuration for the Kubernetes HTTP/JSON compatibility shim.
#[derive(Clone)]
pub struct HttpShimConfig {
    /// Interval between periodic K8s BOOKMARK watch frames when `allowWatchBookmarks=true`.
    pub bookmark_interval: Duration,
    /// Optional rustls ServerConfig for HTTPS (h2 + http/1.1 via ALPN).
    pub tls_config: Option<Arc<rustls::ServerConfig>>,
    /// Optional Linux kTLS offload mode for HTTPS/watch connections (always Off in FIPS builds).
    pub ktls_mode: tachyk_security::KtlsMode,
    /// AuthN + RBAC enforcement. By default, requests require valid credentials and no static
    /// bearer tokens are configured. Set to `None` only for tests or explicitly insecure local development.
    pub auth: Option<HttpAuthConfig>,
    /// Shared pod log ring-buffer registry for `/pods/{name}/log` and `/attach`.
    pub log_registry: Arc<PodLogRegistry>,
    /// ClusterIP CIDR for automatic Service IP allocation (default `10.96.0.0/12`).
    pub service_cidr: String,
    /// Shared live EndpointRegistry synced to tachyk-net DNS and VIP proxy tables.
    pub endpoint_registry: Arc<EndpointRegistry>,
    /// Side-channel live metrics registry serving `metrics.k8s.io/v1beta1` and HPA.
    pub metrics_registry: Arc<MetricsRegistry>,
    /// Background interval for sampling host/container metrics (default 15s).
    pub metrics_sample_interval: Duration,
    /// Background interval for the active HPA reconciler loop (default 15s).
    pub hpa_sync_interval: Duration,
    /// Side-channel HPA stabilization state shared across reconciliations.
    pub hpa_state: Arc<HpaControllerState>,
    /// Optional WireGuard auto-mesh peer registry and metrics (`None` when disabled).
    pub wg_mesh: Option<Arc<tachyk_net::wg_mesh::WgMeshRegistry>>,
    /// Enable cluster-wide strict multi-tenancy namespace isolation (default-deny cross-namespace
    /// DNS/traffic + baseline Pod Security Standards enforcement on tenant namespaces).
    pub multi_tenancy_isolation: bool,
    /// Built-in local-path CSI provisioner and VolumeSnapshot controller configuration.
    pub local_storage: LocalStorageConfig,
    /// Optional SIEM audit log streaming dispatcher (`None` when disabled).
    pub audit_stream: Option<Arc<crate::audit_stream::AuditStreamDispatcher>>,
    /// Optional built-in SPIFFE workload identity CA (defaults to a fresh `cluster.local` CA with 1h TTL).
    pub spiffe_ca: Option<Arc<tachyk_security::SpiffeCa>>,
    /// Automatically project SPIFFE X.509-SVID and JWT-SVID bundles into all pods.
    pub enable_pod_mtls: bool,
    /// Built-in Automatic Node Remediation controller configuration.
    pub node_remediation: crate::node_remediation::NodeRemediationConfig,
    /// Optional `io_uring` network receive reactor with provided buffer rings.
    pub io_uring_net: Option<Arc<tachyk_net::io_uring_net::IoUringNetReactor>>,
    /// Cluster-wide default Pod Security Admission level for namespaces without an explicit label.
    pub default_pod_security_level: PodSecurityLevel,
    /// Namespaces exempted from cluster-wide default Pod Security Admission and default user namespaces.
    pub pod_security_exempt_namespaces: Vec<String>,
    /// Automatically set `seccompProfile.type = RuntimeDefault` when a pod specifies none.
    pub default_seccomp_runtime_default: bool,
    /// Automatically set `hostUsers = false` on non-exempt pods when the kernel supports user namespaces.
    pub default_user_namespaces: bool,
}

impl Default for HttpShimConfig {
    fn default() -> Self {
        Self {
            bookmark_interval: Duration::from_secs(5),
            tls_config: None,
            ktls_mode: tachyk_security::KtlsMode::Off,
            auth: Some(HttpAuthConfig::with_tokens(
                RbacEngine::with_default_roles(),
                HashMap::new(),
            )),
            log_registry: PodLogRegistry::new(),
            service_cidr: DEFAULT_SERVICE_CIDR.to_string(),
            endpoint_registry: EndpointRegistry::new(),
            metrics_registry: MetricsRegistry::new(),
            metrics_sample_interval: Duration::from_secs(15),
            hpa_sync_interval: Duration::from_secs(15),
            hpa_state: HpaControllerState::new(),
            wg_mesh: None,
            multi_tenancy_isolation: false,
            local_storage: LocalStorageConfig::default(),
            audit_stream: None,
            spiffe_ca: None,
            enable_pod_mtls: false,
            node_remediation: crate::node_remediation::NodeRemediationConfig::default(),
            io_uring_net: None,
            default_pod_security_level: PodSecurityLevel::Privileged,
            pod_security_exempt_namespaces: DEFAULT_PSA_EXEMPT_NAMESPACES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            default_seccomp_runtime_default: true,
            default_user_namespaces: probe_user_namespaces_supported(),
        }
    }
}

pub(crate) fn rfc3339_now() -> String {
    crate::bootstrap::now_rfc3339()
}

fn next_uid() -> String {
    let seq = UID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let hi = (ns as u64) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let lo = ((ns >> 64) as u64) ^ seq.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let a = (hi >> 32) as u32;
    let b = ((hi >> 16) & 0xffff) as u16;
    let c = ((hi & 0x0fff) as u16) | 0x4000;
    let d = (((lo >> 48) & 0x3fff) as u16) | 0x8000;
    let e = lo & 0x0000_ffff_ffff_ffff;
    format!("{a:08x}-{b:04x}-{c:04x}-{d:04x}-{e:012x}")
}

/// Mirrors extended (non-standard) resources from `Node.status.capacity` into
/// `Node.status.allocatable`, matching Kubernetes kubelet/node-controller semantics
/// when clients add, update, or remove extended resources via `/status` PUT or PATCH.
fn sync_node_extended_resources(obj: &mut Value) {
    let is_std = |k: &str| {
        matches!(k, "cpu" | "memory" | "pods" | "ephemeral-storage") || k.starts_with("hugepages-")
    };
    let Some(status_obj) = obj.get_mut("status").and_then(Value::as_object_mut) else {
        return;
    };
    let Some(cap_map) = status_obj.get("capacity").and_then(Value::as_object) else {
        return;
    };
    let cap_ext: BTreeMap<String, Value> = cap_map
        .iter()
        .filter(|(k, v)| !is_std(k) && !v.is_null())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if !cap_ext.is_empty() {
        let alloc = status_obj
            .entry("allocatable".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(alloc_map) = alloc.as_object_mut() {
            alloc_map.retain(|k, _| is_std(k) || cap_ext.contains_key(k));
            for (k, v) in cap_ext {
                alloc_map.insert(k, v);
            }
        }
    } else if let Some(alloc_map) = status_obj
        .get_mut("allocatable")
        .and_then(Value::as_object_mut)
    {
        alloc_map.retain(|k, _| is_std(k));
    }
}

pub(crate) fn k8s_status_error_value(code: u16, reason: &str, message: &str) -> Value {
    k8s_status_error(code, reason, message)
}

fn store_write_error_response(
    err: &tachyk_store::StoreError,
    version: Version,
    keep_alive: bool,
) -> Response<ShimBody> {
    match err {
        tachyk_store::StoreError::Replication(msg) => {
            let status = k8s_status_error(503, "ServiceUnavailable", msg);
            json_value_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &status,
                version,
                keep_alive,
            )
        }
        other => {
            let status = k8s_status_error(500, "InternalError", &other.to_string());
            json_value_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &status,
                version,
                keep_alive,
            )
        }
    }
}

fn k8s_status_error(code: u16, reason: &str, message: &str) -> Value {
    json!({
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "message": message,
        "reason": reason,
        "code": code
    })
}

fn parse_query(qs: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(b) = u8::from_str_radix(hex, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn split_selector_terms(selector: &str) -> Vec<&str> {
    let mut terms = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in selector.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                terms.push(&selector[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start <= selector.len() {
        terms.push(&selector[start..]);
    }
    terms
}

fn parse_set_selector<'a>(expr: &'a str, op: &str) -> Option<(&'a str, Vec<&'a str>)> {
    let idx = expr.find(op)?;
    let key = expr[..idx].trim();
    if key.is_empty() {
        return None;
    }
    let rest = expr[idx + op.len()..].trim();
    let inner = rest.strip_prefix('(')?.strip_suffix(')')?;
    let values = inner
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .collect();
    Some((key, values))
}

pub(crate) fn matches_label_selector(obj: &Value, selector: &str) -> bool {
    if selector.trim().is_empty() {
        return true;
    }
    let labels = obj
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object);
    for raw_expr in split_selector_terms(selector) {
        let e = raw_expr.trim();
        if e.is_empty() {
            continue;
        }
        if let Some((k, vals)) = parse_set_selector(e, " notin ") {
            let actual = labels.and_then(|m| m.get(k)).and_then(Value::as_str);
            if actual.is_some_and(|a| vals.contains(&a)) {
                return false;
            }
        } else if let Some((k, vals)) = parse_set_selector(e, " in ") {
            let actual = labels.and_then(|m| m.get(k)).and_then(Value::as_str);
            if !actual.is_some_and(|a| vals.contains(&a)) {
                return false;
            }
        } else if let Some((k, v)) = e.split_once("!=") {
            let actual = labels.and_then(|m| m.get(k.trim())).and_then(Value::as_str);
            if actual == Some(v.trim()) {
                return false;
            }
        } else if let Some((k, v)) = e.split_once("==") {
            let actual = labels.and_then(|m| m.get(k.trim())).and_then(Value::as_str);
            if actual != Some(v.trim()) {
                return false;
            }
        } else if let Some((k, v)) = e.split_once('=') {
            let actual = labels.and_then(|m| m.get(k.trim())).and_then(Value::as_str);
            if actual != Some(v.trim()) {
                return false;
            }
        } else if let Some(k) = e.strip_prefix('!') {
            let key = k.trim();
            if labels.is_some_and(|m| m.contains_key(key)) {
                return false;
            }
        } else if labels.is_none_or(|m| !m.contains_key(e)) {
            return false;
        }
    }
    true
}

fn lookup_dotted_field<'a>(obj: &'a Value, path: &str) -> Option<std::borrow::Cow<'a, str>> {
    use std::borrow::Cow;
    let path = path.strip_prefix('.').unwrap_or(path);
    let mut cur = obj;
    for seg in path.split('.') {
        match cur.get(seg) {
            Some(next) => cur = next,
            None => {
                // Kubernetes default-false boolean fields (e.g., Node.spec.unschedulable).
                if path == "spec.unschedulable" {
                    return Some(Cow::Borrowed("false"));
                }
                return None;
            }
        }
    }
    match cur {
        Value::String(s) => Some(Cow::Borrowed(s.as_str())),
        Value::Bool(true) => Some(Cow::Borrowed("true")),
        Value::Bool(false) => Some(Cow::Borrowed("false")),
        Value::Number(n) => Some(Cow::Owned(n.to_string())),
        // Kubernetes core/v1 Event selectable field "source" maps to source.component.
        Value::Object(map) if path == "source" => map
            .get("component")
            .and_then(Value::as_str)
            .map(Cow::Borrowed),
        _ => None,
    }
}

fn matches_field_selector(obj: &Value, selector: &str) -> bool {
    if selector.trim().is_empty() {
        return true;
    }
    for expr in selector.split(',') {
        let e = expr.trim();
        if e.is_empty() {
            continue;
        }
        if let Some((k, v)) = e.split_once("!=") {
            let expected = v.trim();
            let actual = lookup_dotted_field(obj, k.trim());
            let actual_str = actual.as_deref().unwrap_or("");
            if actual_str == expected {
                return false;
            }
        } else if let Some((k, v)) = e.split_once("==") {
            let expected = v.trim();
            let actual = lookup_dotted_field(obj, k.trim());
            let actual_str = actual.as_deref().unwrap_or("");
            if actual_str != expected {
                return false;
            }
        } else if let Some((k, v)) = e.split_once('=') {
            let expected = v.trim();
            let actual = lookup_dotted_field(obj, k.trim());
            let actual_str = actual.as_deref().unwrap_or("");
            if actual_str != expected {
                return false;
            }
        }
    }
    true
}

fn check_resource_version_conflict(
    existing_mod_rev: u64,
    existing: &Value,
    incoming: &Value,
) -> Result<(), String> {
    let incoming_rv = incoming
        .get("metadata")
        .and_then(|m| m.get("resourceVersion"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if incoming_rv.is_empty() {
        return Ok(());
    }
    let stored_rv = existing
        .get("metadata")
        .and_then(|m| m.get("resourceVersion"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mod_rv = if existing_mod_rev > 0 {
        existing_mod_rev.to_string()
    } else {
        String::new()
    };
    let matches_mod = !mod_rv.is_empty() && incoming_rv == mod_rv;
    let matches_stored = !stored_rv.is_empty() && incoming_rv == stored_rv;
    if (!mod_rv.is_empty() || !stored_rv.is_empty()) && !matches_mod && !matches_stored {
        let current = if !mod_rv.is_empty() {
            mod_rv.as_str()
        } else {
            stored_rv
        };
        return Err(format!(
            "the object has been modified; please apply your changes to the latest version and try again (supplied resourceVersion={incoming_rv}, current={current})"
        ));
    }
    Ok(())
}

fn split_group_version(gv: &str) -> (String, String) {
    match gv.split_once('/') {
        Some((g, v)) => (g.to_string(), v.to_string()),
        None => (String::new(), gv.to_string()),
    }
}

fn storage_key(group: &str, plural: &str, ns: Option<&str>, name: &str) -> String {
    match ns {
        Some(n) => format!("{K8S_PREFIX}{group}/{plural}/{n}/{name}"),
        None => format!("{K8S_PREFIX}{group}/{plural}/_cluster/{name}"),
    }
}

fn storage_prefix(group: &str, plural: &str, ns: Option<&str>) -> String {
    match ns {
        Some(n) => format!("{K8S_PREFIX}{group}/{plural}/{n}/"),
        None => format!("{K8S_PREFIX}{group}/{plural}/"),
    }
}

/// Parses a store key `k8s/<group_version>/<plural>/<ns_or_cluster>/<name>` back into metadata + name.
fn lookup_resource(crds: &CrdRegistry, group_version: &str, plural: &str) -> Option<ResourceMeta> {
    lookup_builtin_resource(group_version, plural).or_else(|| crds.lookup(group_version, plural))
}

fn parse_storage_key<'a>(
    key: &'a str,
    crds: &CrdRegistry,
) -> Option<(ResourceMeta, &'a str, &'a str)> {
    let rest = key.strip_prefix(K8S_PREFIX)?;
    if let Some(tail) = rest.strip_prefix("v1/") {
        let mut parts = tail.splitn(3, '/');
        let plural = parts.next()?;
        let ns = parts.next()?;
        let name = parts.next()?;
        let meta = lookup_resource(crds, "v1", plural)?;
        return Some((meta, ns, name));
    }
    let mut parts = rest.splitn(5, '/');
    let group = parts.next()?;
    let version = parts.next()?;
    let plural = parts.next()?;
    let ns = parts.next()?;
    let name = parts.next()?;
    let gv = format!("{group}/{version}");
    let meta =
        lookup_builtin_resource(&gv, plural).or_else(|| crds.lookup_by_storage(&gv, plural))?;
    Some((meta, ns, name))
}

struct ParsedRoute<'a> {
    group: String,
    plural: &'a str,
    namespace: Option<&'a str>,
    name: Option<&'a str>,
    subresource: Option<&'a str>,
    subpath: Option<String>,
}

fn list_apiservice_api_groups(store: &Store) -> Vec<Value> {
    let prefix = "k8s/apiregistration.k8s.io/v1/apiservices/_cluster/";
    let mut by_group: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for entry in store.list_prefix(prefix.as_bytes()) {
        let Ok(obj) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let Some(spec) = obj.get("spec").and_then(Value::as_object) else {
            continue;
        };
        if spec.get("service").is_none_or(Value::is_null) {
            continue;
        }
        let Some(group) = spec
            .get("group")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(ver) = spec
            .get("version")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let list = by_group.entry(group.to_string()).or_default();
        if !list.iter().any(|v| v == ver) {
            list.push(ver.to_string());
        }
    }
    by_group
        .into_iter()
        .map(|(group, versions)| {
            let preferred = versions.first().cloned().unwrap_or_default();
            let ver_entries: Vec<Value> = versions
                .iter()
                .map(|v| json!({ "groupVersion": format!("{group}/{v}"), "version": v }))
                .collect();
            json!({
                "name": group,
                "versions": ver_entries,
                "preferredVersion": {
                    "groupVersion": format!("{group}/{preferred}"),
                    "version": preferred
                }
            })
        })
        .collect()
}

fn convert_apiservice_discovery_resources(
    group: &str,
    version: &str,
    list: &Value,
) -> Option<Vec<Value>> {
    let entries = list.get("resources")?.as_array()?;
    let kind = |entry: &Value| {
        json!({
            "group": entry.get("group").and_then(Value::as_str).unwrap_or(group),
            "version": entry.get("version").and_then(Value::as_str).unwrap_or(version),
            "kind": entry.get("kind").and_then(Value::as_str).unwrap_or(""),
        })
    };
    let mut resources = Vec::new();
    for entry in entries {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        if name.contains('/') {
            continue;
        }
        let mut resource = json!({
            "resource": name,
            "responseKind": kind(entry),
            "scope": if entry.get("namespaced").and_then(Value::as_bool) == Some(true) {
                "Namespaced"
            } else {
                "Cluster"
            },
            "verbs": entry.get("verbs").cloned().unwrap_or_else(|| json!([])),
        });
        if let Some(singular) = entry
            .get("singularName")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            resource["singularResource"] = json!(singular);
        }
        for field in ["shortNames", "categories"] {
            if let Some(value) = entry.get(field) {
                resource[field] = value.clone();
            }
        }
        let mut subresources = Vec::new();
        for sub in entries {
            if let Some((parent, sub_name)) = sub
                .get("name")
                .and_then(Value::as_str)
                .and_then(|n| n.split_once('/'))
                && parent == name
            {
                subresources.push(json!({
                    "subresource": sub_name,
                    "responseKind": kind(sub),
                    "verbs": sub.get("verbs").cloned().unwrap_or_else(|| json!([])),
                }));
            }
        }
        if !subresources.is_empty() {
            resource["subresources"] = Value::Array(subresources);
        }
        resources.push(resource);
    }
    Some(resources)
}

async fn append_apiservice_aggregated_discovery(store: &Arc<Store>, doc: &mut Value) {
    let groups = list_apiservice_api_groups(store);
    if groups.is_empty() {
        return;
    }
    let Some(items) = doc.get_mut("items").and_then(Value::as_array_mut) else {
        return;
    };
    let mut tasks = tokio::task::JoinSet::new();
    for group_entry in groups {
        let Some(group) = group_entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(versions) = group_entry.get("versions").and_then(Value::as_array) else {
            continue;
        };
        for version_entry in versions {
            let Some(version) = version_entry.get("version").and_then(Value::as_str) else {
                continue;
            };
            let gv = format!("{group}/{version}");
            if builtin_resource_list(&gv).is_some() {
                continue;
            }
            let existing = items.iter().any(|item| {
                item["metadata"]["name"].as_str() == Some(group)
                    && item["versions"]
                        .as_array()
                        .is_some_and(|vs| vs.iter().any(|v| v["version"].as_str() == Some(version)))
            });
            if existing {
                continue;
            }
            let Some((ns, name, port, ca)) = lookup_apiservice_backend(store, group, version)
            else {
                continue;
            };
            let key =
                format!("k8s/apiregistration.k8s.io/v1/apiservices/_cluster/{version}.{group}");
            let priority = store
                .get(key.as_bytes())
                .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                .and_then(|o| o["spec"]["versionPriority"].as_i64())
                .unwrap_or(0);
            let store = Arc::clone(store);
            let group = group.to_string();
            let version = version.to_string();
            tasks.spawn(async move {
                let path = format!("/apis/{group}/{version}");
                let response = tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    proxy_apiservice_request(
                        &store,
                        &ns,
                        &name,
                        port,
                        ca.as_deref(),
                        "GET",
                        &path,
                        None,
                        Some("application/json"),
                        &[],
                    ),
                )
                .await;
                let resources =
                    match response {
                        Ok(Ok((200, _, body))) => serde_json::from_slice::<Value>(&body)
                            .ok()
                            .and_then(|list| {
                                convert_apiservice_discovery_resources(&group, &version, &list)
                            }),
                        _ => None,
                    };
                (group, version, priority, resources)
            });
        }
    }
    let mut by_group: std::collections::BTreeMap<String, Vec<(i64, String, Value)>> =
        std::collections::BTreeMap::new();
    while let Some(result) = tasks.join_next().await {
        let Ok((group, version, priority, resources)) = result else {
            continue;
        };
        let freshness = if resources.is_some() {
            "Current"
        } else {
            "Stale"
        };
        let entry = json!({
            "version": version,
            "freshness": freshness,
            "resources": resources.unwrap_or_default(),
        });
        by_group
            .entry(group)
            .or_default()
            .push((priority, version, entry));
    }
    for (group, mut versions) in by_group {
        versions.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        let versions = versions.into_iter().map(|(_, _, entry)| entry);
        if let Some(existing) = items
            .iter_mut()
            .find(|item| item["metadata"]["name"].as_str() == Some(group.as_str()))
        {
            if let Some(vs) = existing.get_mut("versions").and_then(Value::as_array_mut) {
                vs.extend(versions);
            }
        } else {
            items.push(json!({
                "metadata": { "name": group },
                "versions": versions.collect::<Vec<_>>(),
            }));
        }
    }
}

fn lookup_apiservice_backend(
    store: &Store,
    group: &str,
    version: &str,
) -> Option<(String, String, u16, Option<String>)> {
    let key = format!("k8s/apiregistration.k8s.io/v1/apiservices/_cluster/{version}.{group}");
    let entry = store.get(key.as_bytes())?;
    let obj: Value = serde_json::from_slice(&entry.value).ok()?;
    let spec = obj.get("spec")?.as_object()?;
    let svc = spec.get("service")?.as_object()?;
    let ns = svc
        .get("namespace")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_string();
    let name = svc
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_string();
    let port = svc
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(443);
    let ca_bundle = spec
        .get("caBundle")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some((ns, name, port, ca_bundle))
}

fn parse_resource_route(path: &str) -> Option<ParsedRoute<'_>> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() < 3 {
        return None;
    }
    if segs[0] == "api" && segs[1] == "v1" {
        return parse_group_tail("v1".to_string(), &segs[2..]);
    }
    if segs[0] == "apis" && segs.len() >= 4 {
        let gv = format!("{}/{}", segs[1], segs[2]);
        return parse_group_tail(gv, &segs[3..]);
    }
    None
}

fn parse_group_tail<'a>(group: String, tail: &[&'a str]) -> Option<ParsedRoute<'a>> {
    match tail {
        ["namespaces", name, sub @ ("status" | "finalize")] if group == "v1" => Some(ParsedRoute {
            group,
            plural: "namespaces",
            namespace: None,
            name: Some(name),
            subresource: Some(sub),
            subpath: None,
        }),
        ["namespaces", ns, plural] => Some(ParsedRoute {
            group,
            plural,
            namespace: Some(ns),
            name: None,
            subresource: None,
            subpath: None,
        }),
        ["namespaces", ns, plural, name] => Some(ParsedRoute {
            group,
            plural,
            namespace: Some(ns),
            name: Some(name),
            subresource: None,
            subpath: None,
        }),
        ["namespaces", ns, plural, name, sub] => Some(ParsedRoute {
            group,
            plural,
            namespace: Some(ns),
            name: Some(name),
            subresource: Some(sub),
            subpath: None,
        }),
        ["namespaces", ns, plural, name, "proxy", rest @ ..] if !rest.is_empty() => {
            Some(ParsedRoute {
                group,
                plural,
                namespace: Some(ns),
                name: Some(name),
                subresource: Some("proxy"),
                subpath: Some(rest.join("/")),
            })
        }
        [plural] => Some(ParsedRoute {
            group,
            plural,
            namespace: None,
            name: None,
            subresource: None,
            subpath: None,
        }),
        [plural, name] => Some(ParsedRoute {
            group,
            plural,
            namespace: None,
            name: Some(name),
            subresource: None,
            subpath: None,
        }),
        [plural, name, sub] => Some(ParsedRoute {
            group,
            plural,
            namespace: None,
            name: Some(name),
            subresource: Some(sub),
            subpath: None,
        }),
        [plural, name, "proxy", rest @ ..] if !rest.is_empty() => Some(ParsedRoute {
            group,
            plural,
            namespace: None,
            name: Some(name),
            subresource: Some("proxy"),
            subpath: Some(rest.join("/")),
        }),
        _ => None,
    }
}

/// Pre-serialized watch event shared zero-copy across all matching watchers.
struct BroadcastWatchEvent {
    key: String,
    revision: u64,
    is_delete: bool,
    frame: Arc<Bytes>,
    raw_object: Option<Bytes>,
    prev_object: Option<Bytes>,
}

/// Fast-path byte-level update of `metadata.resourceVersion` in compact JSON objects,
/// avoiding full `serde_json::Value` parse + re-serialize on every watch Put event.
/// Returns `None` when the field is absent or non-standard, falling back to DOM parsing.
fn sync_metadata_resource_version_fast(raw: &[u8], rev: u64) -> Option<std::borrow::Cow<'_, [u8]>> {
    const META_NEEDLE: &[u8] = br#""metadata":{"#;
    const RV_NEEDLE: &[u8] = br#""resourceVersion":""#;

    let meta_pos = raw
        .windows(META_NEEDLE.len())
        .position(|w| w == META_NEEDLE)?;
    let mut i = meta_pos + META_NEEDLE.len();
    let mut depth: usize = 1;
    let mut in_string = false;
    let mut escaped = false;

    while i < raw.len() && depth > 0 {
        let b = raw[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if depth == 1 && raw[i..].starts_with(RV_NEEDLE) {
            let val_start = i + RV_NEEDLE.len();
            let mut val_end = val_start;
            while val_end < raw.len() && raw[val_end].is_ascii_digit() {
                val_end += 1;
            }
            if val_end > val_start && val_end < raw.len() && raw[val_end] == b'"' {
                let rev_str = rev.to_string();
                let rev_bytes = rev_str.as_bytes();
                if &raw[val_start..val_end] == rev_bytes {
                    return Some(std::borrow::Cow::Borrowed(raw));
                }
                let mut out = Vec::with_capacity(raw.len() + rev_bytes.len());
                out.extend_from_slice(&raw[..val_start]);
                out.extend_from_slice(rev_bytes);
                out.extend_from_slice(&raw[val_end..]);
                return Some(std::borrow::Cow::Owned(out));
            }
            return None;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    None
}

struct WatchHub {
    tx: broadcast::Sender<Arc<BroadcastWatchEvent>>,
    history: RwLock<VecDeque<Arc<BroadcastWatchEvent>>>,
    active_streams: AtomicUsize,
    events_broadcast: AtomicU64,
}

impl WatchHub {
    fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(WATCH_BROADCAST_CAPACITY);
        Arc::new(Self {
            tx,
            history: RwLock::new(VecDeque::with_capacity(256)),
            active_streams: AtomicUsize::new(0),
            events_broadcast: AtomicU64::new(0),
        })
    }

    fn subscribe(&self) -> broadcast::Receiver<Arc<BroadcastWatchEvent>> {
        self.tx.subscribe()
    }

    /// Returns all buffered watch events (`ADDED`, `MODIFIED`, `DELETED`) under `prefix`
    /// with `revision > min_rev` in strictly increasing revision order.
    /// Returns `Err(oldest_rev)` when the ring buffer has wrapped past `min_rev` (HTTP 410 Expired).
    fn events_after(
        &self,
        prefix: &str,
        min_rev: u64,
    ) -> Result<Vec<Arc<BroadcastWatchEvent>>, u64> {
        let guard = self.history.read();
        if guard.len() >= WATCH_HISTORY_CAPACITY
            && let Some(oldest) = guard.front()
            && oldest.revision > min_rev.saturating_add(1)
        {
            return Err(oldest.revision);
        }
        let mut out: Vec<Arc<BroadcastWatchEvent>> = guard
            .iter()
            .filter(|ev| ev.revision > min_rev && ev.key.starts_with(prefix))
            .cloned()
            .collect();
        out.sort_by_key(|ev| ev.revision);
        Ok(out)
    }

    fn publish(&self, ev: Arc<BroadcastWatchEvent>) {
        {
            let mut guard = self.history.write();
            if guard.len() >= WATCH_HISTORY_CAPACITY {
                guard.pop_front();
            }
            guard.push_back(Arc::clone(&ev));
        }
        let receivers = self.tx.send(ev).unwrap_or(0);
        if receivers > 0 {
            self.events_broadcast
                .fetch_add(receivers as u64, Ordering::Relaxed);
        }
    }

    fn spawn_pump(
        self: &Arc<Self>,
        store: Arc<Store>,
        crds: Arc<CrdRegistry>,
    ) -> oneshot::Sender<()> {
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let hub = Arc::clone(self);
        let mut watch = store.watch(K8S_PREFIX.as_bytes().to_vec());
        let mut live_objects: HashMap<String, Bytes> = store
            .list_prefix(K8S_PREFIX.as_bytes())
            .into_iter()
            .filter_map(|e| {
                let raw = trim_ascii_bytes(&e.value);
                if is_json_object(raw) {
                    Some((
                        String::from_utf8_lossy(&e.key).into_owned(),
                        Bytes::copy_from_slice(raw),
                    ))
                } else {
                    None
                }
            })
            .collect();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    res = watch.recv() => {
                        let ev = match res {
                            Ok(ev) => ev,
                            Err(tachyk_store::WatchError::Lagged(_)) => {
                                live_objects.clear();
                                for e in store.list_prefix(K8S_PREFIX.as_bytes()) {
                                    let raw = trim_ascii_bytes(&e.value);
                                    if is_json_object(raw) {
                                        live_objects.insert(
                                            String::from_utf8_lossy(&e.key).into_owned(),
                                            Bytes::copy_from_slice(raw),
                                        );
                                    }
                                }
                                continue;
                            }
                            Err(tachyk_store::WatchError::Closed) => break,
                        };
                        let key_str = String::from_utf8_lossy(&ev.key).into_owned();
                        match ev.kind {
                            WatchEventKind::Put => {
                                let Some(raw_bytes) = ev.value else {
                                    continue;
                                };
                                let trimmed = trim_ascii_bytes(&raw_bytes);
                                if !is_json_object(trimmed) {
                                    continue;
                                }
                                // Keep emitted metadata.resourceVersion strictly aligned with ev.revision.
                                let synced_bytes: std::borrow::Cow<'_, [u8]> =
                                    if let Some(fast) =
                                        sync_metadata_resource_version_fast(trimmed, ev.revision)
                                    {
                                        fast
                                    } else if let Ok(mut parsed) =
                                        serde_json::from_slice::<Value>(trimmed)
                                        && parsed
                                            .get("metadata")
                                            .and_then(|m| m.get("resourceVersion"))
                                            .and_then(Value::as_str)
                                            .and_then(|s| s.parse::<u64>().ok())
                                            != Some(ev.revision)
                                    {
                                        set_resource_version(&mut parsed, ev.revision);
                                        serde_json::to_vec(&parsed)
                                            .map(std::borrow::Cow::Owned)
                                            .unwrap_or(std::borrow::Cow::Borrowed(trimmed))
                                    } else {
                                        std::borrow::Cow::Borrowed(trimmed)
                                    };
                                let raw_obj = match synced_bytes {
                                    std::borrow::Cow::Borrowed(_) => raw_bytes.slice_ref(trimmed),
                                    std::borrow::Cow::Owned(v) => Bytes::from(v),
                                };
                                let synced_bytes: &[u8] = &raw_obj;
                                let prev_object =
                                    live_objects.insert(key_str.clone(), raw_obj.clone());
                                let is_new = prev_object.is_none();
                                let event_type: &[u8] = if is_new {
                                    br#"{"type":"ADDED","object":"#
                                } else {
                                    br#"{"type":"MODIFIED","object":"#
                                };
                                let mut buf = Vec::with_capacity(synced_bytes.len() + 32);
                                buf.extend_from_slice(event_type);
                                buf.extend_from_slice(synced_bytes);
                                buf.extend_from_slice(b"}\n");
                                let frame = Arc::new(Bytes::from(buf));
                                hub.publish(Arc::new(BroadcastWatchEvent {
                                    key: key_str,
                                    revision: ev.revision,
                                    is_delete: false,
                                    frame,
                                    raw_object: Some(raw_obj),
                                    prev_object,
                                }));
                            }
                            WatchEventKind::Delete => {
                                let prev_raw = live_objects.remove(&key_str);
                                let Some((meta, ns, name)) = parse_storage_key(&key_str, &crds) else {
                                    continue;
                                };
                                let del_obj = if let Some(ref prev) = prev_raw
                                    && let Ok(mut parsed) = serde_json::from_slice::<Value>(prev)
                                {
                                    set_resource_version(&mut parsed, ev.revision);
                                    parsed
                                } else {
                                    let mut md = Map::new();
                                    md.insert("name".to_string(), Value::String(name.to_string()));
                                    if meta.namespaced && ns != "_cluster" {
                                        md.insert(
                                            "namespace".to_string(),
                                            Value::String(ns.to_string()),
                                        );
                                    }
                                    md.insert(
                                        "resourceVersion".to_string(),
                                        Value::String(ev.revision.to_string()),
                                    );
                                    json!({
                                        "apiVersion": meta.api_version,
                                        "kind": meta.kind,
                                        "metadata": md,
                                    })
                                };
                                let raw_del =
                                    Bytes::from(serde_json::to_vec(&del_obj).unwrap_or_default());
                                let del = json!({
                                    "type": "DELETED",
                                    "object": del_obj,
                                });
                                let mut buf = serde_json::to_vec(&del).unwrap_or_default();
                                buf.push(b'\n');
                                let frame = Arc::new(Bytes::from(buf));
                                hub.publish(Arc::new(BroadcastWatchEvent {
                                    key: key_str,
                                    revision: ev.revision,
                                    is_delete: true,
                                    frame,
                                    raw_object: Some(raw_del),
                                    prev_object: prev_raw,
                                }));
                            }
                        }
                    }
                }
            }
        });
        stop_tx
    }
}

fn build_bookmark_frame(meta: &ResourceMeta, rev: u64) -> Bytes {
    let bm = json!({
        "type": "BOOKMARK",
        "object": {
            "apiVersion": meta.api_version,
            "kind": meta.kind,
            "metadata": {
                "resourceVersion": rev.to_string(),
            }
        }
    });
    let mut buf = serde_json::to_vec(&bm).unwrap_or_default();
    buf.push(b'\n');
    Bytes::from(buf)
}

fn build_initial_events_end_bookmark_frame(meta: &ResourceMeta, rev: u64) -> Bytes {
    let bm = json!({
        "type": "BOOKMARK",
        "object": {
            "apiVersion": meta.api_version,
            "kind": meta.kind,
            "metadata": {
                "resourceVersion": rev.to_string(),
                "annotations": {
                    "k8s.io/initial-events-end": "true"
                }
            }
        }
    });
    let mut buf = serde_json::to_vec(&bm).unwrap_or_default();
    buf.push(b'\n');
    Bytes::from(buf)
}

fn build_added_frame(raw_obj: &[u8], rev: u64) -> Bytes {
    if let Ok(mut obj) = serde_json::from_slice::<Value>(raw_obj) {
        set_resource_version(&mut obj, rev);
        let ev = json!({
            "type": "ADDED",
            "object": obj,
        });
        let mut buf = serde_json::to_vec(&ev).unwrap_or_default();
        buf.push(b'\n');
        return Bytes::from(buf);
    }
    let mut buf = Vec::with_capacity(raw_obj.len() + 30);
    buf.extend_from_slice(br#"{"type":"ADDED","object":"#);
    buf.extend_from_slice(raw_obj);
    buf.extend_from_slice(b"}\n");
    Bytes::from(buf)
}

fn build_modified_frame(raw_obj: &[u8], rev: u64) -> Bytes {
    if let Ok(mut obj) = serde_json::from_slice::<Value>(raw_obj) {
        set_resource_version(&mut obj, rev);
        let ev = json!({
            "type": "MODIFIED",
            "object": obj,
        });
        let mut buf = serde_json::to_vec(&ev).unwrap_or_default();
        buf.push(b'\n');
        return Bytes::from(buf);
    }
    let mut buf = Vec::with_capacity(raw_obj.len() + 33);
    buf.extend_from_slice(br#"{"type":"MODIFIED","object":"#);
    buf.extend_from_slice(raw_obj);
    buf.extend_from_slice(b"}\n");
    Bytes::from(buf)
}

fn build_deleted_frame(raw_obj: &[u8], rev: u64) -> Bytes {
    if let Ok(mut obj) = serde_json::from_slice::<Value>(raw_obj) {
        set_resource_version(&mut obj, rev);
        let ev = json!({
            "type": "DELETED",
            "object": obj,
        });
        let mut buf = serde_json::to_vec(&ev).unwrap_or_default();
        buf.push(b'\n');
        return Bytes::from(buf);
    }
    let mut buf = Vec::with_capacity(raw_obj.len() + 32);
    buf.extend_from_slice(br#"{"type":"DELETED","object":"#);
    buf.extend_from_slice(raw_obj);
    buf.extend_from_slice(b"}\n");
    Bytes::from(buf)
}

fn build_expired_error_frame(min_rev: u64, oldest_rev: u64) -> Bytes {
    let err = json!({
        "type": "ERROR",
        "object": {
            "apiVersion": "v1",
            "kind": "Status",
            "metadata": {},
            "status": "Failure",
            "message": format!("too old resource version: {min_rev} ({oldest_rev})"),
            "reason": "Expired",
            "code": 410
        }
    });
    let mut buf = serde_json::to_vec(&err).unwrap_or_default();
    buf.push(b'\n');
    Bytes::from(buf)
}

fn watch_event_matches_filters(
    ev: &BroadcastWatchEvent,
    selector: &str,
    field_selector: &str,
) -> bool {
    let Some(raw) = ev.raw_object.as_ref() else {
        return true;
    };
    let Ok(obj) = serde_json::from_slice::<Value>(raw) else {
        return false;
    };
    if !field_selector.is_empty() && !matches_field_selector(&obj, field_selector) {
        return false;
    }
    if !selector.is_empty() {
        let is_delete_stub = ev.is_delete
            && obj.get("metadata").and_then(|m| m.get("labels")).is_none()
            && obj.get("metadata").and_then(|m| m.get("uid")).is_none()
            && obj
                .get("metadata")
                .and_then(|m| m.get("creationTimestamp"))
                .is_none();
        if is_delete_stub {
            return true;
        }
        if !matches_label_selector(&obj, selector) {
            return false;
        }
    }
    true
}

struct ActiveStreamGuard {
    hub: Arc<WatchHub>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.hub.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct ShimMetrics {
    requests: parking_lot::Mutex<BTreeMap<(&'static str, &'static str, u16), u64>>,
    duration_nanos_sum: AtomicU64,
    duration_count: AtomicU64,
}

impl ShimMetrics {
    fn method_label(method: &Method) -> &'static str {
        match *method {
            Method::GET => "GET",
            Method::POST => "POST",
            Method::PUT => "PUT",
            Method::PATCH => "PATCH",
            Method::DELETE => "DELETE",
            Method::HEAD => "HEAD",
            _ => "OTHER",
        }
    }

    fn resource_label(plural: &str) -> &'static str {
        match plural {
            "namespaces" => "namespaces",
            "nodes" => "nodes",
            "pods" => "pods",
            "services" => "services",
            "configmaps" => "configmaps",
            "secrets" => "secrets",
            "endpoints" => "endpoints",
            "events" => "events",
            "serviceaccounts" => "serviceaccounts",
            "persistentvolumes" => "persistentvolumes",
            "persistentvolumeclaims" => "persistentvolumeclaims",
            "storageclasses" => "storageclasses",
            "volumesnapshotclasses" => "volumesnapshotclasses",
            "volumesnapshots" => "volumesnapshots",
            "volumesnapshotcontents" => "volumesnapshotcontents",
            "deployments" => "deployments",
            "replicasets" => "replicasets",
            "statefulsets" => "statefulsets",
            "daemonsets" => "daemonsets",
            "jobs" => "jobs",
            "cronjobs" => "cronjobs",
            "customresourcedefinitions" => "customresourcedefinitions",
            _ => "other",
        }
    }

    fn record(
        &self,
        method: &Method,
        resource: &'static str,
        status: StatusCode,
        elapsed: Duration,
    ) {
        let key = (Self::method_label(method), resource, status.as_u16());
        *self.requests.lock().entry(key).or_insert(0) += 1;
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.duration_nanos_sum.fetch_add(nanos, Ordering::Relaxed);
        self.duration_count.fetch_add(1, Ordering::Relaxed);
    }

    fn compute_cluster_gpu_metrics(store: &Store) -> (u64, u64) {
        let mut seen_nodes = std::collections::HashSet::new();
        let mut total_gpus: u64 = 0;

        for entry in store.list_prefix(tachyk_scheduler::NODES_PREFIX) {
            if let Ok(node) = tachyk_scheduler::Node::decode(&entry.value) {
                seen_nodes.insert(node.name.clone());
                if node.ready {
                    for (res, qty) in &node.extended_allocatable {
                        if tachyk_agent::gpu::is_gpu_resource_name(res) {
                            total_gpus = total_gpus.saturating_add(*qty);
                        }
                    }
                }
            }
        }
        for entry in store.list_prefix(b"k8s/v1/nodes/_cluster/") {
            if let Ok(node) = serde_json::from_slice::<Value>(&entry.value)
                && let Some(nname) = node
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                && !seen_nodes.contains(nname)
                && let Some(alloc) = node
                    .get("status")
                    .and_then(|s| s.get("allocatable"))
                    .and_then(Value::as_object)
            {
                for (res, val) in alloc {
                    if tachyk_agent::gpu::is_gpu_resource_name(res) {
                        let qty = match val {
                            Value::Number(n) => n.as_u64(),
                            Value::String(s) => s.trim().parse::<u64>().ok(),
                            _ => None,
                        };
                        if let Some(q) = qty {
                            total_gpus = total_gpus.saturating_add(q);
                        }
                    }
                }
            }
        }

        let mut seen_pods = std::collections::HashSet::new();
        let mut allocated_gpus: u64 = 0;

        // Check K8s pods first so deletionTimestamp / K8s phase is authoritative for bridged pods.
        for entry in store.list_prefix(b"k8s/v1/pods/") {
            if let Ok(pod) = serde_json::from_slice::<Value>(&entry.value) {
                let ns = pod
                    .get("metadata")
                    .and_then(|m| m.get("namespace"))
                    .and_then(Value::as_str)
                    .unwrap_or("default");
                let name = pod
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let id = format!("{ns}/{name}");
                seen_pods.insert(id);
                let deleting = pod
                    .get("metadata")
                    .and_then(|m| m.get("deletionTimestamp"))
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                let phase = pod
                    .get("status")
                    .and_then(|s| s.get("phase"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let bound = pod
                    .get("spec")
                    .and_then(|s| s.get("nodeName"))
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                if !deleting && bound && !matches!(phase, "Succeeded" | "Failed") {
                    for (res, qty) in crate::pod_bridge::pod_effective_extended_resources(&pod) {
                        if tachyk_agent::gpu::is_gpu_resource_name(&res) {
                            allocated_gpus = allocated_gpus.saturating_add(qty);
                        }
                    }
                }
            }
        }
        for entry in store.list_prefix(tachyk_scheduler::PODS_PREFIX) {
            if let Ok(pod) = tachyk_scheduler::Pod::decode(&entry.value) {
                let id = format!("{}/{}", pod.namespace, pod.name);
                if seen_pods.contains(&id) {
                    continue;
                }
                if pod.node_name.is_some()
                    && !matches!(
                        pod.phase,
                        tachyk_scheduler::PodPhase::Succeeded | tachyk_scheduler::PodPhase::Failed
                    )
                {
                    for (res, qty) in &pod.extended_resources {
                        if tachyk_agent::gpu::is_gpu_resource_name(res) {
                            allocated_gpus = allocated_gpus.saturating_add(*qty);
                        }
                    }
                }
            }
        }

        (total_gpus, allocated_gpus)
    }

    fn render_prometheus(
        &self,
        store: &Store,
        hub: &WatchHub,
        wg_mesh: Option<&Arc<tachyk_net::wg_mesh::WgMeshRegistry>>,
        storage: &LocalStorageController,
        audit_stream: Option<&Arc<crate::audit_stream::AuditStreamDispatcher>>,
        spiffe_ca: &tachyk_security::SpiffeCa,
    ) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str("# HELP tachyk_http_requests_total Total HTTP requests handled by the Kubernetes API shim.\n");
        out.push_str("# TYPE tachyk_http_requests_total counter\n");
        {
            let guard = self.requests.lock();
            for ((method, resource, status), count) in guard.iter() {
                let _ = writeln!(
                    out,
                    "tachyk_http_requests_total{{method=\"{method}\",resource=\"{resource}\",status=\"{status}\"}} {count}"
                );
            }
        }
        let duration_secs =
            self.duration_nanos_sum.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        let duration_count = self.duration_count.load(Ordering::Relaxed);
        out.push_str(
            "# HELP tachyk_http_request_duration_seconds HTTP request latency in seconds.\n",
        );
        out.push_str("# TYPE tachyk_http_request_duration_seconds summary\n");
        let _ = writeln!(
            out,
            "tachyk_http_request_duration_seconds_sum {duration_secs:.9}"
        );
        let _ = writeln!(
            out,
            "tachyk_http_request_duration_seconds_count {duration_count}"
        );

        let active_streams = hub.active_streams.load(Ordering::Relaxed);
        let events_broadcast = hub.events_broadcast.load(Ordering::Relaxed);
        out.push_str("# HELP tachyk_watch_active_streams Currently active watch streams.\n");
        out.push_str("# TYPE tachyk_watch_active_streams gauge\n");
        let _ = writeln!(out, "tachyk_watch_active_streams {active_streams}");
        out.push_str("# HELP tachyk_watch_events_broadcast_total Total watch events broadcast to subscribers.\n");
        out.push_str("# TYPE tachyk_watch_events_broadcast_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_watch_events_broadcast_total {events_broadcast}"
        );

        let st = store.status();
        out.push_str("# HELP tachyk_store_live_keys Number of live keys in the MVCC store.\n");
        out.push_str("# TYPE tachyk_store_live_keys gauge\n");
        let _ = writeln!(out, "tachyk_store_live_keys {}", st.live_keys);
        out.push_str("# HELP tachyk_store_revision Current logical MVCC revision.\n");
        out.push_str("# TYPE tachyk_store_revision gauge\n");
        let _ = writeln!(out, "tachyk_store_revision {}", st.revision);
        out.push_str("# HELP tachyk_store_durable_revision Highest WAL-durable revision.\n");
        out.push_str("# TYPE tachyk_store_durable_revision gauge\n");
        let _ = writeln!(out, "tachyk_store_durable_revision {}", st.durable_revision);
        out.push_str("# HELP tachyk_wal_bytes_total Total bytes persisted in the WAL.\n");
        out.push_str("# TYPE tachyk_wal_bytes_total gauge\n");
        let _ = writeln!(out, "tachyk_wal_bytes_total {}", st.wal_bytes);

        let wal_backend_name = store.wal_runtime().backend.to_string();
        out.push_str(
            "# HELP tachyk_wal_backend_info Active WAL I/O backend (value is always 1).\n",
        );
        out.push_str("# TYPE tachyk_wal_backend_info gauge\n");
        let _ = writeln!(
            out,
            "tachyk_wal_backend_info{{backend=\"{wal_backend_name}\"}} 1"
        );

        let probes = cached_serve_kernel_probes(&wal_backend_name);
        out.push_str("# HELP tachyk_kernel_feature_enabled Runtime-probed Linux kernel feature availability (1=enabled, 0=disabled).\n");
        out.push_str("# TYPE tachyk_kernel_feature_enabled gauge\n");
        for (name, enabled) in [
            ("io_uring", probes.io_uring),
            ("splice", probes.splice),
            ("sockmap", probes.sockmap),
            ("landlock", probes.landlock_abi > 0),
            ("seccomp", probes.seccomp),
            ("tcp_fastopen", probes.tcp_fastopen),
            ("psi", probes.psi),
            ("cgroups_v2", probes.cgroups_v2),
            ("rtnetlink", probes.rtnetlink),
            ("nftables", probes.nftables),
            ("idmap", probes.idmap),
        ] {
            let v = u8::from(enabled);
            let _ = writeln!(
                out,
                "tachyk_kernel_feature_enabled{{feature=\"{name}\"}} {v}"
            );
        }

        out.push_str("# HELP tachyk_landlock_abi_version Linux Landlock LSM ABI version (0 when unavailable).\n");
        out.push_str("# TYPE tachyk_landlock_abi_version gauge\n");
        let _ = writeln!(out, "tachyk_landlock_abi_version {}", probes.landlock_abi);
        out.push_str("# HELP tachyk_landlock_enforced Whether Linux Landlock self-sandboxing is actively enforced (1=enforced, 0=disabled).\n");
        out.push_str("# TYPE tachyk_landlock_enforced gauge\n");
        let _ = writeln!(
            out,
            "tachyk_landlock_enforced{{component=\"serve\"}} {}",
            u8::from(tachyk_agent::metrics::is_serve_landlock_enforced())
        );
        out.push_str("# HELP tachyk_seccomp_enforced Whether Linux Seccomp-BPF syscall filtering is actively enforced (1=enforced, 0=disabled).\n");
        out.push_str("# TYPE tachyk_seccomp_enforced gauge\n");
        let _ = writeln!(
            out,
            "tachyk_seccomp_enforced{{component=\"serve\"}} {}",
            u8::from(tachyk_agent::metrics::is_serve_seccomp_enforced())
        );

        out.push_str(&tachyk_security::secret_signing::render_secret_memory_metrics());

        let self_m = tachyk_agent::metrics::sample_process_self_metrics();
        out.push_str(
            "# HELP tachyk_process_resident_memory_bytes Resident memory size (VmRSS) in bytes.\n",
        );
        out.push_str("# TYPE tachyk_process_resident_memory_bytes gauge\n");
        let _ = writeln!(
            out,
            "tachyk_process_resident_memory_bytes {}",
            self_m.resident_memory_bytes
        );
        out.push_str("# HELP tachyk_process_open_fds Number of open file descriptors.\n");
        out.push_str("# TYPE tachyk_process_open_fds gauge\n");
        let _ = writeln!(out, "tachyk_process_open_fds {}", self_m.open_fds);

        out.push_str(&tachyk_net::io_uring_net::render_prometheus_metrics());

        let proxy_m = tachyk_net::proxy_forward_metrics();
        out.push_str("# HELP tachyk_proxy_forward_bytes_total Cumulative L4 proxy forwarded bytes by dataplane mode.\n");
        out.push_str("# TYPE tachyk_proxy_forward_bytes_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_proxy_forward_bytes_total{{mode=\"splice\"}} {}",
            proxy_m.splice_bytes_total
        );
        let _ = writeln!(
            out,
            "tachyk_proxy_forward_bytes_total{{mode=\"userspace\"}} {}",
            proxy_m.userspace_bytes_total
        );
        let (nl_ov_ok, nl_ov_fb) = tachyk_net::netlink_overlay_metrics();
        out.push_str("# HELP tachyk_netlink_overlay_ops_total Cumulative overlay peer/device mutations by execution path.\n");
        out.push_str("# TYPE tachyk_netlink_overlay_ops_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_netlink_overlay_ops_total{{mode=\"netlink\"}} {nl_ov_ok}"
        );
        let _ = writeln!(
            out,
            "tachyk_netlink_overlay_ops_total{{mode=\"fallback\"}} {nl_ov_fb}"
        );
        let sp_m = tachyk_net::service_proxy_metrics();
        out.push_str("# HELP tachyk_service_proxy_commits_total Cumulative service proxy reconciliations by dataplane backend.\n");
        out.push_str("# TYPE tachyk_service_proxy_commits_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_service_proxy_commits_total{{backend=\"ebpf\"}} {}",
            sp_m.ebpf_syncs
        );
        let _ = writeln!(
            out,
            "tachyk_service_proxy_commits_total{{backend=\"netlink_nftables\"}} {}",
            sp_m.netlink_commits
        );
        let _ = writeln!(
            out,
            "tachyk_service_proxy_commits_total{{backend=\"iptables_fallback\"}} {}",
            sp_m.iptables_fallbacks
        );
        let lb_m = tachyk_net::ebpf_lb_global_metrics();
        out.push_str(
            "# HELP tachyk_ebpf_lb_syncs_total Cumulative eBPF Service LB map syncs by mode.\n",
        );
        out.push_str("# TYPE tachyk_ebpf_lb_syncs_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_ebpf_lb_syncs_total{{mode=\"ebpf\"}} {}",
            lb_m.syncs_ebpf
        );
        let _ = writeln!(
            out,
            "tachyk_ebpf_lb_syncs_total{{mode=\"fallback\"}} {}",
            lb_m.syncs_fallback
        );
        out.push_str("# HELP tachyk_ebpf_lb_services_active Active ClusterIP/NodePort entries in the eBPF Service LB table.\n");
        out.push_str("# TYPE tachyk_ebpf_lb_services_active gauge\n");
        let _ = writeln!(
            out,
            "tachyk_ebpf_lb_services_active {}",
            lb_m.services_active
        );
        out.push_str("# HELP tachyk_ebpf_lb_backends_active Active backend endpoints in the eBPF Service LB table.\n");
        out.push_str("# TYPE tachyk_ebpf_lb_backends_active gauge\n");
        let _ = writeln!(
            out,
            "tachyk_ebpf_lb_backends_active {}",
            lb_m.backends_active
        );
        let xdp_m = tachyk_net::xdp_nodeport_global_metrics();
        out.push_str(
            "# HELP tachyk_xdp_nodeport_syncs_total Cumulative XDP NodePort map syncs by attachment mode.
",
        );
        out.push_str(
            "# TYPE tachyk_xdp_nodeport_syncs_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_xdp_nodeport_syncs_total{{mode=\"native\"}} {}",
            xdp_m.syncs_native
        );
        let _ = writeln!(
            out,
            "tachyk_xdp_nodeport_syncs_total{{mode=\"generic\"}} {}",
            xdp_m.syncs_generic
        );
        let _ = writeln!(
            out,
            "tachyk_xdp_nodeport_syncs_total{{mode=\"fallback\"}} {}",
            xdp_m.syncs_fallback
        );
        out.push_str("# HELP tachyk_xdp_nodeport_services_active Active NodePort/ClusterIP entries in the XDP service map.
");
        out.push_str(
            "# TYPE tachyk_xdp_nodeport_services_active gauge
",
        );
        let _ = writeln!(
            out,
            "tachyk_xdp_nodeport_services_active {}",
            xdp_m.services_active
        );
        out.push_str("# HELP tachyk_xdp_nodeport_backends_active Active healthy backend endpoints in the XDP backend map.
");
        out.push_str(
            "# TYPE tachyk_xdp_nodeport_backends_active gauge
",
        );
        let _ = writeln!(
            out,
            "tachyk_xdp_nodeport_backends_active {}",
            xdp_m.backends_active
        );
        out.push_str("# HELP tachyk_xdp_nodeport_packets_total Cumulative packets processed by the XDP NodePort fast path.
");
        out.push_str(
            "# TYPE tachyk_xdp_nodeport_packets_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_xdp_nodeport_packets_total{{action=\"dnat\"}} {}",
            xdp_m.packets_dnat
        );
        let _ = writeln!(
            out,
            "tachyk_xdp_nodeport_packets_total{{action=\"pass\"}} {}",
            xdp_m.packets_pass
        );
        let _ = writeln!(
            out,
            "tachyk_xdp_nodeport_packets_total{{action=\"rev_nat\"}} {}",
            xdp_m.rev_nat_packets
        );
        out.push_str("# HELP tachyk_xdp_nodeport_bytes_dnat_total Cumulative bytes DNATed by the XDP NodePort fast path.
");
        out.push_str(
            "# TYPE tachyk_xdp_nodeport_bytes_dnat_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_xdp_nodeport_bytes_dnat_total {}",
            xdp_m.bytes_dnat
        );
        let pol_m = tachyk_net::ebpf_policy_global_metrics();
        out.push_str("# HELP tachyk_ebpf_policy_packets_total Cumulative eBPF NetworkPolicy packet verdicts by direction and action.\n");
        out.push_str("# TYPE tachyk_ebpf_policy_packets_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_ebpf_policy_packets_total{{direction=\"ingress\",verdict=\"allow\"}} {}",
            pol_m.ingress_allow
        );
        let _ = writeln!(
            out,
            "tachyk_ebpf_policy_packets_total{{direction=\"ingress\",verdict=\"deny\"}} {}",
            pol_m.ingress_deny
        );
        let _ = writeln!(
            out,
            "tachyk_ebpf_policy_packets_total{{direction=\"egress\",verdict=\"allow\"}} {}",
            pol_m.egress_allow
        );
        let _ = writeln!(
            out,
            "tachyk_ebpf_policy_packets_total{{direction=\"egress\",verdict=\"deny\"}} {}",
            pol_m.egress_deny
        );
        out.push_str("# HELP tachyk_ebpf_policy_syncs_total Cumulative eBPF NetworkPolicy map compilations by hook.\n");
        out.push_str("# TYPE tachyk_ebpf_policy_syncs_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_ebpf_policy_syncs_total{{hook=\"tcx\"}} {}",
            pol_m.syncs_tcx
        );
        let _ = writeln!(
            out,
            "tachyk_ebpf_policy_syncs_total{{hook=\"tc\"}} {}",
            pol_m.syncs_tc
        );
        let _ = writeln!(
            out,
            "tachyk_ebpf_policy_syncs_total{{hook=\"cgroup_skb\"}} {}",
            pol_m.syncs_cgroup_skb
        );
        let _ = writeln!(
            out,
            "tachyk_ebpf_policy_syncs_total{{hook=\"fallback\"}} {}",
            pol_m.syncs_fallback
        );
        out.push_str("# HELP tachyk_ebpf_policy_rules_active Active compiled rules in the eBPF NetworkPolicy map.\n");
        out.push_str("# TYPE tachyk_ebpf_policy_rules_active gauge\n");
        let _ = writeln!(
            out,
            "tachyk_ebpf_policy_rules_active {}",
            pol_m.rules_active
        );
        let (sockmap_redirs, sockmap_fallbacks) = tachyk_net::sockmap_global_metrics();
        out.push_str("# HELP tachyk_sockmap_redirects_total Cumulative eBPF sockmap redirected packet estimates.\n");
        out.push_str("# TYPE tachyk_sockmap_redirects_total counter\n");
        let _ = writeln!(out, "tachyk_sockmap_redirects_total {sockmap_redirs}");
        out.push_str(
            "# HELP tachyk_sockmap_fallback_total Cumulative sockmap fallback packet estimates.\n",
        );
        out.push_str("# TYPE tachyk_sockmap_fallback_total counter\n");
        let _ = writeln!(out, "tachyk_sockmap_fallback_total {sockmap_fallbacks}");
        if let Some(mesh) = wg_mesh {
            out.push_str(&mesh.render_prometheus(store));
        } else {
            out.push_str(
                &tachyk_net::wg_mesh::WgMeshMetrics::default().render_prometheus(false, 0),
            );
        }
        out.push_str(&spiffe_ca.render_prometheus_metrics());
        out.push_str(&store.render_rollback_prometheus_metrics());
        out.push_str("# HELP tachyk_service_dataplane_info Active service dataplane mode (value is always 1).\n");
        out.push_str("# TYPE tachyk_service_dataplane_info gauge\n");
        let _ = writeln!(
            out,
            "tachyk_service_dataplane_info{{mode=\"{}\"}} 1",
            probes.service_dataplane
        );
        storage.refresh_metrics(store);
        storage.metrics().render_prometheus(&mut out);
        let (idmap_ok, idmap_chown) = tachyk_agent::idmap::volume_idmap_metrics();
        out.push_str("# HELP tachyk_volume_idmap_total Cumulative volume fsGroup ownership operations by method.\n");
        out.push_str("# TYPE tachyk_volume_idmap_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_volume_idmap_total{{result=\"idmap\"}} {idmap_ok}"
        );
        let _ = writeln!(
            out,
            "tachyk_volume_idmap_total{{result=\"chown\"}} {idmap_chown}"
        );
        let (ll_ok, ll_fb) = tachyk_agent::metrics::landlock_workload_enforcement_totals();
        out.push_str("# HELP tachyk_landlock_enforcements_total Cumulative per-workload Landlock LSM confinement operations by outcome.\n");
        out.push_str("# TYPE tachyk_landlock_enforcements_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_landlock_enforcements_total{{result=\"enforced\"}} {ll_ok}"
        );
        let _ = writeln!(
            out,
            "tachyk_landlock_enforcements_total{{result=\"fallback\"}} {ll_fb}"
        );
        let (cg_ok, cg_fb) = tachyk_agent::cgroup::cgroup_enforcement_totals();
        out.push_str("# HELP tachyk_cgroup_enforcements_total Cumulative cgroup v2 resource limit enforcement operations by outcome.\n");
        out.push_str("# TYPE tachyk_cgroup_enforcements_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_cgroup_enforcements_total{{result=\"enforced\"}} {cg_ok}"
        );
        let _ = writeln!(
            out,
            "tachyk_cgroup_enforcements_total{{result=\"fallback\"}} {cg_fb}"
        );
        out.push_str(&tachyk_net::gateway_proxy::render_global_prometheus());
        let cni_m = tachyk_net::cni_operation_metrics();
        out.push_str("# HELP tachyk_cni_operations_total Cumulative CNI pod networking operations by mode, command, and outcome.\n");
        out.push_str("# TYPE tachyk_cni_operations_total counter\n");
        for (mode, command, result, count) in cni_m.series() {
            let _ = writeln!(
                out,
                "tachyk_cni_operations_total{{mode=\"{mode}\",command=\"{command}\",result=\"{result}\"}} {count}"
            );
        }
        let (gpu_total, gpu_allocated) = Self::compute_cluster_gpu_metrics(store);
        out.push_str("# HELP tachyk_gpu_devices_total Total allocatable GPU device slots advertised across Ready cluster nodes.\n");
        out.push_str("# TYPE tachyk_gpu_devices_total gauge\n");
        let _ = writeln!(out, "tachyk_gpu_devices_total {gpu_total}");
        out.push_str("# HELP tachyk_gpu_devices_allocated Currently allocated GPU device slots across active scheduled and running Pods.\n");
        out.push_str("# TYPE tachyk_gpu_devices_allocated gauge\n");
        let _ = writeln!(out, "tachyk_gpu_devices_allocated {gpu_allocated}");
        let dns_m = tachyk_net::dns_metrics();
        out.push_str("# HELP tachyk_dns_queries_total Cumulative DNS queries processed by the in-memory cluster DNS server.\n");
        out.push_str("# TYPE tachyk_dns_queries_total counter\n");
        let _ = writeln!(out, "tachyk_dns_queries_total {}", dns_m.queries_total);
        out.push_str("# HELP tachyk_dns_cache_hits_total Cumulative upstream DNS cache hits.\n");
        out.push_str("# TYPE tachyk_dns_cache_hits_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_dns_cache_hits_total {}",
            dns_m.cache_hits_total
        );
        out.push_str(
            "# HELP tachyk_dns_cache_misses_total Cumulative upstream DNS cache misses.\n",
        );
        out.push_str("# TYPE tachyk_dns_cache_misses_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_dns_cache_misses_total {}",
            dns_m.cache_misses_total
        );
        out.push_str("# HELP tachyk_dns_upstream_errors_total Cumulative upstream DNS forwarding errors, timeouts, and SERVFAIL/REFUSED responses.\n");
        out.push_str("# TYPE tachyk_dns_upstream_errors_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_dns_upstream_errors_total {}",
            dns_m.upstream_errors_total
        );
        out.push_str("# HELP tachyk_dns_truncated_total Cumulative UDP DNS responses truncated with TC=1 for TCP fallback.\n");
        out.push_str("# TYPE tachyk_dns_truncated_total counter\n");
        let _ = writeln!(out, "tachyk_dns_truncated_total {}", dns_m.truncated_total);
        out.push_str(&tachyk_agent::registry_mirror::render_prometheus_metrics(
            tachyk_agent::registry_mirror::registry_mirror_metrics(),
        ));
        out.push_str(&tachyk_store::backup::render_prometheus_metrics(
            tachyk_store::backup::backup_metrics_snapshot(),
        ));
        out.push_str(&tachyk_store::dr::render_prometheus_metrics(
            tachyk_store::dr::dr_metrics_snapshot(),
        ));
        if let Some(audit) = audit_stream {
            out.push_str(&audit.metrics().render_prometheus());
        } else {
            out.push_str(&crate::audit_stream::render_empty_prometheus_metrics());
        }
        out.push_str(&crate::node_remediation::render_prometheus_metrics());
        out.push_str(&tachyk_security::render_ktls_prometheus_metrics());
        out
    }
}

#[derive(Debug, Clone, Copy)]
struct ServeKernelProbeCache {
    io_uring: bool,
    splice: bool,
    sockmap: bool,
    landlock_abi: u32,
    seccomp: bool,
    tcp_fastopen: bool,
    psi: bool,
    cgroups_v2: bool,
    rtnetlink: bool,
    nftables: bool,
    idmap: bool,
    service_dataplane: &'static str,
}

static SERVE_KERNEL_PROBES: std::sync::OnceLock<ServeKernelProbeCache> = std::sync::OnceLock::new();

fn cached_serve_kernel_probes(wal_backend_name: &str) -> ServeKernelProbeCache {
    *SERVE_KERNEL_PROBES.get_or_init(|| {
        let net = tachyk_net::NetCapabilities::probe();
        let rt = tachyk_agent::runtime::RuntimeCapabilities::probe();
        let io_uring = wal_backend_name.starts_with("io_uring");
        ServeKernelProbeCache {
            io_uring,
            splice: net.splice_available,
            sockmap: net.cap_bpf && net.cap_net_admin && net.bpf_syscall_ok,
            landlock_abi: tachyk_agent::metrics::probe_landlock_abi_version(),
            seccomp: tachyk_agent::metrics::probe_seccomp_available(),
            tcp_fastopen: tachyk_agent::metrics::probe_tcp_fastopen_available(),
            psi: tachyk_agent::metrics::probe_psi_available(),
            cgroups_v2: rt.cgroups_v2_mounted,
            rtnetlink: net.rtnetlink_available,
            nftables: net.nftables_netlink_available,
            idmap: tachyk_agent::idmap::probe_idmapped_mounts_available(),
            service_dataplane: net.service_dataplane,
        }
    })
}

struct ShimState {
    store: Arc<Store>,
    listen_port: u16,
    watch_hub: Arc<WatchHub>,
    crds: Arc<CrdRegistry>,
    admission: Arc<AdmissionRegistry>,
    net_allocator: ServiceNetworkAllocator,
    token_signer: Arc<TokenSigner>,
    spiffe_ca: Arc<tachyk_security::SpiffeCa>,
    default_rbac: Arc<RbacEngine>,
    taint_manager: Arc<NoExecuteTaintManager>,
    storage: Arc<LocalStorageController>,
    metrics: ShimMetrics,
    config: HttpShimConfig,
}

pub(crate) enum ShimBody {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
}

impl hyper::body::Body for ShimBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Full(opt) => Poll::Ready(opt.take().map(|b| Ok(Frame::data(b)))),
            Self::Stream(rx) => match rx.poll_recv(cx) {
                Poll::Ready(Some(first)) => {
                    const COALESCE_TARGET_BYTES: usize = 16 * 1024;
                    if first.len() >= COALESCE_TARGET_BYTES {
                        return Poll::Ready(Some(Ok(Frame::data(first))));
                    }
                    match rx.try_recv() {
                        Ok(second) => {
                            let mut buf = Vec::with_capacity(
                                (first.len() + second.len() * 4)
                                    .min(COALESCE_TARGET_BYTES + second.len()),
                            );
                            buf.extend_from_slice(&first);
                            buf.extend_from_slice(&second);
                            while buf.len() < COALESCE_TARGET_BYTES {
                                match rx.try_recv() {
                                    Ok(next) => buf.extend_from_slice(&next),
                                    Err(_) => break,
                                }
                            }
                            Poll::Ready(Some(Ok(Frame::data(Bytes::from(buf)))))
                        }
                        Err(_) => Poll::Ready(Some(Ok(Frame::data(first)))),
                    }
                }
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Full(opt) => opt.is_none(),
            Self::Stream(_) => false,
        }
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        match self {
            Self::Full(Some(b)) => hyper::body::SizeHint::with_exact(b.len() as u64),
            Self::Full(None) => hyper::body::SizeHint::with_exact(0),
            Self::Stream(_) => hyper::body::SizeHint::default(),
        }
    }
}

/// Starts the Kubernetes HTTP/1.1 + HTTP/2 JSON compatibility shim backed directly by `tachyk_store::Store`.
pub async fn serve_k8s_http_shim<F>(
    bind_addr: SocketAddr,
    store: Arc<Store>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    serve_k8s_http_shim_with_config(bind_addr, store, HttpShimConfig::default(), shutdown).await
}

pub async fn serve_k8s_http_shim_with_config<F>(
    bind_addr: SocketAddr,
    store: Arc<Store>,
    config: HttpShimConfig,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let listener = TcpListener::bind(bind_addr).await?;
    serve_k8s_http_on_listener_with_config(listener, store, config, shutdown).await
}

pub async fn serve_k8s_http_on_listener<F>(
    listener: TcpListener,
    store: Arc<Store>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    serve_k8s_http_on_listener_with_config(listener, store, HttpShimConfig::default(), shutdown)
        .await
}

pub async fn serve_k8s_http_on_listener_with_config<F>(
    listener: TcpListener,
    store: Arc<Store>,
    config: HttpShimConfig,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()>,
{
    let crds = CrdRegistry::new();
    crds.load_from_store(&store);
    let admission = AdmissionRegistry::new();
    admission.load_from_store(&store);
    bootstrap_cluster_resources(&store);
    let storage = LocalStorageController::new(config.local_storage.clone());
    storage.bootstrap(&store);
    let local_addr = listener.local_addr().ok();
    let listen_port = local_addr.map(|a| a.port()).unwrap_or(6443);
    let issuer_host = match local_addr.map(|a| a.ip()) {
        Some(ip) if !ip.is_unspecified() => ip.to_string(),
        _ => crate::bootstrap::detect_local_node_ip(),
    };
    let issuer = if issuer_host.contains(':') {
        format!("https://[{issuer_host}]:{listen_port}")
    } else {
        format!("https://{issuer_host}:{listen_port}")
    };
    let spiffe_ca = config.spiffe_ca.clone().unwrap_or_else(|| {
        Arc::new(
            tachyk_security::SpiffeCa::new(
                tachyk_security::DEFAULT_SPIFFE_TRUST_DOMAIN,
                Duration::from_secs(tachyk_security::DEFAULT_SPIFFE_SVID_TTL_SECS),
            )
            .expect("initialize default SPIFFE CA"),
        )
    });
    let token_signer = Arc::new(
        TokenSigner::new_with_issuer(issuer)
            .with_spiffe(Arc::clone(&spiffe_ca), config.enable_pod_mtls),
    );
    let node_proj_stop =
        spawn_native_node_projector(Arc::clone(&store), Arc::clone(&token_signer), listen_port);
    let pod_proj_stop = spawn_native_pod_status_projector(
        Arc::clone(&store),
        Arc::clone(&config.endpoint_registry),
        Arc::clone(&token_signer),
        listen_port,
    );
    let taint_manager = NoExecuteTaintManager::new();
    let (cron_stop_tx, mut cron_stop_rx) = oneshot::channel::<()>();
    {
        let cron_store = Arc::clone(&store);
        let cron_reg = Arc::clone(&config.endpoint_registry);
        let cron_signer = Arc::clone(&token_signer);
        let cron_taint_mgr = Arc::clone(&taint_manager);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            interval.tick().await;
            let mut ticks: u64 = 0;
            loop {
                tokio::select! {
                    biased;
                    _ = &mut cron_stop_rx => break,
                    _ = interval.tick() => {
                        ticks = ticks.wrapping_add(1);
                        let ts = rfc3339_now();
                        reconcile_no_execute_taints(
                            &cron_store,
                            &cron_taint_mgr,
                            std::time::Instant::now(),
                            &ts,
                        );
                        if ticks.is_multiple_of(2)
                            && crate::controllers::reconcile_failed_statefulset_pods(
                                &cron_store,
                                &cron_reg,
                                &ts,
                            )
                        {
                            schedule_pending_pods(&cron_store, &cron_signer, listen_port);
                        }
                        if ticks.is_multiple_of(2) {
                            crate::controllers::cleanup_pods_in_deleted_namespaces(
                                &cron_store,
                                &cron_reg,
                                &ts,
                            );
                        }
                        if ticks.is_multiple_of(10) {
                            tick_cronjobs(&cron_store, &cron_reg, &ts);
                            schedule_pending_pods(&cron_store, &cron_signer, listen_port);
                        }
                    }
                }
            }
        });
    }
    let metrics_stop = crate::metrics_api::spawn_metrics_sampler(
        Arc::clone(&store),
        Arc::clone(&config.metrics_registry),
        config.metrics_sample_interval,
    );
    let hpa_stop = spawn_hpa_controller(
        Arc::clone(&store),
        Arc::clone(&config.endpoint_registry),
        Arc::clone(&config.metrics_registry),
        Arc::clone(&config.hpa_state),
        config.hpa_sync_interval,
    );
    let remediation_stop = crate::node_remediation::spawn_node_remediation_controller(
        Arc::clone(&store),
        config.node_remediation.clone(),
    );
    let watch_hub = WatchHub::new();
    let pump_stop = watch_hub.spawn_pump(Arc::clone(&store), Arc::clone(&crds));
    let ktls_mode = config.ktls_mode;
    let explicit_tls_acceptor = config.tls_config.as_ref().map(|cfg| {
        let mut srv_cfg = (**cfg).clone();
        if srv_cfg.alpn_protocols.is_empty() {
            srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        let prepared =
            tachyk_security::prepare_server_config_for_ktls(&Arc::new(srv_cfg), ktls_mode);
        TlsAcceptor::from(prepared)
    });
    let auto_tls_acceptor = TlsAcceptor::from(tachyk_security::prepare_server_config_for_ktls(
        &crate::bootstrap::cluster_tls_server_config(),
        ktls_mode,
    ));
    let net_allocator = ServiceNetworkAllocator::new(&config.service_cidr);
    net_allocator.seed_from_store(&store);
    config
        .endpoint_registry
        .set_multi_tenancy_isolation(config.multi_tenancy_isolation);
    bootstrap_net_registry(&store, &config.endpoint_registry);
    let state = Arc::new(ShimState {
        store,
        listen_port,
        watch_hub,
        crds,
        admission,
        net_allocator,
        token_signer,
        spiffe_ca,
        default_rbac: RbacEngine::with_default_roles(),
        taint_manager,
        storage,
        metrics: ShimMetrics::default(),
        config,
    });

    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            res = listener.accept() => {
                if let Ok((stream, peer_addr)) = res {
                    let _ = stream.set_nodelay(true);
                    let peer_ip: Option<Arc<str>> = Some(Arc::<str>::from(peer_addr.ip().to_string()));
                    let st = Arc::clone(&state);
                    let explicit_acc = explicit_tls_acceptor.clone();
                    let auto_acc = auto_tls_acceptor.clone();
                    let uring_net = st.config.io_uring_net.clone();
                    tokio::spawn(async move {
                        let mut builder = AutoConnBuilder::new(TokioExecutor::new());
                        builder
                            .http2()
                            .adaptive_window(true)
                            .initial_stream_window_size(1024 * 1024)
                            .initial_connection_window_size(4 * 1024 * 1024)
                            .max_concurrent_streams(1024)
                            .max_frame_size(64 * 1024);
                        if let Some(acc) = explicit_acc {
                            if uring_net.is_none() || ktls_mode.uses_direct_kernel_socket() {
                                if let Ok(accepted) = tachyk_security::accept_maybe_ktls(
                                    &acc,
                                    stream,
                                    ktls_mode,
                                    tachyk_security::KtlsComponent::K8sApi,
                                ).await {
                                    let peer_subject: Option<Arc<str>> = accepted.peer_cn.map(Arc::<str>::from);
                                    let peer_ip = peer_ip.clone();
                                    let svc = service_fn(move |req: Request<Incoming>| {
                                        let st = Arc::clone(&st);
                                        let peer = peer_subject.clone();
                                        let ip = peer_ip.clone();
                                        async move { Ok::<_, Infallible>(handle_request(req, st, peer, ip).await) }
                                    });
                                    let _ = builder
                                        .serve_connection_with_upgrades(TokioIo::new(accepted.stream), svc)
                                        .await;
                                }
                            } else {
                                if let Ok(tls_stream) = acc.accept(tachyk_net::io_uring_net::wrap_optional_tcp_stream(uring_net.as_deref(), stream)).await {
                                    let peer_subject: Option<Arc<str>> = tls_stream
                                        .get_ref()
                                        .1
                                        .peer_certificates()
                                        .and_then(|certs| certs.first())
                                        .and_then(|der| tachyk_security::extract_cn_from_der(der.as_ref()))
                                        .map(Arc::<str>::from);
                                    let peer_ip = peer_ip.clone();
                                    let svc = service_fn(move |req: Request<Incoming>| {
                                        let st = Arc::clone(&st);
                                        let peer = peer_subject.clone();
                                        let ip = peer_ip.clone();
                                        async move { Ok::<_, Infallible>(handle_request(req, st, peer, ip).await) }
                                    });
                                    let _ = builder
                                        .serve_connection_with_upgrades(TokioIo::new(tls_stream), svc)
                                        .await;
                                }
                            }
                        } else {
                            // Peek the first byte: 0x16 indicates a TLS Handshake record (ClientHello).
                            let mut peek_buf = [0u8; 1];
                            let is_tls = matches!(
                                stream.peek(&mut peek_buf).await,
                                Ok(1) if peek_buf[0] == 0x16
                            );
                            if is_tls {
                                if uring_net.is_none() || ktls_mode.uses_direct_kernel_socket() {
                                    if let Ok(accepted) = tachyk_security::accept_maybe_ktls(
                                        &auto_acc,
                                        stream,
                                        ktls_mode,
                                        tachyk_security::KtlsComponent::K8sApi,
                                    ).await {
                                        let peer_ip = peer_ip.clone();
                                        let svc = service_fn(move |req: Request<Incoming>| {
                                            let st = Arc::clone(&st);
                                            let ip = peer_ip.clone();
                                            async move { Ok::<_, Infallible>(handle_request(req, st, None, ip).await) }
                                        });
                                        let _ = builder
                                            .serve_connection_with_upgrades(TokioIo::new(accepted.stream), svc)
                                            .await;
                                    }
                                } else {
                                    if let Ok(tls_stream) = auto_acc.accept(tachyk_net::io_uring_net::wrap_optional_tcp_stream(uring_net.as_deref(), stream)).await {
                                        let peer_ip = peer_ip.clone();
                                        let svc = service_fn(move |req: Request<Incoming>| {
                                            let st = Arc::clone(&st);
                                            let ip = peer_ip.clone();
                                            async move { Ok::<_, Infallible>(handle_request(req, st, None, ip).await) }
                                        });
                                        let _ = builder
                                            .serve_connection_with_upgrades(TokioIo::new(tls_stream), svc)
                                            .await;
                                    }
                                }
                            } else {
                                let peer_ip = peer_ip.clone();
                                let svc = service_fn(move |req: Request<Incoming>| {
                                    let st = Arc::clone(&st);
                                    let ip = peer_ip.clone();
                                    async move {
                                        Ok::<_, Infallible>(handle_request(req, st, None, ip).await)
                                    }
                                });
                                let _ = builder
                                    .serve_connection_with_upgrades(TokioIo::new(tachyk_net::io_uring_net::wrap_optional_tcp_stream(
                                                uring_net.as_deref(),
                                                stream,
                                            )), svc)
                                    .await;
                            }
                        }
                    });
                }
            }
        }
    }
    let _ = remediation_stop.send(());
    let _ = hpa_stop.send(());
    let _ = metrics_stop.send(());
    let _ = cron_stop_tx.send(());
    let _ = pump_stop.send(());
    let _ = node_proj_stop.send(());
    let _ = pod_proj_stop.send(());
    Ok(())
}

#[inline]
fn trim_ascii_bytes(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &b[start..end]
}

#[inline]
fn is_json_object(b: &[u8]) -> bool {
    let t = trim_ascii_bytes(b);
    t.starts_with(b"{") && t.ends_with(b"}")
}

fn build_response(
    status: StatusCode,
    content_type: &'static str,
    body: ShimBody,
    version: Version,
    keep_alive: bool,
) -> Response<ShimBody> {
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", content_type);
    if version == Version::HTTP_11 {
        let conn = if keep_alive { "keep-alive" } else { "close" };
        builder = builder.header("connection", HeaderValue::from_static(conn));
    }
    builder.body(body).unwrap()
}

fn json_bytes_response(
    status: StatusCode,
    payload: Bytes,
    version: Version,
    keep_alive: bool,
) -> Response<ShimBody> {
    build_response(
        status,
        "application/json",
        ShimBody::Full(Some(payload)),
        version,
        keep_alive,
    )
}

pub(crate) fn json_value_response(
    status: StatusCode,
    body: &Value,
    version: Version,
    keep_alive: bool,
) -> Response<ShimBody> {
    let payload = Bytes::from(serde_json::to_vec(body).unwrap_or_default());
    json_bytes_response(status, payload, version, keep_alive)
}

fn json_value_response_with_content_type(
    status: StatusCode,
    content_type: &'static str,
    body: &Value,
    version: Version,
    keep_alive: bool,
) -> Response<ShimBody> {
    let payload = Bytes::from(serde_json::to_vec(body).unwrap_or_default());
    build_response(
        status,
        content_type,
        ShimBody::Full(Some(payload)),
        version,
        keep_alive,
    )
}

fn text_response(
    status: StatusCode,
    content_type: &'static str,
    body: String,
    version: Version,
    keep_alive: bool,
) -> Response<ShimBody> {
    build_response(
        status,
        content_type,
        ShimBody::Full(Some(Bytes::from(body))),
        version,
        keep_alive,
    )
}

fn wants_keep_alive(req: &Request<Incoming>) -> bool {
    let is_http_10 = req.version() == Version::HTTP_10;
    let mut keep_alive = !is_http_10;
    if let Some(val) = req
        .headers()
        .get("connection")
        .and_then(|v| v.to_str().ok())
    {
        let lower = val.to_ascii_lowercase();
        if lower.contains("close") {
            keep_alive = false;
        } else if lower.contains("keep-alive") {
            keep_alive = true;
        }
    }
    keep_alive
}

#[derive(Debug, Clone)]
struct AuthenticatedIdentity {
    subject: String,
    groups: Vec<String>,
    /// Kubernetes user UID when the credential carries one (bound service account tokens).
    uid: String,
    /// Kubernetes user extra info carried by the credential.
    extra: BTreeMap<String, Vec<String>>,
}

/// Extracts the service account UID and bound-object extra info from verified JWT claims,
/// matching the fields reported by TokenReview.
fn jwt_user_uid_and_extra(claims: &Value) -> (String, BTreeMap<String, Vec<String>>) {
    let k8s = claims.get("kubernetes.io");
    let uid = k8s
        .and_then(|k| k.get("serviceaccount"))
        .and_then(|sa| sa.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut extra: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if let Some(jti) = claims.get("jti").and_then(Value::as_str)
        && !jti.is_empty()
    {
        extra.insert(
            "authentication.kubernetes.io/credential-id".to_string(),
            vec![format!("JTI={jti}")],
        );
    }
    for (obj, name_key, uid_key) in [
        (
            "pod",
            "authentication.kubernetes.io/pod-name",
            "authentication.kubernetes.io/pod-uid",
        ),
        (
            "node",
            "authentication.kubernetes.io/node-name",
            "authentication.kubernetes.io/node-uid",
        ),
    ] {
        if let Some(o) = k8s.and_then(|k| k.get(obj)) {
            if let Some(n) = o.get("name").and_then(Value::as_str)
                && !n.is_empty()
            {
                extra.insert(name_key.to_string(), vec![n.to_string()]);
            }
            if let Some(u) = o.get("uid").and_then(Value::as_str)
                && !u.is_empty()
            {
                extra.insert(uid_key.to_string(), vec![u.to_string()]);
            }
        }
    }
    (uid, extra)
}

async fn authenticate_request(
    req: &Request<Incoming>,
    auth: &HttpAuthConfig,
    token_signer: &TokenSigner,
    peer_subject: Option<&str>,
) -> Option<AuthenticatedIdentity> {
    if let Some(raw_auth) = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
    {
        let token = raw_auth
            .strip_prefix("Bearer ")
            .or_else(|| raw_auth.strip_prefix("bearer "))
            .map(str::trim)?;
        if let Some(subj) = auth.bearer_tokens.get(token) {
            return Some(AuthenticatedIdentity {
                subject: subj.clone(),
                groups: vec!["system:authenticated".to_string()],
                uid: String::new(),
                extra: BTreeMap::new(),
            });
        }
        if let Ok(claims) = token_signer.verify_jwt(token)
            && let Some(sub) = claims
                .get("sub")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        {
            let mut groups = vec!["system:authenticated".to_string()];
            if let Some(rest) = sub.strip_prefix("system:serviceaccount:")
                && let Some((sa_ns, _)) = rest.split_once(':')
            {
                groups.push("system:serviceaccounts".to_string());
                groups.push(format!("system:serviceaccounts:{sa_ns}"));
            }
            let (uid, extra) = jwt_user_uid_and_extra(&claims);
            return Some(AuthenticatedIdentity {
                subject: sub.to_string(),
                groups,
                uid,
                extra,
            });
        }
        if let Some(oidc) = auth.oidc.as_ref()
            && let Ok(id) = oidc.verify_token(token).await
        {
            let mut groups = id.groups;
            if !groups.iter().any(|g| g == "system:authenticated") {
                groups.push("system:authenticated".to_string());
            }
            return Some(AuthenticatedIdentity {
                subject: id.username,
                groups,
                uid: String::new(),
                extra: BTreeMap::new(),
            });
        }
        return None;
    }
    if let Some(cn) = peer_subject
        && !cn.is_empty()
    {
        return Some(AuthenticatedIdentity {
            subject: cn.to_string(),
            groups: vec!["system:authenticated".to_string()],
            uid: String::new(),
            extra: BTreeMap::new(),
        });
    }
    if auth.trust_remote_user
        && let Some(user) = req
            .headers()
            .get("x-remote-user")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
        && !user.is_empty()
    {
        let mut groups: Vec<String> = req
            .headers()
            .get_all("x-remote-group")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !groups.iter().any(|g| g == "system:authenticated") {
            groups.push("system:authenticated".to_string());
        }
        return Some(AuthenticatedIdentity {
            subject: user.to_string(),
            groups,
            uid: String::new(),
            extra: BTreeMap::new(),
        });
    }
    None
}

fn map_http_verb(method: &Method, has_name: bool, is_watch: bool) -> Option<Verb> {
    if method == Method::GET && is_watch {
        return Some(Verb::Watch);
    }
    match *method {
        Method::GET => Some(if has_name { Verb::Get } else { Verb::List }),
        Method::POST | Method::PUT | Method::PATCH => Some(Verb::Put),
        Method::DELETE => Some(Verb::Delete),
        _ => None,
    }
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<ShimState>,
    peer_subject: Option<Arc<str>>,
    peer_ip: Option<Arc<str>>,
) -> Response<ShimBody> {
    let start = Instant::now();
    let method = req.method().clone();
    let path = normalize_request_path(req.uri().path()).to_string();
    let resource = classify_resource_label(&path);

    // authenticate_request is async because OIDC verification may fetch JWKS.
    // Resolve the audit identity before the synchronous audit-context closure.
    let audit_identity = if state.config.audit_stream.is_some() {
        if let Some(auth) = state.config.auth.as_ref() {
            authenticate_request(&req, auth, &state.token_signer, peer_subject.as_deref()).await
        } else {
            None
        }
    } else {
        None
    };

    let audit_ctx = state.config.audit_stream.as_ref().and_then(|dispatcher| {
        let query_str = req.uri().query().unwrap_or("");
        let is_watch = query_str.contains("watch=true") || query_str.contains("watch=1");
        let parsed = parse_resource_route(&path);
        let (object_ref, has_name, subresource) = match parsed {
            Some(r) => {
                let (api_group, api_version) = split_group_version(&r.group);
                let obj = crate::audit_stream::AuditObjectReference {
                    resource: r.plural.to_string(),
                    namespace: r.namespace.map(str::to_string),
                    name: r.name.map(str::to_string),
                    api_group,
                    api_version,
                    subresource: r.subresource.map(str::to_string),
                };
                (Some(obj), r.name.is_some(), r.subresource)
            }
            None => (None, false, None),
        };
        let verb =
            crate::audit_stream::map_k8s_audit_verb(&method, has_name, is_watch, subresource);
        let (username, groups) = if state.config.auth.is_some() {
            match audit_identity.as_ref() {
                Some(identity) => (identity.subject.clone(), identity.groups.clone()),
                None => (
                    "system:anonymous".to_string(),
                    vec!["system:unauthenticated".to_string()],
                ),
            }
        } else {
            let username = peer_subject
                .as_deref()
                .unwrap_or("system:anonymous")
                .to_string();
            let groups = if username == "system:anonymous" {
                vec!["system:unauthenticated".to_string()]
            } else {
                vec!["system:authenticated".to_string()]
            };
            (username, groups)
        };
        let level =
            dispatcher
                .policy()
                .evaluate(verb, object_ref.as_ref(), &username, &groups, &path);
        if level == crate::audit_stream::AuditLevel::None {
            return None;
        }
        let raw_uri = req
            .uri()
            .path_and_query()
            .map_or(path.as_str(), |pq| pq.as_str());
        let request_uri = crate::audit_stream::redact_uri(raw_uri);
        let user_agent = req
            .headers()
            .get(hyper::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let received_ts = crate::audit_stream::rfc3339_micros_now();
        Some((
            Arc::clone(dispatcher),
            level,
            verb,
            username,
            groups,
            request_uri,
            user_agent,
            object_ref,
            received_ts,
        ))
    });

    let mut captured_req_body: Option<Bytes> = None;
    let capture_slot = if audit_ctx
        .as_ref()
        .is_some_and(|(_, lvl, ..)| *lvl >= crate::audit_stream::AuditLevel::Request)
    {
        Some(&mut captured_req_body)
    } else {
        None
    };

    let resp = dispatch_request(req, Arc::clone(&state), peer_subject, capture_slot).await;
    state
        .metrics
        .record(&method, resource, resp.status(), start.elapsed());

    if let Some((
        dispatcher,
        level,
        verb,
        username,
        groups,
        request_uri,
        user_agent,
        object_ref,
        request_received_timestamp,
    )) = audit_ctx
    {
        let resource_hint = object_ref.as_ref().map(|r| r.resource.as_str());
        let request_object = if level >= crate::audit_stream::AuditLevel::Request {
            captured_req_body
                .as_deref()
                .and_then(|b| serde_json::from_slice::<Value>(b).ok())
                .map(|v| crate::audit_stream::redact_k8s_object(v, resource_hint))
        } else {
            None
        };
        let response_object = if level == crate::audit_stream::AuditLevel::RequestResponse {
            if let ShimBody::Full(Some(bytes)) = resp.body() {
                serde_json::from_slice::<Value>(bytes)
                    .ok()
                    .map(|v| crate::audit_stream::redact_k8s_object(v, resource_hint))
            } else {
                None
            }
        } else {
            None
        };
        let status_code = resp.status().as_u16();
        let status_str = if status_code < 400 {
            "Success".to_string()
        } else {
            "Failure".to_string()
        };
        let reason = resp.status().canonical_reason().map(str::to_string);
        let source_ips = peer_ip.map(|ip| vec![ip.to_string()]).unwrap_or_default();
        let event = crate::audit_stream::AuditEvent {
            kind: "Event".to_string(),
            api_version: "audit.k8s.io/v1".to_string(),
            level,
            audit_id: crate::audit_stream::next_audit_id(),
            stage: "ResponseComplete".to_string(),
            request_uri,
            verb: verb.to_string(),
            user: crate::audit_stream::AuditUserInfo { username, groups },
            source_ips,
            user_agent,
            object_ref,
            response_status: Some(crate::audit_stream::AuditResponseStatus {
                code: status_code,
                status: status_str,
                reason,
            }),
            request_received_timestamp,
            stage_timestamp: crate::audit_stream::rfc3339_micros_now(),
            request_object,
            response_object,
            annotations: None,
        };
        dispatcher.record(event);
    }

    resp
}

fn normalize_request_path(raw: &str) -> &str {
    if raw.contains("/proxy/") {
        return raw;
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

fn validate_configmap_or_secret(
    plural: &str,
    obj: &Value,
    old_obj: Option<&Value>,
) -> Result<(), String> {
    if plural != "configmaps" && plural != "secrets" {
        return Ok(());
    }
    if plural == "configmaps" {
        let mut seen = std::collections::BTreeSet::new();
        for field in ["data", "binaryData"] {
            if let Some(map) = obj.get(field).and_then(Value::as_object) {
                for key in map.keys() {
                    if key.is_empty() {
                        return Err(format!(
                            "ConfigMap is invalid: {field}: Invalid value: \"\": a valid config key must consist of alphanumeric characters, '-', '_' or '.'"
                        ));
                    }
                    if !key
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    {
                        return Err(format!(
                            "ConfigMap is invalid: {field}[{key}]: Invalid value: \"{key}\": a valid config key must consist of alphanumeric characters, '-', '_' or '.'"
                        ));
                    }
                    if !seen.insert(key.as_str()) {
                        return Err(format!(
                            "ConfigMap is invalid: binaryData[{key}]: Invalid value: \"{key}\": duplicate of key present in data"
                        ));
                    }
                }
            }
        }
    } else if plural == "secrets" {
        for field in ["data", "stringData"] {
            if let Some(map) = obj.get(field).and_then(Value::as_object) {
                for key in map.keys() {
                    if key.is_empty()
                        || !key
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    {
                        return Err(format!(
                            "Secret is invalid: {field}[{key}]: Invalid value: \"{key}\": a valid config key must consist of alphanumeric characters, '-', '_' or '.'"
                        ));
                    }
                }
            }
        }
    }
    if let Some(old) = old_obj
        && old.get("immutable").and_then(Value::as_bool) == Some(true)
    {
        if obj.get("immutable").and_then(Value::as_bool) != Some(true) {
            return Err("immutable: Forbidden: field is immutable when set to true".to_string());
        }
        let fields: &[&str] = if plural == "secrets" {
            &["data", "stringData"]
        } else {
            &["data", "binaryData"]
        };
        for field in fields {
            if obj.get(*field) != old.get(*field) {
                return Err(format!(
                    "{field}: Forbidden: field is immutable when immutable is set"
                ));
            }
        }
    }
    Ok(())
}

fn validate_priority_class_update(obj: &Value, old_obj: Option<&Value>) -> Result<(), String> {
    let Some(old) = old_obj else {
        return Ok(());
    };
    let old_val = old.get("value").and_then(Value::as_i64);
    let new_val = obj.get("value").and_then(Value::as_i64);
    if old_val != new_val {
        return Err(
            "PriorityClass is invalid: value: Forbidden: may not be changed in an update"
                .to_string(),
        );
    }
    let old_pp = old
        .get("preemptionPolicy")
        .and_then(Value::as_str)
        .unwrap_or("PreemptLowerPriority");
    let new_pp = obj
        .get("preemptionPolicy")
        .and_then(Value::as_str)
        .unwrap_or("PreemptLowerPriority");
    if old_pp != new_pp {
        return Err(
            "PriorityClass is invalid: preemptionPolicy: Forbidden: may not be changed in an update"
                .to_string(),
        );
    }
    Ok(())
}

fn is_valid_sysctl_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    if name.starts_with(['.', '/']) || name.ends_with(['.', '/']) {
        return false;
    }
    for seg in name.split(['.', '/']) {
        if seg.is_empty() {
            return false;
        }
        let bytes = seg.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if !(first.is_ascii_lowercase() || first.is_ascii_digit())
            || !(last.is_ascii_lowercase() || last.is_ascii_digit())
        {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
        {
            return false;
        }
    }
    true
}

fn validate_pod_sysctls(pod: &Value) -> Result<(), String> {
    let Some(sysctls) = pod
        .get("spec")
        .and_then(|s| s.get("securityContext"))
        .and_then(|sc| sc.get("sysctls"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };
    let mut errors = Vec::new();
    for (idx, sc) in sysctls.iter().enumerate() {
        let name = sc.get("name").and_then(Value::as_str).unwrap_or("");
        if !is_valid_sysctl_name(name) {
            errors.push(format!(
                "spec.securityContext.sysctls[{idx}].name: Invalid value: \"{name}\": must have at most 253 characters and match regex ^([a-z0-9]([-_a-z0-9]*[a-z0-9])?[./])*[a-z0-9]([-_a-z0-9]*[a-z0-9])?$"
            ));
        }
    }
    if !errors.is_empty() {
        return Err(format!("Pod is invalid: [{}]", errors.join(", ")));
    }
    Ok(())
}

fn validate_pod_certificate_volumes(pod: &Value) -> Result<(), String> {
    let Some(volumes) = pod
        .get("spec")
        .and_then(|s| s.get("volumes"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };
    for (vi, vol) in volumes.iter().enumerate() {
        let Some(sources) = vol
            .get("projected")
            .and_then(|p| p.get("sources"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for (si, src) in sources.iter().enumerate() {
            if let Some(pc) = src.get("podCertificate").and_then(Value::as_object)
                && let Some(max_exp) = pc.get("maxExpirationSeconds").and_then(Value::as_i64)
            {
                if max_exp < 3600 {
                    return Err(format!(
                        "Pod is invalid: spec.volumes[{vi}].projected.sources[{si}].podCertificate.maxExpirationSeconds: Invalid value: {max_exp}: if provided, maxExpirationSeconds must be >= 3600"
                    ));
                }
                if max_exp > 7_862_400 {
                    return Err(format!(
                        "Pod is invalid: spec.volumes[{vi}].projected.sources[{si}].podCertificate.maxExpirationSeconds: Invalid value: {max_exp}: if provided, maxExpirationSeconds must be <= 7862400"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_and_apply_runtime_class(store: &Store, pod: &mut Value) -> Result<(), String> {
    let Some(rc_name) = pod
        .get("spec")
        .and_then(|s| s.get("runtimeClassName"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
    else {
        return Ok(());
    };
    let rc_key = storage_key("node.k8s.io/v1", "runtimeclasses", None, &rc_name);
    let Some(entry) = store.get(rc_key.as_bytes()) else {
        return Err(format!(
            "pod rejected: RuntimeClass \"{rc_name}\" not found"
        ));
    };
    if let Ok(rc_obj) = serde_json::from_slice::<Value>(&entry.value)
        && let Some(pod_fixed) = rc_obj
            .get("overhead")
            .and_then(|o| o.get("podFixed"))
            .and_then(Value::as_object)
        && !pod_fixed.is_empty()
        && let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut)
    {
        spec.entry("overhead".to_string())
            .or_insert_with(|| Value::Object(pod_fixed.clone()));
    }
    Ok(())
}

const SA_TOKEN_MOUNT_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
const SA_AUTO_VOLUME_NAME: &str = "kube-api-access-tachyk";

fn inject_service_account_automount(store: &Store, ns: &str, pod: &mut Value) {
    let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) else {
        return;
    };
    let sa_name = spec
        .get("serviceAccountName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            spec.get("serviceAccount")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("default")
        .to_string();
    spec.entry("serviceAccountName".to_string())
        .or_insert_with(|| Value::String(sa_name.clone()));
    spec.entry("serviceAccount".to_string())
        .or_insert_with(|| Value::String(sa_name.clone()));

    let automount = if let Some(flag) = spec
        .get("automountServiceAccountToken")
        .and_then(Value::as_bool)
    {
        flag
    } else {
        let sa_key = format!("k8s/v1/serviceaccounts/{ns}/{sa_name}");
        store
            .get(sa_key.as_bytes())
            .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
            .and_then(|sa| {
                sa.get("automountServiceAccountToken")
                    .and_then(Value::as_bool)
            })
            .unwrap_or(true)
    };
    if !automount {
        return;
    }

    let already_mounted = ["containers", "initContainers"].iter().any(|field| {
        spec.get(*field)
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|c| {
                    c.get("volumeMounts")
                        .and_then(Value::as_array)
                        .is_some_and(|vms| {
                            vms.iter().any(|vm| {
                                vm.get("mountPath").and_then(Value::as_str)
                                    == Some(SA_TOKEN_MOUNT_PATH)
                            })
                        })
                })
            })
    });
    if already_mounted {
        return;
    }

    let volumes = spec
        .entry("volumes".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(arr) = volumes.as_array_mut()
        && !arr.iter().any(|v| {
            v.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.starts_with("kube-api-access"))
        })
    {
        arr.push(json!({
            "name": SA_AUTO_VOLUME_NAME,
            "projected": {
                "defaultMode": 420,
                "sources": [
                    {
                        "serviceAccountToken": {
                            "expirationSeconds": 3607,
                            "path": "token"
                        }
                    },
                    {
                        "configMap": {
                            "items": [{ "key": "ca.crt", "path": "ca.crt" }],
                            "name": "kube-root-ca.crt"
                        }
                    },
                    {
                        "downwardAPI": {
                            "items": [{
                                "fieldRef": {
                                    "apiVersion": "v1",
                                    "fieldPath": "metadata.namespace"
                                },
                                "path": "namespace"
                            }]
                        }
                    }
                ]
            }
        }));
    }

    for field in ["containers", "initContainers"] {
        if let Some(arr) = spec.get_mut(field).and_then(Value::as_array_mut) {
            for c in arr.iter_mut() {
                let Some(c_obj) = c.as_object_mut() else {
                    continue;
                };
                let mounts = c_obj
                    .entry("volumeMounts".to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(m_arr) = mounts.as_array_mut()
                    && !m_arr.iter().any(|vm| {
                        vm.get("mountPath").and_then(Value::as_str) == Some(SA_TOKEN_MOUNT_PATH)
                    })
                {
                    m_arr.push(json!({
                        "name": SA_AUTO_VOLUME_NAME,
                        "mountPath": SA_TOKEN_MOUNT_PATH,
                        "readOnly": true
                    }));
                }
            }
        }
    }
}

fn classify_resource_label(path: &str) -> &'static str {
    let path = normalize_request_path(path);
    match path {
        "/metrics" => "metrics",
        p if p.starts_with("/tachyk/v1/wg-mesh") => "wg_mesh",
        "/healthz" | "/livez" | "/readyz" => "health",
        "/version"
        | "/api"
        | "/api/v1"
        | "/apis"
        | "/openapi/v2"
        | "/.well-known/openid-configuration"
        | "/.well-known/spiffe-bundle"
        | "/api/v1/spiffe/bundle"
        | "/openid/v1/jwks" => "discovery",
        p if p.starts_with("/apis/") && p.split('/').filter(|s| !s.is_empty()).count() == 3 => {
            "discovery"
        }
        _ => parse_resource_route(path)
            .map(|r| ShimMetrics::resource_label(r.plural))
            .unwrap_or("other"),
    }
}

async fn handle_node_health_and_remediation_request(
    req: Request<Incoming>,
    state: &Arc<ShimState>,
    peer_subject: Option<&str>,
    method: &Method,
    path: &str,
    version: Version,
    keep_alive: bool,
) -> Response<ShimBody> {
    if let Some(auth) = state.config.auth.as_ref() {
        let Some(identity) =
            authenticate_request(&req, auth, &state.token_signer, peer_subject).await
        else {
            let err = k8s_status_error(
                401,
                "Unauthorized",
                "Unauthorized: missing or invalid credentials",
            );
            return json_value_response(StatusCode::UNAUTHORIZED, &err, version, keep_alive);
        };
        if let Some(verb) = map_http_verb(method, path != "/tachyk/v1/node-health", false)
            && !auth.rbac.authorize_identity(
                &identity.subject,
                &identity.groups,
                verb,
                "nodes/",
                None,
            )
        {
            let err = k8s_status_error(
                403,
                "Forbidden",
                &format!(
                    "node-health/remediation is forbidden: User \"{}\" cannot {} resource \"nodes\"",
                    identity.subject,
                    verb.as_str()
                ),
            );
            return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
        }
    }

    if *method == Method::GET && path == "/tachyk/v1/node-health" {
        let reports = crate::node_remediation::list_node_health_reports(&state.store);
        let body = json!({
            "apiVersion": "tachyk.dev/v1",
            "kind": "NodeHealthList",
            "items": reports,
        });
        return json_value_response(StatusCode::OK, &body, version, keep_alive);
    }
    if *method == Method::GET
        && let Some(node_name) = path.strip_prefix("/tachyk/v1/node-health/")
        && !node_name.is_empty()
    {
        let key = tachyk_agent::node_problem_detector::node_health_key(node_name);
        if let Some(entry) = state.store.get(key.as_bytes())
            && let Ok(val) = serde_json::from_slice::<Value>(&entry.value)
        {
            return json_value_response(StatusCode::OK, &val, version, keep_alive);
        }
        let err = k8s_status_error(
            404,
            "NotFound",
            &format!("no health report for node '{node_name}'"),
        );
        return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
    }
    if *method == Method::POST
        && let Some(node_name) = path.strip_prefix("/tachyk/v1/node-health/")
        && !node_name.is_empty()
    {
        let body_bytes = match req.into_body().collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) => {
                let err = k8s_status_error(400, "BadRequest", &format!("body read failed: {e}"));
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            }
        };
        let mut report: tachyk_agent::node_problem_detector::NodeProblemReport =
            match serde_json::from_slice(&body_bytes) {
                Ok(r) => r,
                Err(e) => {
                    let err = k8s_status_error(
                        400,
                        "BadRequest",
                        &format!("invalid NodeProblemReport JSON: {e}"),
                    );
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
        report.node_name = node_name.to_string();
        let ts = rfc3339_now();
        if let Err(e) =
            crate::node_remediation::ingest_node_problem_report(&state.store, &report, &ts)
        {
            let err = k8s_status_error(500, "InternalError", &e);
            return json_value_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &err,
                version,
                keep_alive,
            );
        }
        let ok = json!({ "status": "ok", "node": node_name, "healthy": report.healthy });
        return json_value_response(StatusCode::OK, &ok, version, keep_alive);
    }
    if *method == Method::GET && path == "/tachyk/v1/remediation/status" {
        let states = crate::node_remediation::list_remediation_states(&state.store);
        let audit = crate::node_remediation::list_remediation_audit(&state.store, 50);
        let body = json!({
            "apiVersion": "tachyk.dev/v1",
            "kind": "NodeRemediationStatus",
            "config": state.config.node_remediation,
            "nodes": states,
            "audit": audit,
            "brake": crate::node_remediation::load_brake_state(&state.store),
        });
        return json_value_response(StatusCode::OK, &body, version, keep_alive);
    }
    if *method == Method::POST && path == "/tachyk/v1/remediation/trigger" {
        let body_bytes = match req.into_body().collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) => {
                let err = k8s_status_error(400, "BadRequest", &format!("body read failed: {e}"));
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            }
        };
        let payload: Value = if body_bytes.is_empty() {
            json!({})
        } else {
            match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    let err =
                        k8s_status_error(400, "BadRequest", &format!("invalid trigger JSON: {e}"));
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            }
        };
        let dry_run = payload
            .get("dryRun")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let max_stage = match payload.get("maxStage").and_then(Value::as_str) {
            Some(s) => match crate::node_remediation::RemediationStage::parse(s) {
                Ok(st) => Some(st),
                Err(e) => {
                    let err = k8s_status_error(400, "BadRequest", &e);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            },
            None => None,
        };
        let ctrl = crate::node_remediation::NodeRemediationController::new(
            state.config.node_remediation.clone(),
        );
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let ts = rfc3339_now();
        let outcomes = if let Some(node_name) = payload.get("node").and_then(Value::as_str) {
            ctrl.reconcile_node_at(&state.store, node_name, max_stage, dry_run, now_ms, &ts)
                .into_iter()
                .collect::<Vec<_>>()
        } else {
            ctrl.reconcile_all_at(&state.store, now_ms, &ts)
        };
        let body = json!({
            "apiVersion": "tachyk.dev/v1",
            "kind": "NodeRemediationResult",
            "dryRun": dry_run,
            "outcomes": outcomes,
        });
        return json_value_response(StatusCode::OK, &body, version, keep_alive);
    }
    let err = k8s_status_error(404, "NotFound", &format!("unknown endpoint '{path}'"));
    json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive)
}

#[allow(clippy::too_many_arguments)]
async fn handle_wg_mesh_request(
    req: Request<Incoming>,
    state: &Arc<ShimState>,
    peer_subject: Option<&str>,
    method: &Method,
    path: &str,
    query: &HashMap<String, String>,
    version: Version,
    keep_alive: bool,
) -> Response<ShimBody> {
    if let Some(auth) = state.config.auth.as_ref() {
        let Some(identity) =
            authenticate_request(&req, auth, &state.token_signer, peer_subject).await
        else {
            let err = k8s_status_error(
                401,
                "Unauthorized",
                "Unauthorized: missing or invalid credentials",
            );
            return json_value_response(StatusCode::UNAUTHORIZED, &err, version, keep_alive);
        };
        if let Some(verb) = map_http_verb(method, path != "/tachyk/v1/wg-mesh/peers", false)
            && !auth.rbac.authorize_identity(
                &identity.subject,
                &identity.groups,
                verb,
                "nodes/",
                None,
            )
        {
            let err = k8s_status_error(
                403,
                "Forbidden",
                &format!(
                    "wg-mesh is forbidden: User \"{}\" cannot {} resource \"nodes\"",
                    identity.subject,
                    verb.as_str()
                ),
            );
            return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
        }
    }

    let Some(registry) = state.config.wg_mesh.as_ref() else {
        let err = k8s_status_error(
            404,
            "NotFound",
            "WireGuard auto-mesh is disabled on this control plane (start with --wg-auto-mesh)",
        );
        return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
    };

    let rel = path.strip_prefix("/tachyk/v1/wg-mesh").unwrap_or("");
    match (method.as_str(), rel) {
        ("GET", "/peers") => {
            let exclude = query.get("exclude").map(String::as_str);
            let resp = registry.list_peers(&state.store, exclude);
            let val = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
            json_value_response(StatusCode::OK, &val, version, keep_alive)
        }
        ("POST", "/peers") => {
            let body = match req.into_body().collect().await.map(|c| c.to_bytes()) {
                Ok(b) => b,
                Err(e) => {
                    let err = k8s_status_error(400, "BadRequest", &format!("read body: {e}"));
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let reg: tachyk_net::wg_mesh::WgPeerRegistration = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    let err = k8s_status_error(400, "BadRequest", &format!("invalid JSON: {e}"));
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            match registry.register_peer(&state.store, reg) {
                Ok(resp) => {
                    let val = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
                    json_value_response(StatusCode::OK, &val, version, keep_alive)
                }
                Err(e) => {
                    let err = k8s_status_error(400, "BadRequest", &e.to_string());
                    json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive)
                }
            }
        }
        ("PATCH" | "PUT", rest) if rest.starts_with("/peers/") && rest.ends_with("/endpoint") => {
            let node = rest
                .trim_start_matches("/peers/")
                .trim_end_matches("/endpoint");
            let body = match req.into_body().collect().await.map(|c| c.to_bytes()) {
                Ok(b) => b,
                Err(e) => {
                    let err = k8s_status_error(400, "BadRequest", &format!("read body: {e}"));
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let mut upd: tachyk_net::wg_mesh::WgEndpointUpdate = match serde_json::from_slice(&body)
            {
                Ok(u) => u,
                Err(e) => {
                    let err = k8s_status_error(400, "BadRequest", &format!("invalid JSON: {e}"));
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            if upd.node_name.is_empty() {
                upd.node_name = node.to_string();
            } else if upd.node_name != node {
                let err = k8s_status_error(
                    400,
                    "BadRequest",
                    "node_name in request body does not match URL path",
                );
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            }
            match registry.update_endpoint(&state.store, upd) {
                Ok(resp) => {
                    let val = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
                    json_value_response(StatusCode::OK, &val, version, keep_alive)
                }
                Err(tachyk_net::wg_mesh::WgMeshError::PeerNotFound(msg)) => {
                    let err = k8s_status_error(404, "NotFound", &msg);
                    json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive)
                }
                Err(tachyk_net::wg_mesh::WgMeshError::PublicKeyMismatch(msg)) => {
                    let err = k8s_status_error(403, "Forbidden", &msg);
                    json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive)
                }
                Err(e) => {
                    let err = k8s_status_error(400, "BadRequest", &e.to_string());
                    json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive)
                }
            }
        }
        ("DELETE", rest)
            if rest.starts_with("/peers/") && !rest["/peers/".len()..].contains('/') =>
        {
            let node = &rest["/peers/".len()..];
            match registry.unregister_peer(&state.store, node) {
                Ok(deleted) => {
                    let val = json!({ "deleted": deleted });
                    json_value_response(StatusCode::OK, &val, version, keep_alive)
                }
                Err(e) => {
                    let err = k8s_status_error(400, "BadRequest", &e.to_string());
                    json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive)
                }
            }
        }
        _ => {
            let err = k8s_status_error(404, "NotFound", "unknown wg-mesh endpoint");
            json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive)
        }
    }
}

/// Returns the first impersonated UID or extra attribute that the caller may not impersonate.
fn denied_impersonation_attribute(
    headers: &hyper::HeaderMap,
    mut allowed: impl FnMut(&str, &str) -> bool,
) -> Option<String> {
    for value in headers.get_all("impersonate-uid") {
        match value.to_str().map(str::trim) {
            Ok("") => {}
            Ok(uid) if allowed("uids", uid) => {}
            _ => return Some("uids".to_string()),
        }
    }
    for (name, value) in headers {
        let Some(key) = name.as_str().strip_prefix("impersonate-extra-") else {
            continue;
        };
        if key.is_empty() {
            continue;
        }
        let resource = format!("userextras/{key}");
        match value.to_str() {
            Ok(v) if allowed(&resource, v) => {}
            _ => return Some(resource),
        }
    }
    None
}

/// Builds the admission userInfo from the authenticated (or impersonated) caller resolved
/// earlier in request dispatch. When authentication is disabled, dispatch records the local
/// operator identity; an empty subject is reported as anonymous rather than as an administrator.
fn admission_caller_user_info(
    caller_subject: &str,
    caller_groups: &[String],
    caller_uid: &str,
    caller_extra: &BTreeMap<String, Vec<String>>,
) -> crate::admission::AdmissionUserInfo {
    let subject = caller_subject.trim();
    if subject.is_empty() {
        return crate::admission::AdmissionUserInfo::default();
    }
    let mut groups: Vec<String> = caller_groups.to_vec();
    if subject != "system:anonymous" && !groups.iter().any(|g| g == "system:authenticated") {
        groups.push("system:authenticated".to_string());
    }
    let mut info = crate::admission::AdmissionUserInfo::new(subject.to_string(), groups);
    info.uid = caller_uid.trim().to_string();
    info.extra = caller_extra.clone();
    info
}

async fn dispatch_request(
    req: Request<Incoming>,
    state: Arc<ShimState>,
    peer_subject: Option<Arc<str>>,
    audit_req_body: Option<&mut Option<Bytes>>,
) -> Response<ShimBody> {
    let version = req.version();
    let keep_alive = wants_keep_alive(&req);
    let method = req.method().clone();
    let path = normalize_request_path(req.uri().path()).to_string();
    let query = parse_query(req.uri().query().unwrap_or(""));
    let content_type = req
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let accept_header = req
        .headers()
        .get(hyper::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    // Built-in Node Problem Detector & Automatic Node Remediation API
    if path.starts_with("/tachyk/v1/node-health") || path.starts_with("/tachyk/v1/remediation") {
        return handle_node_health_and_remediation_request(
            req,
            &state,
            peer_subject.as_deref(),
            &method,
            &path,
            version,
            keep_alive,
        )
        .await;
    }

    // Optional WireGuard auto-mesh control-plane discovery & registration API
    if path.starts_with("/tachyk/v1/wg-mesh") {
        return handle_wg_mesh_request(
            req,
            &state,
            peer_subject.as_deref(),
            &method,
            &path,
            &query,
            version,
            keep_alive,
        )
        .await;
    }

    // Health, Metrics & Discovery endpoints
    if method == Method::GET {
        match path.as_str() {
            "/metrics" => {
                if let Some(auth) = state.config.auth.as_ref() {
                    let Some(identity) = authenticate_request(
                        &req,
                        auth,
                        &state.token_signer,
                        peer_subject.as_deref(),
                    )
                    .await
                    else {
                        let err = k8s_status_error(
                            401,
                            "Unauthorized",
                            "Unauthorized: missing or invalid credentials",
                        );
                        return json_value_response(
                            StatusCode::UNAUTHORIZED,
                            &err,
                            version,
                            keep_alive,
                        );
                    };
                    if !auth.rbac.authorize_identity(
                        &identity.subject,
                        &identity.groups,
                        Verb::Get,
                        "metrics",
                        None,
                    ) {
                        let err = k8s_status_error(
                            403,
                            "Forbidden",
                            &format!(
                                "metrics is forbidden: User \"{}\" cannot get \"/metrics\"",
                                identity.subject
                            ),
                        );
                        return json_value_response(
                            StatusCode::FORBIDDEN,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                }
                let body = state.metrics.render_prometheus(
                    &state.store,
                    &state.watch_hub,
                    state.config.wg_mesh.as_ref(),
                    &state.storage,
                    state.config.audit_stream.as_ref(),
                    &state.spiffe_ca,
                );
                return text_response(
                    StatusCode::OK,
                    "text/plain; version=0.0.4; charset=utf-8",
                    body,
                    version,
                    keep_alive,
                );
            }
            "/healthz" | "/livez" | "/readyz" => {
                return text_response(
                    StatusCode::OK,
                    "text/plain",
                    "ok".to_string(),
                    version,
                    keep_alive,
                );
            }
            "/version" => {
                let v = json!({
                    "major": "1",
                    "minor": "38",
                    "gitVersion": "v1.38.0-tachyk",
                    "platform": format!("linux/{}", std::env::consts::ARCH)
                });
                return json_value_response(StatusCode::OK, &v, version, keep_alive);
            }
            "/.well-known/openid-configuration" => {
                let v = state.token_signer.openid_configuration_json();
                return json_value_response(StatusCode::OK, &v, version, keep_alive);
            }
            "/openid/v1/jwks" => {
                let v = state.token_signer.jwks_json();
                return json_value_response(StatusCode::OK, &v, version, keep_alive);
            }
            "/.well-known/spiffe-bundle" => {
                let v = state.spiffe_ca.trust_bundle().to_spiffe_bundle_json();
                return json_value_response(StatusCode::OK, &v, version, keep_alive);
            }
            "/api/v1/spiffe/bundle" => {
                let bundle = state.spiffe_ca.trust_bundle();
                let wants_pem = query.get("format").map(String::as_str) == Some("pem")
                    || accept_header
                        .as_deref()
                        .is_some_and(|a| a.contains("application/x-pem-file"));
                if wants_pem {
                    return text_response(
                        StatusCode::OK,
                        "application/x-pem-file",
                        bundle.bundle_pem,
                        version,
                        keep_alive,
                    );
                }
                let v = bundle.to_spiffe_bundle_json();
                return json_value_response(StatusCode::OK, &v, version, keep_alive);
            }
            "/api" => {
                if let Some((ver, ct)) = negotiate_aggregated_discovery(accept_header.as_deref()) {
                    let v = build_aggregated_discovery_core(ver);
                    return json_value_response_with_content_type(
                        StatusCode::OK,
                        ct,
                        &v,
                        version,
                        keep_alive,
                    );
                }
                let v = json!({
                    "kind": "APIVersions",
                    "versions": ["v1"],
                    "serverAddressByClientCIDRs": []
                });
                return json_value_response(StatusCode::OK, &v, version, keep_alive);
            }
            "/api/v1" => {
                if let Some(v) = builtin_resource_list("v1") {
                    return json_value_response(StatusCode::OK, &v, version, keep_alive);
                }
            }
            "/apis" => {
                if let Some((ver, ct)) = negotiate_aggregated_discovery(accept_header.as_deref()) {
                    let mut v = build_aggregated_discovery_apis(&state.crds, ver);
                    append_apiservice_aggregated_discovery(&state.store, &mut v).await;
                    return json_value_response_with_content_type(
                        StatusCode::OK,
                        ct,
                        &v,
                        version,
                        keep_alive,
                    );
                }
                let mut groups = builtin_api_groups();
                let mut seen: std::collections::BTreeSet<String> = groups
                    .iter()
                    .filter_map(|g| g.get("name").and_then(Value::as_str).map(str::to_string))
                    .collect();
                for g in state.crds.api_groups() {
                    if let Some(name) = g.get("name").and_then(Value::as_str)
                        && seen.insert(name.to_string())
                    {
                        groups.push(g);
                    }
                }
                for g in list_apiservice_api_groups(&state.store) {
                    if let Some(name) = g.get("name").and_then(Value::as_str)
                        && seen.insert(name.to_string())
                    {
                        groups.push(g);
                    }
                }
                let v = json!({
                    "kind": "APIGroupList",
                    "apiVersion": "v1",
                    "groups": groups
                });
                return json_value_response(StatusCode::OK, &v, version, keep_alive);
            }
            "/openapi/v2" => {
                let v = build_openapi_v2(&state.crds);
                let bytes = serde_json::to_vec(&v).unwrap_or_default();
                let etag = compute_openapi_etag(&bytes);
                if req
                    .headers()
                    .get("if-none-match")
                    .and_then(|h| h.to_str().ok())
                    .is_some_and(|inm| inm.trim() == etag)
                {
                    let mut resp = Response::new(ShimBody::Full(None));
                    *resp.status_mut() = StatusCode::NOT_MODIFIED;
                    *resp.version_mut() = version;
                    if let Ok(hv) = HeaderValue::from_str(&etag) {
                        resp.headers_mut().insert("etag", hv);
                    }
                    return resp;
                }
                // client-go discovery (and Argo CD) asks for the protobuf form and fails with
                // "proto: cannot parse invalid wire-format data" when it receives JSON.
                let wants_protobuf = req
                    .headers()
                    .get("accept")
                    .and_then(|h| h.to_str().ok())
                    .is_some_and(crate::openapi_protobuf::accepts_openapi_protobuf);
                let mut resp = if wants_protobuf {
                    let pb = crate::openapi_protobuf::encode_openapi_v2_protobuf(&v);
                    let mut resp = Response::new(ShimBody::Full(Some(Bytes::from(pb))));
                    *resp.status_mut() = StatusCode::OK;
                    *resp.version_mut() = version;
                    resp.headers_mut().insert(
                        "content-type",
                        HeaderValue::from_static(
                            crate::openapi_protobuf::OPENAPI_PROTOBUF_CONTENT_TYPE,
                        ),
                    );
                    resp
                } else {
                    json_bytes_response(StatusCode::OK, Bytes::from(bytes), version, keep_alive)
                };
                if let Ok(hv) = HeaderValue::from_str(&etag) {
                    resp.headers_mut().insert("etag", hv);
                }
                return resp;
            }
            "/openapi/v3" => {
                let v = build_openapi_v3_index(&state.crds);
                let bytes = serde_json::to_vec(&v).unwrap_or_default();
                let etag = compute_openapi_etag(&bytes);
                let mut resp =
                    json_bytes_response(StatusCode::OK, Bytes::from(bytes), version, keep_alive);
                if let Ok(hv) = HeaderValue::from_str(&etag) {
                    resp.headers_mut().insert("etag", hv);
                }
                return resp;
            }
            _ => {
                if let Some(gv_path) = path.strip_prefix("/openapi/v3/") {
                    if let Some(v) = build_openapi_v3_gv(&state.crds, gv_path) {
                        let bytes = serde_json::to_vec(&v).unwrap_or_default();
                        let etag = compute_openapi_etag(&bytes);
                        let mut resp = json_bytes_response(
                            StatusCode::OK,
                            Bytes::from(bytes),
                            version,
                            keep_alive,
                        );
                        if let Ok(hv) = HeaderValue::from_str(&etag) {
                            resp.headers_mut().insert("etag", hv);
                        }
                        return resp;
                    }
                    let err = k8s_status_error(
                        404,
                        "NotFound",
                        &format!("openapi v3 schema not found for {gv_path}"),
                    );
                    return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
                }
                let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
                if segs.len() == 2 && segs[0] == "apis" {
                    let target_group = segs[1];
                    let mut all_groups = builtin_api_groups();
                    all_groups.extend(state.crds.api_groups());
                    all_groups.extend(list_apiservice_api_groups(&state.store));
                    if let Some(mut grp) = all_groups
                        .into_iter()
                        .find(|g| g.get("name").and_then(Value::as_str) == Some(target_group))
                    {
                        if let Some(map) = grp.as_object_mut() {
                            map.insert("kind".to_string(), Value::String("APIGroup".to_string()));
                            map.insert("apiVersion".to_string(), Value::String("v1".to_string()));
                        }
                        return json_value_response(StatusCode::OK, &grp, version, keep_alive);
                    }
                }
                if segs.len() == 3 && segs[0] == "apis" {
                    let gv = format!("{}/{}", segs[1], segs[2]);
                    if let Some(v) =
                        builtin_resource_list(&gv).or_else(|| state.crds.resource_list(&gv))
                    {
                        return json_value_response(StatusCode::OK, &v, version, keep_alive);
                    }
                }
            }
        }
    }

    // Aggregated APIService reverse proxy for /apis/<group>/<version>[/...]
    {
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() >= 3 && segs[0] == "apis" {
            let gv = format!("{}/{}", segs[1], segs[2]);
            if builtin_resource_list(&gv).is_none()
                && state.crds.resource_list(&gv).is_none()
                && let Some((svc_ns, svc_name, svc_port, ca_bundle)) =
                    lookup_apiservice_backend(&state.store, segs[1], segs[2])
            {
                let path_and_query = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| path.clone());
                let body_bytes = match read_limited_body(req.into_body()).await {
                    Ok(b) => b,
                    Err((StatusCode::PAYLOAD_TOO_LARGE, msg)) => {
                        let err = k8s_status_error(413, "RequestEntityTooLarge", &msg);
                        return json_value_response(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                    Err((_, msg)) => {
                        let err = k8s_status_error(400, "BadRequest", &msg);
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                };
                match proxy_apiservice_request(
                    &state.store,
                    &svc_ns,
                    &svc_name,
                    svc_port,
                    ca_bundle.as_deref(),
                    method.as_str(),
                    &path_and_query,
                    content_type.as_deref(),
                    accept_header.as_deref(),
                    &body_bytes,
                )
                .await
                {
                    Ok((st, resp_ct, resp_body)) => {
                        let code = StatusCode::from_u16(st).unwrap_or(StatusCode::BAD_GATEWAY);
                        let mut resp = Response::new(ShimBody::Full(Some(Bytes::from(resp_body))));
                        *resp.status_mut() = code;
                        *resp.version_mut() = version;
                        if let Ok(hv) = HeaderValue::from_str(&resp_ct) {
                            resp.headers_mut().insert(http::header::CONTENT_TYPE, hv);
                        }
                        return resp;
                    }
                    Err((st, msg)) => {
                        let code =
                            StatusCode::from_u16(st).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
                        let reason = if st == 503 {
                            "ServiceUnavailable"
                        } else {
                            "InternalError"
                        };
                        let err = k8s_status_error(st, reason, &msg);
                        return json_value_response(code, &err, version, keep_alive);
                    }
                }
            }
        }
    }

    let Some(route) = parse_resource_route(&path) else {
        let err = k8s_status_error(404, "NotFound", &format!("path not found: {path}"));
        return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
    };
    let Some(meta) = lookup_resource(&state.crds, &route.group, route.plural) else {
        let err = k8s_status_error(
            404,
            "NotFound",
            &format!("unsupported resource {}/{}", route.group, route.plural),
        );
        return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
    };
    if !meta.namespaced && route.namespace.is_some() {
        let err = k8s_status_error(
            404,
            "NotFound",
            &format!(
                "cluster-scoped resource {}/{} cannot be accessed via a namespaced path",
                route.group, route.plural
            ),
        );
        return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
    }

    let is_watch =
        method == Method::GET && query.get("watch").is_some_and(|w| w == "true" || w == "1");

    // Optional AuthN + RBAC enforcement on Kubernetes resource endpoints.
    let mut caller_subject = String::from("admin");
    let mut caller_groups: Vec<String> = Vec::new();
    let mut caller_uid = String::new();
    let mut caller_extra: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let requested_imp_user = req
        .headers()
        .get("impersonate-user")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let requested_imp_groups: Vec<String> = req
        .headers()
        .get_all("impersonate-group")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if state.config.auth.is_none()
        && let Some(imp_user) = requested_imp_user.clone()
    {
        caller_subject = imp_user;
        let imp_groups = requested_imp_groups.clone();
        caller_groups = imp_groups.clone();
        caller_uid = req
            .headers()
            .get("impersonate-uid")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        for (name, value) in req.headers() {
            let Some(key) = name.as_str().strip_prefix("impersonate-extra-") else {
                continue;
            };
            if key.is_empty() {
                continue;
            }
            if let Ok(v) = value.to_str() {
                caller_extra
                    .entry(key.to_string())
                    .or_default()
                    .push(v.to_string());
            }
        }
        if let Some(verb) = map_http_verb(&method, route.name.is_some(), is_watch) {
            let rbac_ns = if meta.namespaced {
                route.namespace
            } else {
                None
            };
            let rbac_key = match (rbac_ns, route.name) {
                (Some(ns), Some(name)) => format!("{}/{ns}/{name}", route.plural),
                (Some(ns), None) => format!("{}/{ns}/", route.plural),
                (None, Some(name)) => format!("{}/{name}", route.plural),
                (None, None) => format!("{}/", route.plural),
            };
            let rbac = state
                .config
                .auth
                .as_ref()
                .map(|a| &a.rbac)
                .unwrap_or(&state.default_rbac);
            let k8s_verb = match (method.as_str(), route.name.is_some(), is_watch) {
                ("GET", _, true) => "watch",
                ("GET", true, false) => "get",
                ("GET", false, false) => "list",
                ("POST", _, _) => "create",
                ("PUT", _, _) => "update",
                ("PATCH", _, _) => "patch",
                ("DELETE", true, _) => "delete",
                ("DELETE", false, _) => "deletecollection",
                _ => "get",
            };
            let (api_group, _) = split_group_version(&route.group);
            let allowed = rbac.authorize_resource(&caller_subject, verb, &rbac_key, rbac_ns)
                || imp_groups
                    .iter()
                    .any(|g| rbac.authorize_resource(g, verb, &rbac_key, rbac_ns))
                || evaluate_k8s_rbac_from_store(
                    &state.store,
                    &caller_subject,
                    &imp_groups,
                    &api_group,
                    route.plural,
                    k8s_verb,
                    rbac_ns,
                    route.name.unwrap_or(""),
                );
            if !allowed {
                let scope = rbac_ns.unwrap_or("cluster");
                let err = k8s_status_error(
                    403,
                    "Forbidden",
                    &format!(
                        "{} is forbidden: User \"{caller_subject}\" cannot {k8s_verb} resource \"{}\" in scope \"{scope}\"",
                        route.plural, route.plural
                    ),
                );
                return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
            }
        }
    } else if let Some(auth) = state.config.auth.as_ref() {
        let Some(identity) =
            authenticate_request(&req, auth, &state.token_signer, peer_subject.as_deref()).await
        else {
            let err = k8s_status_error(
                401,
                "Unauthorized",
                "Unauthorized: missing or invalid credentials",
            );
            return json_value_response(StatusCode::UNAUTHORIZED, &err, version, keep_alive);
        };
        caller_subject = identity.subject;
        caller_groups = identity.groups;
        caller_uid = identity.uid;
        caller_extra = identity.extra;
        if let Some(imp_user) = requested_imp_user {
            let is_cluster_admin =
                caller_subject == "admin" || caller_groups.iter().any(|g| g == "system:masters");
            let can_imp_user = is_cluster_admin
                || evaluate_k8s_rbac_from_store(
                    &state.store,
                    &caller_subject,
                    &caller_groups,
                    "",
                    "users",
                    "impersonate",
                    None,
                    &imp_user,
                );
            let can_imp_groups = is_cluster_admin
                || requested_imp_groups.iter().all(|g| {
                    evaluate_k8s_rbac_from_store(
                        &state.store,
                        &caller_subject,
                        &caller_groups,
                        "",
                        "groups",
                        "impersonate",
                        None,
                        g,
                    )
                });
            if !can_imp_user || !can_imp_groups {
                let err = k8s_status_error(
                    403,
                    "Forbidden",
                    &format!(
                        "users \"{imp_user}\" is forbidden: User \"{caller_subject}\" cannot impersonate resource \"users\" in API group \"\" at the cluster scope"
                    ),
                );
                return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
            }
            if !is_cluster_admin
                && let Some(denied) =
                    denied_impersonation_attribute(req.headers(), |resource, name| {
                        evaluate_k8s_rbac_from_store(
                            &state.store,
                            &caller_subject,
                            &caller_groups,
                            "authentication.k8s.io",
                            resource,
                            "impersonate",
                            None,
                            name,
                        )
                    })
            {
                let err = k8s_status_error(
                    403,
                    "Forbidden",
                    &format!(
                        "{caller_subject} is forbidden: cannot impersonate resource \"{denied}\" in API group \"authentication.k8s.io\" at the cluster scope"
                    ),
                );
                return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
            }
            caller_subject = imp_user;
            caller_groups = requested_imp_groups;
            caller_uid = req
                .headers()
                .get("impersonate-uid")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            caller_extra = BTreeMap::new();
            for (name, value) in req.headers() {
                let Some(key) = name.as_str().strip_prefix("impersonate-extra-") else {
                    continue;
                };
                if key.is_empty() {
                    continue;
                }
                if let Ok(v) = value.to_str() {
                    caller_extra
                        .entry(key.to_string())
                        .or_default()
                        .push(v.to_string());
                }
            }
        }
        if let Some(verb) = map_http_verb(&method, route.name.is_some(), is_watch) {
            let rbac_ns = if meta.namespaced {
                route.namespace
            } else {
                None
            };
            let rbac_key = match (rbac_ns, route.name) {
                (Some(ns), Some(name)) => format!("{}/{ns}/{name}", route.plural),
                (Some(ns), None) => format!("{}/{ns}/", route.plural),
                (None, Some(name)) => format!("{}/{name}", route.plural),
                (None, None) => format!("{}/", route.plural),
            };
            let k8s_verb = match (method.as_str(), route.name.is_some(), is_watch) {
                ("GET", _, true) => "watch",
                ("GET", true, false) => "get",
                ("GET", false, false) => "list",
                ("POST", _, _) => "create",
                ("PUT", _, _) => "update",
                ("PATCH", _, _) => "patch",
                ("DELETE", true, _) => "delete",
                ("DELETE", false, _) => "deletecollection",
                _ => "get",
            };
            let (api_group, _) = split_group_version(&route.group);
            let is_self_review = method == Method::POST
                && api_group == "authorization.k8s.io"
                && matches!(
                    route.plural,
                    "selfsubjectaccessreviews" | "selfsubjectrulesreviews"
                );
            let allowed = is_self_review
                || auth.rbac.authorize_identity(
                    &caller_subject,
                    &caller_groups,
                    verb,
                    &rbac_key,
                    rbac_ns,
                )
                || evaluate_k8s_rbac_from_store(
                    &state.store,
                    &caller_subject,
                    &caller_groups,
                    &api_group,
                    route.plural,
                    k8s_verb,
                    rbac_ns,
                    route.name.unwrap_or(""),
                );
            if !allowed {
                let scope = rbac_ns.unwrap_or("cluster");
                let err = k8s_status_error(
                    403,
                    "Forbidden",
                    &format!(
                        "{} is forbidden: User \"{caller_subject}\" cannot {} resource \"{}\" in scope \"{scope}\"",
                        route.plural,
                        verb.as_str(),
                        route.plural
                    ),
                );
                return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
            }
        }
    }

    if route.group == "metrics.k8s.io/v1beta1" {
        let label_selector = query.get("labelSelector").map(String::as_str);
        return crate::metrics_api::handle_metrics_request(
            &method,
            route.plural,
            route.namespace,
            route.name,
            label_selector,
            &state.store,
            &state.config.metrics_registry,
            version,
            keep_alive,
        );
    }

    // Resolve canonical storage groupVersion for multi-version CRDs so all served versions
    // share a single backing keyspace and watch stream. Zero-cost borrow for built-in resources.
    let storage_group: std::borrow::Cow<'_, str> =
        if lookup_builtin_resource(&route.group, route.plural).is_some() {
            std::borrow::Cow::Borrowed(route.group.as_str())
        } else if let Some(sg) = state.crds.storage_group_version(&route.group, route.plural) {
            std::borrow::Cow::Owned(sg)
        } else {
            std::borrow::Cow::Borrowed(route.group.as_str())
        };
    let crd_version_override: Option<&str> = if storage_group.as_ref() != route.group.as_str() {
        Some(route.group.as_str())
    } else {
        None
    };

    // Streaming Watch (GET ...?watch=true) with zero-copy broadcast fan-out,
    // resourceVersion resume, and optional K8s BOOKMARK frames.
    if is_watch {
        let prefix = storage_prefix(&storage_group, route.plural, route.namespace);
        let selector = query.get("labelSelector").cloned().unwrap_or_default();
        let field_selector = query.get("fieldSelector").cloned().unwrap_or_default();
        let requested_rv = query
            .get("resourceVersion")
            .and_then(|s| s.parse::<u64>().ok());
        let allow_bookmarks = query
            .get("allowWatchBookmarks")
            .is_some_and(|v| v == "true" || v == "1");
        let send_initial_events = query
            .get("sendInitialEvents")
            .is_some_and(|v| v == "true" || v == "1");
        let timeout_seconds = query
            .get("timeoutSeconds")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&s| s > 0);
        let watch_conv_wh = if lookup_builtin_resource(&route.group, route.plural).is_none() {
            state
                .crds
                .lookup_entry(&route.group, route.plural)
                .and_then(|e| e.conversion_webhook)
        } else {
            None
        };
        let watch_desired_av = if watch_conv_wh.is_some() {
            Some(route.group.to_string())
        } else {
            crd_version_override.map(str::to_string)
        };
        return start_watch_stream(
            Arc::clone(&state),
            meta,
            prefix,
            selector,
            field_selector,
            requested_rv,
            allow_bookmarks,
            send_initial_events,
            timeout_seconds,
            watch_desired_av,
            watch_conv_wh,
            version,
        );
    }

    // Pod streaming subresources (must run before consuming req.into_body() for WebSocket upgrades).
    if route.group == "v1"
        && route.plural == "pods"
        && let (Some(ns), Some(name), Some(sub)) = (route.namespace, route.name, route.subresource)
    {
        match sub {
            "log" if method == Method::GET => {
                return handle_pod_log(
                    req,
                    &state.store,
                    &state.config.log_registry,
                    ns,
                    name,
                    &query,
                    version,
                )
                .await;
            }
            "exec" if method == Method::GET || method == Method::POST => {
                return handle_pod_exec_or_attach(
                    req,
                    &state.store,
                    &state.config.log_registry,
                    ns,
                    name,
                    false,
                    version,
                );
            }
            "attach" if method == Method::GET || method == Method::POST => {
                let adm_req = AdmissionRequest {
                    uid: format!("connect-{}-{}", state.store.status().revision + 1, name),
                    operation: AdmissionOperation::Connect,
                    group: String::new(),
                    version: "v1".to_string(),
                    resource: "pods/attach".to_string(),
                    namespace: Some(ns.to_string()),
                    name: name.to_string(),
                    object: {
                        let mut opts = json!({
                            "apiVersion": "v1",
                            "kind": "PodAttachOptions",
                            "metadata": {
                                "name": name,
                                "namespace": ns,
                            },
                            "stdin": query.get("stdin").is_some_and(|v| v == "true" || v == "1"),
                            "stdout": query.get("stdout").is_some_and(|v| v == "true" || v == "1"),
                            "stderr": query.get("stderr").is_some_and(|v| v == "true" || v == "1"),
                            "tty": query.get("tty").is_some_and(|v| v == "true" || v == "1"),
                        });
                        if let Some(c) = query.get("container").filter(|s| !s.is_empty())
                            && let Some(m) = opts.as_object_mut()
                        {
                            m.insert("container".to_string(), Value::String(c.clone()));
                        }
                        opts
                    },
                    old_object: None,
                    user_info: admission_caller_user_info(
                        &caller_subject,
                        &caller_groups,
                        &caller_uid,
                        &caller_extra,
                    ),
                };
                if let AdmissionDecision::Deny {
                    message,
                    status_code,
                    reason,
                } = state
                    .admission
                    .admit_with_store(adm_req, Some(&state.store))
                    .await
                {
                    let err = k8s_status_error(status_code, &reason, &message);
                    let code = StatusCode::from_u16(status_code).unwrap_or(StatusCode::FORBIDDEN);
                    return json_value_response(code, &err, version, keep_alive);
                }
                return handle_pod_exec_or_attach(
                    req,
                    &state.store,
                    &state.config.log_registry,
                    ns,
                    name,
                    true,
                    version,
                );
            }
            "portforward" if method == Method::GET || method == Method::POST => {
                return handle_pod_portforward(req, &state.store, ns, name, version);
            }
            _ => {}
        }
    }

    let raw_query = req.uri().query().map(str::to_string);

    // Collect request body using a streaming limit (bounded to MAX_REQUEST_BODY_BYTES).
    let body_bytes = match read_limited_body(req.into_body()).await {
        Ok(b) => {
            if let Some(slot) = audit_req_body {
                *slot = Some(b.clone());
            }
            b
        }
        Err((StatusCode::PAYLOAD_TOO_LARGE, msg)) => {
            let err = k8s_status_error(413, "RequestEntityTooLarge", &msg);
            return json_value_response(StatusCode::PAYLOAD_TOO_LARGE, &err, version, keep_alive);
        }
        Err((_, msg)) => {
            let err = k8s_status_error(400, "BadRequest", &msg);
            return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
        }
    };

    let store = &state.store;
    if let Some(sub) = route.subresource {
        if route.group == "v1" && route.plural == "namespaces" && sub == "finalize" {
            let Some(name) = route.name else {
                let err = k8s_status_error(400, "BadRequest", "namespace name is required");
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            };
            if method != Method::PUT {
                let err = k8s_status_error(405, "MethodNotAllowed", "method not allowed");
                return json_value_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    &err,
                    version,
                    keep_alive,
                );
            }
            let incoming: Value = match decode_request_body(
                content_type.as_deref(),
                &body_bytes,
                "v1",
                "Namespace",
            ) {
                Ok(v) => v,
                Err(msg) => {
                    let err = k8s_status_error(400, "BadRequest", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let key = storage_key("v1", "namespaces", None, name);
            let Some(existing_entry) = store.get(key.as_bytes()) else {
                let err =
                    k8s_status_error(404, "NotFound", &format!("namespaces \"{name}\" not found"));
                return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
            };
            let mut ns_obj: Value =
                serde_json::from_slice(&existing_entry.value).unwrap_or_else(|_| json!({}));
            if let Err(msg) =
                check_resource_version_conflict(existing_entry.mod_revision, &ns_obj, &incoming)
            {
                let err = k8s_status_error(409, "Conflict", &msg);
                return json_value_response(StatusCode::CONFLICT, &err, version, keep_alive);
            }
            let new_spec_fins = incoming
                .get("spec")
                .and_then(|s| s.get("finalizers"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if let Some(root) = ns_obj.as_object_mut() {
                let spec = root
                    .entry("spec".to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(spec_map) = spec.as_object_mut() {
                    if new_spec_fins.is_empty() {
                        spec_map.remove("finalizers");
                    } else {
                        spec_map.insert("finalizers".to_string(), Value::Array(new_spec_fins));
                    }
                }
            }
            if has_deletion_timestamp(&ns_obj) && !has_namespace_finalizers(&ns_obj) {
                let ts = rfc3339_now();
                let finalized = finalize_object_deletion(
                    &state,
                    "v1",
                    "namespaces",
                    None,
                    name,
                    &key,
                    &mut ns_obj,
                    &ts,
                );
                if finalized {
                    return json_value_response(StatusCode::OK, &ns_obj, version, keep_alive);
                }
            }
            set_resource_version(&mut ns_obj, store.status().revision + 1);
            let encoded = serde_json::to_vec(&ns_obj).unwrap_or_default();
            if let Ok(rec) = store.put(key.into_bytes(), encoded) {
                set_resource_version(&mut ns_obj, rec.revision);
            }
            return json_value_response(StatusCode::OK, &ns_obj, version, keep_alive);
        }
        if sub == "proxy"
            && route.group == "v1"
            && route.plural == "nodes"
            && method == Method::GET
            && let Some(raw_node) = route.name
            && route.subpath.as_deref() == Some("pods")
        {
            let v = list_pods_for_node_proxy(store, raw_node);
            return json_value_response(StatusCode::OK, &v, version, keep_alive);
        }
        if sub == "proxy"
            && route.group == "v1"
            && (route.plural == "services" || route.plural == "pods")
            && let (Some(ns), Some(name)) = (route.namespace, route.name)
        {
            if (method == Method::GET || method == Method::HEAD)
                && route.subpath.is_none()
                && !path.ends_with('/')
            {
                let location = match raw_query.as_deref().filter(|q| !q.is_empty()) {
                    Some(q) => format!("{path}/?{q}"),
                    None => format!("{path}/"),
                };
                let mut resp = Response::new(ShimBody::Full(None));
                *resp.status_mut() = StatusCode::MOVED_PERMANENTLY;
                *resp.version_mut() = version;
                if let Ok(hv) = HeaderValue::from_str(&location) {
                    resp.headers_mut().insert(http::header::LOCATION, hv);
                }
                return resp;
            }
            return handle_resource_proxy(
                store,
                route.plural,
                ns,
                name,
                route.subpath.as_deref(),
                raw_query.as_deref(),
                &method,
                content_type.as_deref(),
                &body_bytes,
                version,
            )
            .await;
        }
        if route.group == "v1"
            && route.plural == "pods"
            && matches!(sub, "ephemeralcontainers" | "resize")
        {
            let (Some(ns), Some(name)) = (route.namespace, route.name) else {
                let err =
                    k8s_status_error(400, "BadRequest", "namespace and pod name are required");
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            };
            let key = storage_key("v1", "pods", Some(ns), name);
            let Some(existing_entry) = store.get(key.as_bytes()) else {
                let err = k8s_status_error(404, "NotFound", &format!("pods \"{name}\" not found"));
                return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
            };
            let mut pod_obj: Value =
                serde_json::from_slice(&existing_entry.value).unwrap_or_else(|_| json!({}));
            if method == Method::GET {
                return json_value_response(StatusCode::OK, &pod_obj, version, keep_alive);
            }
            if method != Method::PUT && method != Method::PATCH {
                let err = k8s_status_error(405, "MethodNotAllowed", "method not allowed");
                return json_value_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    &err,
                    version,
                    keep_alive,
                );
            }
            let incoming = if method == Method::PATCH {
                let patch_kind = match PatchKind::from_content_type(content_type.as_deref()) {
                    Ok(k) => k,
                    Err(msg) => {
                        let err = k8s_status_error(415, "UnsupportedMediaType", &msg);
                        return json_value_response(
                            StatusCode::UNSUPPORTED_MEDIA_TYPE,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                };
                let patch_val: Value = match parse_patch_payload(patch_kind, &body_bytes) {
                    Ok(v) => v,
                    Err(msg) => {
                        let err = k8s_status_error(400, "BadRequest", &msg);
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                };
                let mut patched = pod_obj.clone();
                match patch_kind {
                    PatchKind::StrategicMergePatch => {
                        apply_strategic_merge_patch(&mut patched, &patch_val);
                    }
                    _ => {
                        apply_merge_patch(&mut patched, &patch_val);
                    }
                }
                patched
            } else {
                match decode_request_body(content_type.as_deref(), &body_bytes, "v1", "Pod") {
                    Ok(v) => v,
                    Err(msg) => {
                        let err = k8s_status_error(400, "BadRequest", &msg);
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                }
            };
            let ts = rfc3339_now();
            if sub == "ephemeralcontainers" {
                if let Some(ecs) = incoming
                    .get("spec")
                    .and_then(|s| s.get("ephemeralContainers"))
                    .cloned()
                {
                    if let Some(spec) = pod_obj.as_object_mut().and_then(|r| {
                        r.entry("spec".to_string())
                            .or_insert_with(|| json!({}))
                            .as_object_mut()
                    }) {
                        spec.insert("ephemeralContainers".to_string(), ecs.clone());
                    }
                    if let Some(arr) = ecs.as_array() {
                        let eph_statuses: Vec<Value> = arr
                            .iter()
                            .map(|ec| {
                                let ename =
                                    ec.get("name").and_then(Value::as_str).unwrap_or("debug");
                                let eimg = ec.get("image").and_then(Value::as_str).unwrap_or("");
                                json!({
                                    "name": ename,
                                    "image": eimg,
                                    "ready": true,
                                    "started": true,
                                    "restartCount": 0,
                                    "state": { "running": { "startedAt": ts } }
                                })
                            })
                            .collect();
                        if let Some(st) = pod_obj.as_object_mut().and_then(|r| {
                            r.entry("status".to_string())
                                .or_insert_with(|| json!({}))
                                .as_object_mut()
                        }) {
                            st.insert(
                                "ephemeralContainerStatuses".to_string(),
                                Value::Array(eph_statuses),
                            );
                        }
                    }
                    if let Err(msg) = validate_pod_security_standards(
                        store,
                        ns,
                        &pod_obj,
                        state.config.multi_tenancy_isolation,
                        state.config.default_pod_security_level,
                        &state.config.pod_security_exempt_namespaces,
                    ) {
                        let err = k8s_status_error(403, "Forbidden", &msg);
                        return json_value_response(
                            StatusCode::FORBIDDEN,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                    if let Err(msg) = validate_mountable_secrets(store, ns, &pod_obj) {
                        let err = k8s_status_error(403, "Forbidden", &msg);
                        return json_value_response(
                            StatusCode::FORBIDDEN,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                    if let Err((code, msg)) =
                        validate_k8s_security_invariants("v1", "pods", &pod_obj)
                    {
                        let status =
                            StatusCode::from_u16(code).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY);
                        let reason = if code == 403 { "Forbidden" } else { "Invalid" };
                        let err = k8s_status_error(code, reason, &msg);
                        return json_value_response(status, &err, version, keep_alive);
                    }
                    crate::pod_bridge::sync_ephemeral_container_specs(
                        &state.store,
                        ns,
                        name,
                        &pod_obj,
                        state.listen_port,
                    );
                }
            } else if let Some(new_containers) = incoming
                .get("spec")
                .and_then(|s| s.get("containers"))
                .and_then(Value::as_array)
            {
                // /resize updates container resources in spec and reflects them in status.containerStatuses
                if let Some(spec_containers) = pod_obj
                    .get_mut("spec")
                    .and_then(|s| s.get_mut("containers"))
                    .and_then(Value::as_array_mut)
                {
                    for nc in new_containers {
                        if let Some(cname) = nc.get("name").and_then(Value::as_str)
                            && let Some(new_res) = nc.get("resources")
                            && let Some(sc) = spec_containers
                                .iter_mut()
                                .find(|c| c.get("name").and_then(Value::as_str) == Some(cname))
                            && let Some(scm) = sc.as_object_mut()
                        {
                            scm.insert("resources".to_string(), new_res.clone());
                        }
                    }
                }
                let updated_spec_containers = pod_obj
                    .get("spec")
                    .and_then(|s| s.get("containers"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                if let Some(c_statuses) = pod_obj
                    .get_mut("status")
                    .and_then(|s| s.get_mut("containerStatuses"))
                    .and_then(Value::as_array_mut)
                {
                    for cs in c_statuses {
                        if let Some(cname) = cs.get("name").and_then(Value::as_str)
                            && let Some(sc) = updated_spec_containers
                                .iter()
                                .find(|c| c.get("name").and_then(Value::as_str) == Some(cname))
                        {
                            crate::pod_bridge::enrich_container_status_resources(cs, sc);
                        }
                    }
                }
            }
            bump_generation(&mut pod_obj);
            let encoded = serde_json::to_vec(&pod_obj).unwrap_or_default();
            let rec = match store.put(key.into_bytes(), encoded) {
                Ok(rec) => rec,
                Err(err) => return store_write_error_response(&err, version, keep_alive),
            };
            set_resource_version(&mut pod_obj, rec.revision);
            sync_after_write(&state, "v1", "pods", Some(ns), name, &pod_obj);
            return json_value_response(StatusCode::OK, &pod_obj, version, keep_alive);
        }
        if route.group == "v1" && route.plural == "pods" && sub == "eviction" {
            if method != Method::POST {
                let err = k8s_status_error(405, "MethodNotAllowed", "method not allowed");
                return json_value_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    &err,
                    version,
                    keep_alive,
                );
            }
            let mut dry_run = match parse_dry_run(&query) {
                Ok(v) => v,
                Err(msg) => {
                    let err = k8s_status_error(400, "BadRequest", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            if !body_bytes.is_empty()
                && let Ok(ev_body) = decode_request_body(
                    content_type.as_deref(),
                    &body_bytes,
                    "policy/v1",
                    "Eviction",
                )
                && ev_body
                    .get("deleteOptions")
                    .and_then(|d| d.get("dryRun"))
                    .and_then(Value::as_array)
                    .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("All")))
            {
                dry_run = true;
            }
            let (Some(ns), Some(name)) = (route.namespace, route.name) else {
                let err = k8s_status_error(
                    400,
                    "BadRequest",
                    "namespace and pod name are required for /eviction",
                );
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            };
            let key = storage_key("v1", "pods", Some(ns), name);
            let Some(existing_entry) = store.get(key.as_bytes()) else {
                let err = k8s_status_error(404, "NotFound", &format!("pods \"{name}\" not found"));
                return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
            };
            let mut pod_obj: Value =
                serde_json::from_slice(&existing_entry.value).unwrap_or_else(|_| json!({}));
            if let Err(msg) = check_pod_eviction_allowed(store, ns, &pod_obj) {
                let mut err = k8s_status_error(429, "TooManyRequests", &msg);
                if let Some(root) = err.as_object_mut() {
                    root.insert(
                        "details".to_string(),
                        json!({
                            "causes": [{
                                "reason": "DisruptionBudget",
                                "message": msg
                            }]
                        }),
                    );
                }
                return json_value_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    &err,
                    version,
                    keep_alive,
                );
            }
            if !dry_run {
                let ts = rfc3339_now();
                record_pod_disruption(store, ns, &pod_obj, name, &ts);
                if has_finalizers(&pod_obj) {
                    set_deletion_timestamp(&mut pod_obj, &ts);
                    if let Some(root) = pod_obj.as_object_mut() {
                        let status = root
                            .entry("status".to_string())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Some(stm) = status.as_object_mut() {
                            let conds = stm
                                .entry("conditions".to_string())
                                .or_insert_with(|| Value::Array(Vec::new()));
                            if let Some(arr) = conds.as_array_mut() {
                                arr.retain(|c| {
                                    c.get("type").and_then(Value::as_str)
                                        != Some("DisruptionTarget")
                                });
                                arr.push(json!({
                                    "type": "DisruptionTarget",
                                    "status": "True",
                                    "reason": "EvictionByEvictionAPI",
                                    "message": "Eviction API: evicting",
                                    "lastTransitionTime": ts,
                                }));
                            }
                        }
                    }
                    let encoded = serde_json::to_vec(&pod_obj).unwrap_or_default();
                    if let Err(err) = store.put(key.into_bytes(), encoded) {
                        return store_write_error_response(&err, version, keep_alive);
                    }
                } else {
                    if let Err(err) = store.delete(key.as_bytes()) {
                        return store_write_error_response(&err, version, keep_alive);
                    }
                    sync_after_delete(&state, "v1", "pods", Some(ns), name, &pod_obj, &ts);
                }
                reconcile_pdbs_in_namespace(store, ns);
            }
            let status = json!({
                "kind": "Status",
                "apiVersion": "v1",
                "metadata": {},
                "status": "Success",
                "details": { "name": name, "kind": "pods" }
            });
            return json_value_response(StatusCode::CREATED, &status, version, keep_alive);
        }
        if route.group == "v1" && route.plural == "serviceaccounts" && sub == "token" {
            if method != Method::POST {
                let err = k8s_status_error(405, "MethodNotAllowed", "method not allowed");
                return json_value_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    &err,
                    version,
                    keep_alive,
                );
            }
            let (Some(ns), Some(name)) = (route.namespace, route.name) else {
                let err = k8s_status_error(
                    400,
                    "BadRequest",
                    "namespace and serviceaccount name are required for /token",
                );
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            };
            let sa_key = storage_key("v1", "serviceaccounts", Some(ns), name);
            let Some(sa_entry) = store.get(sa_key.as_bytes()) else {
                let err = k8s_status_error(
                    404,
                    "NotFound",
                    &format!("serviceaccounts \"{name}\" not found"),
                );
                return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
            };
            let sa_obj: Value =
                serde_json::from_slice(&sa_entry.value).unwrap_or_else(|_| json!({}));
            let sa_uid = sa_obj
                .get("metadata")
                .and_then(|m| m.get("uid"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let req_body: Value = match decode_request_body(
                content_type.as_deref(),
                &body_bytes,
                "authentication.k8s.io/v1",
                "TokenRequest",
            ) {
                Ok(v) => v,
                Err(e) => {
                    let err = k8s_status_error(400, "BadRequest", &e.to_string());
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            return match build_token_request_response_with_store(
                Some(store),
                &state.token_signer,
                ns,
                name,
                sa_uid,
                &req_body,
            ) {
                Ok(resp) => json_value_response(StatusCode::CREATED, &resp, version, keep_alive),
                Err(msg) => {
                    let err = k8s_status_error(422, "Invalid", &msg);
                    json_value_response(StatusCode::UNPROCESSABLE_ENTITY, &err, version, keep_alive)
                }
            };
        }
        if route.group == "certificates.k8s.io/v1"
            && route.plural == "certificatesigningrequests"
            && sub == "approval"
        {
            let Some(name) = route.name else {
                let err =
                    k8s_status_error(400, "BadRequest", "resource name is required for /approval");
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            };
            let key = storage_key(&storage_group, route.plural, None, name);
            return match method.as_str() {
                "GET" => match store.get(key.as_bytes()) {
                    Some(e) => json_bytes_response(
                        StatusCode::OK,
                        Bytes::copy_from_slice(trim_ascii_bytes(&e.value)),
                        version,
                        keep_alive,
                    ),
                    None => {
                        let err = k8s_status_error(
                            404,
                            "NotFound",
                            &format!("certificatesigningrequests \"{name}\" not found"),
                        );
                        json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive)
                    }
                },
                "PUT" => {
                    let incoming: Value = match decode_request_body(
                        content_type.as_deref(),
                        &body_bytes,
                        &meta.api_version,
                        &meta.kind,
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            let err = k8s_status_error(400, "BadRequest", &e.to_string());
                            return json_value_response(
                                StatusCode::BAD_REQUEST,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                    };
                    let Some(existing) = store.get(key.as_bytes()) else {
                        let err = k8s_status_error(
                            404,
                            "NotFound",
                            &format!("certificatesigningrequests \"{name}\" not found"),
                        );
                        return json_value_response(
                            StatusCode::NOT_FOUND,
                            &err,
                            version,
                            keep_alive,
                        );
                    };
                    let mut obj: Value =
                        serde_json::from_slice(&existing.value).unwrap_or_else(|_| json!({}));
                    if let Some(conds) = incoming
                        .get("status")
                        .and_then(|s| s.get("conditions"))
                        .cloned()
                        && let Some(root) = obj.as_object_mut()
                    {
                        let status = root
                            .entry("status".to_string())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Some(smap) = status.as_object_mut() {
                            smap.insert("conditions".to_string(), conds);
                        }
                    }
                    if let Some(in_md) = incoming.get("metadata").and_then(Value::as_object)
                        && let Some(obj_md) = obj.get_mut("metadata").and_then(Value::as_object_mut)
                    {
                        if let Some(ann) = in_md.get("annotations") {
                            obj_md.insert("annotations".to_string(), ann.clone());
                        }
                        if let Some(lbls) = in_md.get("labels") {
                            obj_md.insert("labels".to_string(), lbls.clone());
                        }
                    }
                    set_resource_version(&mut obj, store.status().revision + 1);
                    let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                    match store.put(key.into_bytes(), encoded) {
                        Ok(rec) => set_resource_version(&mut obj, rec.revision),
                        Err(err) => return store_write_error_response(&err, version, keep_alive),
                    }
                    json_value_response(StatusCode::OK, &obj, version, keep_alive)
                }
                "PATCH" => {
                    let patch_kind = match PatchKind::from_content_type(content_type.as_deref()) {
                        Ok(k) => k,
                        Err(msg) => {
                            let err = k8s_status_error(415, "UnsupportedMediaType", &msg);
                            return json_value_response(
                                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                    };
                    let incoming = match parse_patch_payload(patch_kind, &body_bytes) {
                        Ok(v) => v,
                        Err(msg) => {
                            let err = k8s_status_error(400, "BadRequest", &msg);
                            return json_value_response(
                                StatusCode::BAD_REQUEST,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                    };
                    let Some(existing) = store.get(key.as_bytes()) else {
                        let err = k8s_status_error(
                            404,
                            "NotFound",
                            &format!("certificatesigningrequests \"{name}\" not found"),
                        );
                        return json_value_response(
                            StatusCode::NOT_FOUND,
                            &err,
                            version,
                            keep_alive,
                        );
                    };
                    let mut obj: Value =
                        serde_json::from_slice(&existing.value).unwrap_or_else(|_| json!({}));
                    let mut candidate = obj.clone();
                    match patch_kind {
                        PatchKind::JsonPatch => {
                            let Some(ops) = incoming.as_array() else {
                                let err = k8s_status_error(
                                    400,
                                    "BadRequest",
                                    "JSON Patch body must be an array",
                                );
                                return json_value_response(
                                    StatusCode::BAD_REQUEST,
                                    &err,
                                    version,
                                    keep_alive,
                                );
                            };
                            if let Err(msg) =
                                crate::admission::apply_json_patch(&mut candidate, ops)
                            {
                                let err = k8s_status_error(422, "Invalid", &msg);
                                return json_value_response(
                                    StatusCode::UNPROCESSABLE_ENTITY,
                                    &err,
                                    version,
                                    keep_alive,
                                );
                            }
                        }
                        PatchKind::MergePatch => apply_merge_patch(&mut candidate, &incoming),
                        PatchKind::StrategicMergePatch => {
                            apply_strategic_merge_patch(&mut candidate, &incoming);
                        }
                        PatchKind::ApplyJson | PatchKind::ApplyYaml => {
                            let field_manager =
                                query.get("fieldManager").map(String::as_str).unwrap_or("");
                            let force = query.get("force").is_some_and(|v| v == "true" || v == "1");
                            if let Err(e) = apply_server_side(
                                &mut candidate,
                                &incoming,
                                &meta.api_version,
                                field_manager,
                                force,
                                Some("approval"),
                                &rfc3339_now(),
                            ) {
                                let (code, reason, msg) = match e {
                                    ApplyError::BadRequest(m) => {
                                        (StatusCode::BAD_REQUEST, "BadRequest", m)
                                    }
                                    ApplyError::Conflict(m) => {
                                        (StatusCode::CONFLICT, "Conflict", m)
                                    }
                                };
                                let err = k8s_status_error(code.as_u16(), reason, &msg);
                                return json_value_response(code, &err, version, keep_alive);
                            }
                        }
                    }
                    if let Some(conds) = candidate
                        .get("status")
                        .and_then(|s| s.get("conditions"))
                        .cloned()
                        && let Some(root) = obj.as_object_mut()
                    {
                        let status = root
                            .entry("status".to_string())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Some(smap) = status.as_object_mut() {
                            smap.insert("conditions".to_string(), conds);
                        }
                    }
                    if let Some(cand_md) = candidate.get("metadata").and_then(Value::as_object)
                        && let Some(obj_md) = obj.get_mut("metadata").and_then(Value::as_object_mut)
                    {
                        if let Some(ann) = cand_md.get("annotations") {
                            obj_md.insert("annotations".to_string(), ann.clone());
                        }
                        if let Some(lbls) = cand_md.get("labels") {
                            obj_md.insert("labels".to_string(), lbls.clone());
                        }
                    }
                    set_resource_version(&mut obj, store.status().revision + 1);
                    let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                    match store.put(key.into_bytes(), encoded) {
                        Ok(rec) => set_resource_version(&mut obj, rec.revision),
                        Err(err) => return store_write_error_response(&err, version, keep_alive),
                    }
                    json_value_response(StatusCode::OK, &obj, version, keep_alive)
                }
                _ => {
                    let err = k8s_status_error(405, "MethodNotAllowed", "method not allowed");
                    json_value_response(StatusCode::METHOD_NOT_ALLOWED, &err, version, keep_alive)
                }
            };
        }
        if sub == "scale" && meta.has_scale {
            let Some(name) = route.name else {
                let err =
                    k8s_status_error(400, "BadRequest", "resource name is required for /scale");
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            };
            let ns = if meta.namespaced {
                route.namespace
            } else {
                None
            };
            let key = storage_key(&storage_group, route.plural, ns, name);
            return match method.as_str() {
                "GET" => match store.get(key.as_bytes()) {
                    Some(e) => {
                        let obj: Value =
                            serde_json::from_slice(&e.value).unwrap_or_else(|_| json!({}));
                        let scale = build_scale_object(&obj, route.plural);
                        json_value_response(StatusCode::OK, &scale, version, keep_alive)
                    }
                    None => {
                        let err = k8s_status_error(
                            404,
                            "NotFound",
                            &format!("{} \"{name}\" not found", route.plural),
                        );
                        json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive)
                    }
                },
                "PUT" => {
                    let incoming: Value = match decode_request_body(
                        content_type.as_deref(),
                        &body_bytes,
                        "autoscaling/v1",
                        "Scale",
                    ) {
                        Ok(v) => v,
                        Err(e) => {
                            let err = k8s_status_error(400, "BadRequest", &e.to_string());
                            return json_value_response(
                                StatusCode::BAD_REQUEST,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                    };
                    let Some(existing) = store.get(key.as_bytes()) else {
                        let err = k8s_status_error(
                            404,
                            "NotFound",
                            &format!("{} \"{name}\" not found", route.plural),
                        );
                        return json_value_response(
                            StatusCode::NOT_FOUND,
                            &err,
                            version,
                            keep_alive,
                        );
                    };
                    let mut obj: Value =
                        serde_json::from_slice(&existing.value).unwrap_or_else(|_| json!({}));
                    if let Err(msg) =
                        check_resource_version_conflict(existing.mod_revision, &obj, &incoming)
                    {
                        let err = k8s_status_error(409, "Conflict", &msg);
                        return json_value_response(
                            StatusCode::CONFLICT,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                    let new_replicas = match extract_scale_replicas(&incoming) {
                        Ok(n) => n,
                        Err(msg) => {
                            let err = k8s_status_error(422, "Invalid", &msg);
                            return json_value_response(
                                StatusCode::UNPROCESSABLE_ENTITY,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                    };
                    let old_replicas = obj
                        .get("spec")
                        .and_then(|s| s.get("replicas"))
                        .and_then(Value::as_i64);
                    if let Some(root) = obj.as_object_mut() {
                        let spec = root
                            .entry("spec".to_string())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Some(s) = spec.as_object_mut() {
                            s.insert("replicas".to_string(), json!(new_replicas));
                        }
                    }
                    if old_replicas != Some(new_replicas) {
                        bump_generation(&mut obj);
                    }
                    set_resource_version(&mut obj, store.status().revision + 1);
                    let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                    match store.put(key.as_bytes().to_vec(), encoded) {
                        Ok(rec) => set_resource_version(&mut obj, rec.revision),
                        Err(err) => return store_write_error_response(&err, version, keep_alive),
                    }
                    sync_after_write(&state, &route.group, route.plural, ns, name, &obj);
                    let latest = store
                        .get(key.as_bytes())
                        .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                        .unwrap_or(obj);
                    let scale = build_scale_object(&latest, route.plural);
                    json_value_response(StatusCode::OK, &scale, version, keep_alive)
                }
                "PATCH" => {
                    let patch_kind = match PatchKind::from_content_type(content_type.as_deref()) {
                        Ok(k) => k,
                        Err(msg) => {
                            let err = k8s_status_error(415, "UnsupportedMediaType", &msg);
                            return json_value_response(
                                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                    };
                    let incoming = match parse_patch_payload(patch_kind, &body_bytes) {
                        Ok(v) => v,
                        Err(msg) => {
                            let err = k8s_status_error(400, "BadRequest", &msg);
                            return json_value_response(
                                StatusCode::BAD_REQUEST,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                    };
                    let Some(existing) = store.get(key.as_bytes()) else {
                        let err = k8s_status_error(
                            404,
                            "NotFound",
                            &format!("{} \"{name}\" not found", route.plural),
                        );
                        return json_value_response(
                            StatusCode::NOT_FOUND,
                            &err,
                            version,
                            keep_alive,
                        );
                    };
                    let mut obj: Value =
                        serde_json::from_slice(&existing.value).unwrap_or_else(|_| json!({}));
                    let mut scale_obj = build_scale_object(&obj, route.plural);
                    if patch_kind.is_apply() {
                        let field_manager =
                            query.get("fieldManager").map(String::as_str).unwrap_or("");
                        let force = query.get("force").is_some_and(|v| v == "true" || v == "1");
                        let ts = rfc3339_now();
                        if let Err(e) = apply_server_side(
                            &mut scale_obj,
                            &incoming,
                            "autoscaling/v1",
                            field_manager,
                            force,
                            Some("scale"),
                            &ts,
                        ) {
                            let (status, reason, msg) = match e {
                                ApplyError::BadRequest(m) => {
                                    (StatusCode::BAD_REQUEST, "BadRequest", m)
                                }
                                ApplyError::Conflict(m) => (StatusCode::CONFLICT, "Conflict", m),
                            };
                            let err = k8s_status_error(status.as_u16(), reason, &msg);
                            return json_value_response(status, &err, version, keep_alive);
                        }
                    } else if patch_kind == PatchKind::JsonPatch {
                        let Some(ops) = incoming.as_array() else {
                            let err = k8s_status_error(
                                400,
                                "BadRequest",
                                "JSON Patch payload must be an array of operations",
                            );
                            return json_value_response(
                                StatusCode::BAD_REQUEST,
                                &err,
                                version,
                                keep_alive,
                            );
                        };
                        if let Err(msg) = crate::admission::apply_json_patch(&mut scale_obj, ops) {
                            let err = k8s_status_error(422, "Invalid", &msg);
                            return json_value_response(
                                StatusCode::UNPROCESSABLE_ENTITY,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                    } else {
                        match patch_kind {
                            PatchKind::MergePatch => apply_merge_patch(&mut scale_obj, &incoming),
                            PatchKind::StrategicMergePatch => {
                                apply_strategic_merge_patch(&mut scale_obj, &incoming);
                            }
                            PatchKind::JsonPatch | PatchKind::ApplyYaml | PatchKind::ApplyJson => {}
                        }
                    }
                    let new_replicas = match extract_scale_replicas(&scale_obj) {
                        Ok(n) => n,
                        Err(msg) => {
                            let err = k8s_status_error(422, "Invalid", &msg);
                            return json_value_response(
                                StatusCode::UNPROCESSABLE_ENTITY,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                    };
                    let old_replicas = obj
                        .get("spec")
                        .and_then(|s| s.get("replicas"))
                        .and_then(Value::as_i64);
                    if let Some(root) = obj.as_object_mut() {
                        let spec = root
                            .entry("spec".to_string())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if let Some(s) = spec.as_object_mut() {
                            s.insert("replicas".to_string(), json!(new_replicas));
                        }
                    }
                    if old_replicas != Some(new_replicas) {
                        bump_generation(&mut obj);
                    }
                    set_resource_version(&mut obj, store.status().revision + 1);
                    let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                    match store.put(key.as_bytes().to_vec(), encoded) {
                        Ok(rec) => set_resource_version(&mut obj, rec.revision),
                        Err(err) => return store_write_error_response(&err, version, keep_alive),
                    }
                    sync_after_write(&state, &route.group, route.plural, ns, name, &obj);
                    let latest = store
                        .get(key.as_bytes())
                        .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                        .unwrap_or(obj);
                    let scale = build_scale_object(&latest, route.plural);
                    json_value_response(StatusCode::OK, &scale, version, keep_alive)
                }
                _ => {
                    let err = k8s_status_error(405, "MethodNotAllowed", "method not allowed");
                    json_value_response(StatusCode::METHOD_NOT_ALLOWED, &err, version, keep_alive)
                }
            };
        }
        if sub != "status" || !meta.has_status {
            let err = k8s_status_error(
                404,
                "NotFound",
                &format!("subresource {sub} not found for {}", route.plural),
            );
            return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
        }
        let Some(name) = route.name else {
            let err = k8s_status_error(400, "BadRequest", "resource name is required for /status");
            return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
        };
        let ns = if meta.namespaced {
            route.namespace
        } else {
            None
        };
        let key = storage_key(&storage_group, route.plural, ns, name);
        return match method.as_str() {
            "GET" => match store.get(key.as_bytes()) {
                Some(e) => {
                    let raw = trim_ascii_bytes(&e.value);
                    if let Some(av) = crd_version_override
                        && let Ok(mut obj) = serde_json::from_slice::<Value>(raw)
                    {
                        if let Some(m) = obj.as_object_mut() {
                            m.insert("apiVersion".to_string(), Value::String(av.to_string()));
                        }
                        return json_value_response(StatusCode::OK, &obj, version, keep_alive);
                    }
                    if is_json_object(raw) {
                        json_bytes_response(
                            StatusCode::OK,
                            Bytes::copy_from_slice(raw),
                            version,
                            keep_alive,
                        )
                    } else {
                        json_bytes_response(
                            StatusCode::OK,
                            Bytes::from_static(b"null"),
                            version,
                            keep_alive,
                        )
                    }
                }
                None => {
                    let err = k8s_status_error(
                        404,
                        "NotFound",
                        &format!("{} \"{name}\" not found", route.plural),
                    );
                    json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive)
                }
            },
            "PUT" => {
                let dry_run = match parse_dry_run(&query) {
                    Ok(v) => v,
                    Err(msg) => {
                        let err = k8s_status_error(400, "BadRequest", &msg);
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                };
                let incoming: Value = match decode_request_body(
                    content_type.as_deref(),
                    &body_bytes,
                    &meta.api_version,
                    &meta.kind,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = k8s_status_error(400, "BadRequest", &e.to_string());
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                };
                let Some(existing) = store.get(key.as_bytes()) else {
                    let err = k8s_status_error(
                        404,
                        "NotFound",
                        &format!("{} \"{name}\" not found", route.plural),
                    );
                    return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
                };
                let mut obj: Value =
                    serde_json::from_slice(&existing.value).unwrap_or_else(|_| json!({}));
                if let Err(msg) =
                    check_resource_version_conflict(existing.mod_revision, &obj, &incoming)
                {
                    let err = k8s_status_error(409, "Conflict", &msg);
                    return json_value_response(StatusCode::CONFLICT, &err, version, keep_alive);
                }
                if let Some(root) = obj.as_object_mut() {
                    match incoming.get("status") {
                        Some(s) if !s.is_null() => {
                            root.insert("status".to_string(), s.clone());
                        }
                        _ => {
                            root.remove("status");
                        }
                    }
                }
                if route.group == "v1" && route.plural == "nodes" {
                    sync_node_extended_resources(&mut obj);
                }
                set_resource_version(&mut obj, store.status().revision + 1);
                if dry_run {
                    return json_value_response(StatusCode::OK, &obj, version, keep_alive);
                }
                let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                match store.put(key.into_bytes(), encoded) {
                    Ok(rec) => set_resource_version(&mut obj, rec.revision),
                    Err(err) => return store_write_error_response(&err, version, keep_alive),
                }
                if route.group == "v1" && route.plural == "nodes" {
                    crate::pod_bridge::schedule_pending_pods(
                        store,
                        &state.token_signer,
                        state.listen_port,
                    );
                }
                if route.group == "v1"
                    && route.plural == "pods"
                    && let Some(ns_name) = ns
                {
                    let ts = rfc3339_now();
                    on_pod_changed(store, &state.config.endpoint_registry, ns_name, &obj, &ts);
                    reconcile_pdbs_in_namespace(store, ns_name);
                    reconcile_resource_quotas(store, ns_name);
                    reconcile_on_pod_event(
                        store,
                        &state.config.endpoint_registry,
                        ns_name,
                        &obj,
                        &ts,
                    );
                }
                if route.group == "v1"
                    && route.plural == "resourcequotas"
                    && let Some(ns_name) = ns
                {
                    let rq_store = Arc::clone(&state.store);
                    let rq_ns = ns_name.to_string();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        reconcile_resource_quotas(&rq_store, &rq_ns);
                    });
                }
                if route.plural == "podcertificaterequests"
                    && let Some(ns_name) = ns
                {
                    mirror_cert_resource_between_apis(
                        store,
                        &route.group,
                        "podcertificaterequests",
                        Some(ns_name),
                        name,
                        &obj,
                    );
                    schedule_pending_pods(store, &state.token_signer, state.listen_port);
                    refresh_namespace_pod_volumes(
                        store,
                        &state.token_signer,
                        state.listen_port,
                        ns_name,
                    );
                }
                json_value_response(StatusCode::OK, &obj, version, keep_alive)
            }
            "PATCH" => {
                let dry_run = match parse_dry_run(&query) {
                    Ok(v) => v,
                    Err(msg) => {
                        let err = k8s_status_error(400, "BadRequest", &msg);
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                };
                let patch_kind = match PatchKind::from_content_type(content_type.as_deref()) {
                    Ok(k) => k,
                    Err(msg) => {
                        let err = k8s_status_error(415, "UnsupportedMediaType", &msg);
                        return json_value_response(
                            StatusCode::UNSUPPORTED_MEDIA_TYPE,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                };
                let incoming = match parse_patch_payload(patch_kind, &body_bytes) {
                    Ok(v) => v,
                    Err(msg) => {
                        let err = k8s_status_error(400, "BadRequest", &msg);
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                };
                let Some(existing) = store.get(key.as_bytes()) else {
                    let err = k8s_status_error(
                        404,
                        "NotFound",
                        &format!("{} \"{name}\" not found", route.plural),
                    );
                    return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
                };
                let mut obj: Value =
                    serde_json::from_slice(&existing.value).unwrap_or_else(|_| json!({}));
                if patch_kind.is_apply() {
                    let field_manager = query.get("fieldManager").map(String::as_str).unwrap_or("");
                    let force = query.get("force").is_some_and(|v| v == "true" || v == "1");
                    let mut status_only = Map::new();
                    if let Some(s) = incoming.get("status") {
                        status_only.insert("status".to_string(), s.clone());
                    }
                    if let Some(md) = incoming.get("metadata").and_then(Value::as_object) {
                        let mut md_sub = Map::new();
                        if let Some(ann) = md.get("annotations") {
                            md_sub.insert("annotations".to_string(), ann.clone());
                        }
                        if let Some(lbl) = md.get("labels") {
                            md_sub.insert("labels".to_string(), lbl.clone());
                        }
                        if !md_sub.is_empty() {
                            status_only.insert("metadata".to_string(), Value::Object(md_sub));
                        }
                    }
                    let ts = rfc3339_now();
                    if let Err(e) = apply_server_side(
                        &mut obj,
                        &Value::Object(status_only),
                        &meta.api_version,
                        field_manager,
                        force,
                        Some("status"),
                        &ts,
                    ) {
                        let (status, reason, msg) = match e {
                            ApplyError::BadRequest(m) => (StatusCode::BAD_REQUEST, "BadRequest", m),
                            ApplyError::Conflict(m) => (StatusCode::CONFLICT, "Conflict", m),
                        };
                        let err = k8s_status_error(status.as_u16(), reason, &msg);
                        return json_value_response(status, &err, version, keep_alive);
                    }
                } else if patch_kind == PatchKind::JsonPatch {
                    let Some(ops) = incoming.as_array() else {
                        let err = k8s_status_error(
                            400,
                            "BadRequest",
                            "JSON Patch payload must be an array of operations",
                        );
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    };
                    let mut candidate = obj.clone();
                    if let Err(msg) = crate::admission::apply_json_patch(&mut candidate, ops) {
                        let err = k8s_status_error(422, "Invalid", &msg);
                        return json_value_response(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                    if let Some(root) = obj.as_object_mut() {
                        match candidate.get("status") {
                            Some(s) if !s.is_null() => {
                                root.insert("status".to_string(), s.clone());
                            }
                            _ => {
                                root.remove("status");
                            }
                        }
                        if let Some(cand_md) = candidate.get("metadata").and_then(Value::as_object)
                            && let Some(dst_md) = root
                                .entry("metadata".to_string())
                                .or_insert_with(|| Value::Object(Map::new()))
                                .as_object_mut()
                        {
                            for k in ["annotations", "labels"] {
                                if let Some(v) = cand_md.get(k) {
                                    if v.is_null() {
                                        dst_md.remove(k);
                                    } else {
                                        dst_md.insert(k.to_string(), v.clone());
                                    }
                                }
                            }
                        }
                    }
                } else if let Some(root) = obj.as_object_mut() {
                    if let Some(status_patch) = incoming.get("status") {
                        if status_patch.is_null() {
                            root.remove("status");
                        } else {
                            let target = root
                                .entry("status".to_string())
                                .or_insert_with(|| Value::Object(Map::new()));
                            match patch_kind {
                                PatchKind::MergePatch => apply_merge_patch(target, status_patch),
                                PatchKind::StrategicMergePatch => {
                                    apply_strategic_merge_patch(target, status_patch);
                                }
                                PatchKind::JsonPatch
                                | PatchKind::ApplyYaml
                                | PatchKind::ApplyJson => {}
                            }
                        }
                    }
                    if let Some(md_patch) = incoming.get("metadata").and_then(Value::as_object) {
                        let mut filtered = Map::new();
                        for k in ["annotations", "labels"] {
                            if let Some(v) = md_patch.get(k) {
                                filtered.insert(k.to_string(), v.clone());
                            }
                        }
                        if !filtered.is_empty() {
                            let dst_md = root
                                .entry("metadata".to_string())
                                .or_insert_with(|| Value::Object(Map::new()));
                            let patch_val = Value::Object(filtered);
                            match patch_kind {
                                PatchKind::MergePatch => apply_merge_patch(dst_md, &patch_val),
                                PatchKind::StrategicMergePatch => {
                                    apply_strategic_merge_patch(dst_md, &patch_val);
                                }
                                PatchKind::JsonPatch
                                | PatchKind::ApplyYaml
                                | PatchKind::ApplyJson => {}
                            }
                        }
                    }
                }
                if route.group == "v1" && route.plural == "nodes" {
                    sync_node_extended_resources(&mut obj);
                }
                set_resource_version(&mut obj, store.status().revision + 1);
                if dry_run {
                    return json_value_response(StatusCode::OK, &obj, version, keep_alive);
                }
                let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                match store.put(key.into_bytes(), encoded) {
                    Ok(rec) => set_resource_version(&mut obj, rec.revision),
                    Err(err) => return store_write_error_response(&err, version, keep_alive),
                }
                if route.group == "v1" && route.plural == "nodes" {
                    crate::pod_bridge::schedule_pending_pods(
                        store,
                        &state.token_signer,
                        state.listen_port,
                    );
                }
                if route.group == "v1"
                    && route.plural == "pods"
                    && let Some(ns_name) = ns
                {
                    let ts = rfc3339_now();
                    on_pod_changed(store, &state.config.endpoint_registry, ns_name, &obj, &ts);
                    reconcile_pdbs_in_namespace(store, ns_name);
                    reconcile_resource_quotas(store, ns_name);
                    reconcile_on_pod_event(
                        store,
                        &state.config.endpoint_registry,
                        ns_name,
                        &obj,
                        &ts,
                    );
                }
                if route.group == "v1"
                    && route.plural == "resourcequotas"
                    && let Some(ns_name) = ns
                {
                    let rq_store = Arc::clone(&state.store);
                    let rq_ns = ns_name.to_string();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        reconcile_resource_quotas(&rq_store, &rq_ns);
                    });
                }
                if route.plural == "podcertificaterequests"
                    && let Some(ns_name) = ns
                {
                    mirror_cert_resource_between_apis(
                        store,
                        &route.group,
                        "podcertificaterequests",
                        Some(ns_name),
                        name,
                        &obj,
                    );
                    schedule_pending_pods(store, &state.token_signer, state.listen_port);
                    refresh_namespace_pod_volumes(
                        store,
                        &state.token_signer,
                        state.listen_port,
                        ns_name,
                    );
                }
                json_value_response(StatusCode::OK, &obj, version, keep_alive)
            }
            _ => {
                let err = k8s_status_error(405, "MethodNotAllowed", "method not allowed");
                json_value_response(StatusCode::METHOD_NOT_ALLOWED, &err, version, keep_alive)
            }
        };
    }

    match (method.as_str(), route.name) {
        ("GET", None) => {
            let prefix = storage_prefix(&storage_group, route.plural, route.namespace);
            let selector = query.get("labelSelector").map(String::as_str).unwrap_or("");
            let field_selector = query.get("fieldSelector").map(String::as_str).unwrap_or("");
            let limit: Option<usize> = match query.get("limit") {
                Some(raw_limit) if !raw_limit.is_empty() => match raw_limit.parse::<usize>() {
                    Ok(n) if n > 0 => Some(n),
                    _ => {
                        let err =
                            k8s_status_error(400, "BadRequest", "limit must be a positive integer");
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                },
                _ => None,
            };
            let now_secs = current_unix_secs();
            let rev = store.status().revision;
            let (continue_rv, start_offset, continue_last_key): (
                Option<u64>,
                usize,
                Option<String>,
            ) = match query.get("continue") {
                Some(tok) if !tok.is_empty() => match decode_continue_token_full(tok) {
                    Ok(ct) => {
                        if is_continue_token_expired(&ct, now_secs, continue_token_ttl_secs()) {
                            let resume_tok = encode_continue_token_with_key(
                                rev,
                                ct.offset,
                                ct.last_key,
                                now_secs,
                            );
                            let err = json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "metadata": {
                                    "continue": resume_tok,
                                },
                                "status": "Failure",
                                "message": "The provided continue parameter is too old to display a consistent list result. You can start a new list without the continue parameter, or use the continue token in this response to retrieve the remainder of the results. Continuing with the provided token results in an inconsistent list - objects that were created, modified, or deleted between the time the first chunk was returned and now may show up in the list.",
                                "reason": "Expired",
                                "code": 410,
                            });
                            return json_value_response(
                                StatusCode::GONE,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                        (Some(ct.rv), ct.offset, ct.last_key)
                    }
                    Err(msg) => {
                        let err = k8s_status_error(410, "Expired", &msg);
                        return json_value_response(StatusCode::GONE, &err, version, keep_alive);
                    }
                },
                _ => (None, 0, None),
            };
            let entries = store.list_prefix(prefix.as_bytes());
            let wants_table = accepts_table(accept_header.as_deref());
            let crd_read_entry = state.crds.lookup_entry(&route.group, route.plural);
            let crd_read_schema = crd_read_entry.as_ref().and_then(|e| e.schema.clone());
            let crd_conv_wh = crd_read_entry
                .as_ref()
                .and_then(|e| e.conversion_webhook.clone());

            // Fast path: no pagination, no table rendering, no selectors, no CRD defaulting/conversion.
            if limit.is_none()
                && start_offset == 0
                && continue_last_key.is_none()
                && !wants_table
                && selector.is_empty()
                && field_selector.is_empty()
                && crd_read_schema.is_none()
                && crd_version_override.is_none()
                && crd_conv_wh.is_none()
            {
                let approx_len = 128 + entries.iter().map(|e| e.value.len() + 1).sum::<usize>();
                let mut buf = Vec::with_capacity(approx_len);
                buf.extend_from_slice(br#"{"apiVersion":""#);
                buf.extend_from_slice(meta.api_version.as_bytes());
                buf.extend_from_slice(br#"","kind":""#);
                buf.extend_from_slice(meta.list_kind.as_bytes());
                buf.extend_from_slice(br#"","metadata":{"resourceVersion":""#);
                buf.extend_from_slice(rev.to_string().as_bytes());
                buf.extend_from_slice(br#""},"items":["#);
                let mut first = true;
                for e in &entries {
                    let raw = trim_ascii_bytes(&e.value);
                    if is_json_object(raw) {
                        if !first {
                            buf.push(b',');
                        }
                        first = false;
                        buf.extend_from_slice(raw);
                    }
                }
                buf.extend_from_slice(b"]}");
                return json_bytes_response(StatusCode::OK, Bytes::from(buf), version, keep_alive);
            }

            let mut raw_objs: Vec<Value> = Vec::with_capacity(entries.len());
            for e in &entries {
                let raw = trim_ascii_bytes(&e.value);
                if let Ok(obj) = serde_json::from_slice::<Value>(raw)
                    && obj.is_object()
                {
                    raw_objs.push(obj);
                }
            }
            if let Some(ref conv_wh) = crd_conv_wh {
                let mut to_convert_idx = Vec::new();
                let mut to_convert_objs = Vec::new();
                for (idx, obj) in raw_objs.iter().enumerate() {
                    let cur_av = obj.get("apiVersion").and_then(Value::as_str).unwrap_or("");
                    if cur_av != route.group.as_str() {
                        to_convert_idx.push(idx);
                        to_convert_objs.push(obj.clone());
                    }
                }
                if !to_convert_objs.is_empty() {
                    match call_conversion_webhook(
                        conv_wh,
                        &route.group,
                        to_convert_objs,
                        Some(store),
                    )
                    .await
                    {
                        Ok(converted) if converted.len() == to_convert_idx.len() => {
                            for (idx, conv_obj) in to_convert_idx.into_iter().zip(converted) {
                                raw_objs[idx] = conv_obj;
                            }
                        }
                        Ok(converted) => {
                            let err = k8s_status_error(
                                500,
                                "InternalError",
                                &format!(
                                    "conversion webhook returned {} objects, expected {}",
                                    converted.len(),
                                    to_convert_idx.len()
                                ),
                            );
                            return json_value_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                        Err(msg) => {
                            let err = k8s_status_error(
                                500,
                                "InternalError",
                                &format!("conversion webhook failed: {msg}"),
                            );
                            return json_value_response(
                                StatusCode::INTERNAL_SERVER_ERROR,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                    }
                }
            }
            let mut matched: Vec<Value> = Vec::with_capacity(raw_objs.len());
            for mut obj in raw_objs {
                if crd_conv_wh.is_none()
                    && let Some(av) = crd_version_override
                    && let Some(m) = obj.as_object_mut()
                {
                    m.insert("apiVersion".to_string(), Value::String(av.to_string()));
                }
                if let Some(ref schema) = crd_read_schema {
                    apply_schema_defaults(&mut obj, schema);
                }
                if (selector.is_empty() || matches_label_selector(&obj, selector))
                    && (field_selector.is_empty() || matches_field_selector(&obj, field_selector))
                {
                    matched.push(obj);
                }
            }

            let item_sort_key = |obj: &Value| -> String {
                let m = obj.get("metadata");
                let ns = m
                    .and_then(|v| v.get("namespace"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let name = m
                    .and_then(|v| v.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if ns.is_empty() {
                    name.to_string()
                } else {
                    format!("{ns}/{name}")
                }
            };
            let effective_start = if let Some(ref last_key) = continue_last_key {
                matched
                    .iter()
                    .position(|obj| item_sort_key(obj).as_str() > last_key.as_str())
                    .unwrap_or(matched.len())
            } else {
                if start_offset > matched.len() {
                    let err = k8s_status_error(
                        410,
                        "Expired",
                        "the continue parameter passed is beyond the end of the collection",
                    );
                    return json_value_response(StatusCode::GONE, &err, version, keep_alive);
                }
                start_offset
            };

            let total = matched.len();
            let list_rv = continue_rv.unwrap_or(rev);
            let end_offset = match limit {
                Some(n) if n > 0 => (effective_start + n).min(total),
                _ => total,
            };
            let page = &matched[effective_start..end_offset];
            let (next_continue, remaining_count) = if end_offset < total {
                let last_key = page.last().map(item_sort_key);
                (
                    Some(encode_continue_token_with_key(
                        list_rv, end_offset, last_key, now_secs,
                    )),
                    Some(total - end_offset),
                )
            } else {
                (None, None)
            };

            if wants_table {
                let table = build_table_response(
                    Some(&meta.kind),
                    page,
                    list_rv,
                    next_continue.as_deref(),
                    remaining_count,
                );
                return json_value_response(StatusCode::OK, &table, version, keep_alive);
            }

            let mut list_meta = Map::new();
            list_meta.insert(
                "resourceVersion".to_string(),
                Value::String(list_rv.to_string()),
            );
            if let Some(tok) = next_continue {
                list_meta.insert("continue".to_string(), Value::String(tok));
            }
            if let Some(rem) = remaining_count {
                list_meta.insert("remainingItemCount".to_string(), json!(rem));
            }
            let list_resp = json!({
                "apiVersion": meta.api_version,
                "kind": meta.list_kind,
                "metadata": Value::Object(list_meta),
                "items": page,
            });
            json_value_response(StatusCode::OK, &list_resp, version, keep_alive)
        }
        ("GET", Some(name)) => {
            let ns = if meta.namespaced {
                route.namespace
            } else {
                None
            };
            let key = storage_key(&storage_group, route.plural, ns, name);
            match store.get(key.as_bytes()) {
                Some(e) => {
                    let raw = trim_ascii_bytes(&e.value);
                    let crd_read_entry = state.crds.lookup_entry(&route.group, route.plural);
                    let crd_read_schema = crd_read_entry
                        .as_ref()
                        .and_then(|entry| entry.schema.clone());
                    let crd_conv_wh = crd_read_entry
                        .as_ref()
                        .and_then(|entry| entry.conversion_webhook.clone());
                    if let Some(ref conv_wh) = crd_conv_wh
                        && let Ok(mut obj) = serde_json::from_slice::<Value>(raw)
                    {
                        let cur_av = obj.get("apiVersion").and_then(Value::as_str).unwrap_or("");
                        if cur_av != route.group.as_str() {
                            match call_conversion_webhook(
                                conv_wh,
                                &route.group,
                                vec![obj.clone()],
                                Some(store),
                            )
                            .await
                            {
                                Ok(mut converted) if !converted.is_empty() => {
                                    obj = converted.remove(0);
                                }
                                Ok(_) => {
                                    let err = k8s_status_error(
                                        500,
                                        "InternalError",
                                        "conversion webhook returned no objects",
                                    );
                                    return json_value_response(
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        &err,
                                        version,
                                        keep_alive,
                                    );
                                }
                                Err(msg) => {
                                    let err = k8s_status_error(
                                        500,
                                        "InternalError",
                                        &format!("conversion webhook failed: {msg}"),
                                    );
                                    return json_value_response(
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        &err,
                                        version,
                                        keep_alive,
                                    );
                                }
                            }
                        }
                        if let Some(ref schema) = crd_read_schema {
                            apply_schema_defaults(&mut obj, schema);
                        }
                        if accepts_table(accept_header.as_deref()) {
                            let table = build_table_response(
                                Some(&meta.kind),
                                &[obj],
                                store.status().revision,
                                None,
                                None,
                            );
                            return json_value_response(
                                StatusCode::OK,
                                &table,
                                version,
                                keep_alive,
                            );
                        }
                        return json_value_response(StatusCode::OK, &obj, version, keep_alive);
                    }
                    if accepts_table(accept_header.as_deref()) {
                        let mut obj: Value =
                            serde_json::from_slice(raw).unwrap_or_else(|_| json!({}));
                        if let Some(ref schema) = crd_read_schema {
                            apply_schema_defaults(&mut obj, schema);
                        }
                        let table = build_table_response(
                            Some(&meta.kind),
                            &[obj],
                            store.status().revision,
                            None,
                            None,
                        );
                        return json_value_response(StatusCode::OK, &table, version, keep_alive);
                    }
                    if (crd_read_schema.is_some() || crd_version_override.is_some())
                        && let Ok(mut obj) = serde_json::from_slice::<Value>(raw)
                    {
                        if let Some(av) = crd_version_override
                            && let Some(m) = obj.as_object_mut()
                        {
                            m.insert("apiVersion".to_string(), Value::String(av.to_string()));
                        }
                        if let Some(ref schema) = crd_read_schema {
                            apply_schema_defaults(&mut obj, schema);
                        }
                        return json_value_response(StatusCode::OK, &obj, version, keep_alive);
                    }
                    if is_json_object(raw) {
                        json_bytes_response(
                            StatusCode::OK,
                            Bytes::copy_from_slice(raw),
                            version,
                            keep_alive,
                        )
                    } else {
                        json_bytes_response(
                            StatusCode::OK,
                            Bytes::from_static(b"null"),
                            version,
                            keep_alive,
                        )
                    }
                }
                None => {
                    let err = k8s_status_error(
                        404,
                        "NotFound",
                        &format!("{} \"{name}\" not found", route.plural),
                    );
                    json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive)
                }
            }
        }
        ("POST", None) => {
            let is_review_endpoint = (route.group == "authentication.k8s.io/v1"
                && route.plural == "tokenreviews")
                || (route.group == "authorization.k8s.io/v1"
                    && matches!(
                        route.plural,
                        "subjectaccessreviews"
                            | "selfsubjectaccessreviews"
                            | "localsubjectaccessreviews"
                            | "selfsubjectrulesreviews"
                    ));
            if is_review_endpoint && accepts_only_table(accept_header.as_deref()) {
                let err = k8s_status_error(
                    406,
                    "NotAcceptable",
                    "only the following media types are accepted: application/json, application/vnd.kubernetes.protobuf",
                );
                return json_value_response(StatusCode::NOT_ACCEPTABLE, &err, version, keep_alive);
            }
            if route.group == "authentication.k8s.io/v1" && route.plural == "tokenreviews" {
                let review_body: Value = match decode_request_body(
                    content_type.as_deref(),
                    &body_bytes,
                    &meta.api_version,
                    &meta.kind,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = k8s_status_error(400, "BadRequest", &e.to_string());
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                };
                let oidc = state.config.auth.as_ref().and_then(|a| a.oidc.as_deref());
                return match evaluate_token_review_with_oidc(
                    &state.token_signer,
                    oidc,
                    &review_body,
                )
                .await
                {
                    Ok(resp) => {
                        json_value_response(StatusCode::CREATED, &resp, version, keep_alive)
                    }
                    Err(msg) => {
                        let err = k8s_status_error(400, "BadRequest", &msg);
                        json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive)
                    }
                };
            }
            if route.group == "authorization.k8s.io/v1" && route.plural == "selfsubjectrulesreviews"
            {
                let review_body: Value = match decode_request_body(
                    content_type.as_deref(),
                    &body_bytes,
                    &meta.api_version,
                    &meta.kind,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = k8s_status_error(400, "BadRequest", &e.to_string());
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                };
                let rbac = state
                    .config
                    .auth
                    .as_ref()
                    .map(|a| &a.rbac)
                    .unwrap_or(&state.default_rbac);
                return match evaluate_self_subject_rules_review(rbac, &caller_subject, &review_body)
                {
                    Ok(resp) => {
                        json_value_response(StatusCode::CREATED, &resp, version, keep_alive)
                    }
                    Err(msg) => {
                        let err = k8s_status_error(400, "BadRequest", &msg);
                        json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive)
                    }
                };
            }
            if route.group == "authorization.k8s.io/v1"
                && matches!(
                    route.plural,
                    "subjectaccessreviews"
                        | "selfsubjectaccessreviews"
                        | "localsubjectaccessreviews"
                )
            {
                let review_body: Value = match decode_request_body(
                    content_type.as_deref(),
                    &body_bytes,
                    &meta.api_version,
                    &meta.kind,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = k8s_status_error(400, "BadRequest", &e.to_string());
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                };
                let rbac = state
                    .config
                    .auth
                    .as_ref()
                    .map(|a| &a.rbac)
                    .unwrap_or(&state.default_rbac);
                let url_ns = if route.plural == "localsubjectaccessreviews" {
                    route.namespace
                } else {
                    None
                };
                return match evaluate_subject_access_review(
                    rbac,
                    Some(&state.store),
                    &caller_subject,
                    &caller_groups,
                    &review_body,
                    &meta.kind,
                    url_ns,
                ) {
                    Ok(resp) => {
                        json_value_response(StatusCode::CREATED, &resp, version, keep_alive)
                    }
                    Err(msg) => {
                        let err = k8s_status_error(400, "BadRequest", &msg);
                        json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive)
                    }
                };
            }
            let dry_run = match parse_dry_run(&query) {
                Ok(v) => v,
                Err(msg) => {
                    let err = k8s_status_error(400, "BadRequest", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let mut obj: Value = match decode_request_body(
                content_type.as_deref(),
                &body_bytes,
                &meta.api_version,
                &meta.kind,
            ) {
                Ok(v) => v,
                Err(e) => {
                    let err = k8s_status_error(400, "BadRequest", &e.to_string());
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let crd_entry = state.crds.lookup_entry(&route.group, route.plural);
            let crd_schema_arg = crd_entry.as_ref().map(|e| e.schema.as_ref());
            if let Err(msg) = validate_strict_fields(
                &query,
                &obj,
                &meta,
                if content_type
                    .as_deref()
                    .is_some_and(|ct| ct.contains("protobuf"))
                {
                    None
                } else {
                    Some(&body_bytes)
                },
                crd_schema_arg,
                false,
            ) {
                let err = k8s_status_error(400, "BadRequest", &msg);
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            }
            if let Some(Some(schema)) = crd_schema_arg {
                prune_unknown_fields(&mut obj, schema);
                apply_schema_defaults(&mut obj, schema);
                if let Err(msg) = validate_cr_against_schema(&obj, schema, "") {
                    let err = k8s_status_error(422, "Invalid", &msg);
                    return json_value_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &err,
                        version,
                        keep_alive,
                    );
                }
            }
            let ns = if meta.namespaced {
                if let Some(url_ns) = route.namespace
                    && let Some(body_ns) = obj
                        .get("metadata")
                        .and_then(|m| m.get("namespace"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    && body_ns != url_ns
                {
                    let err = k8s_status_error(
                        400,
                        "BadRequest",
                        &format!(
                            "the namespace of the object ({body_ns}) does not match the namespace sent on the request ({url_ns})"
                        ),
                    );
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
                Some(route.namespace.unwrap_or("default"))
            } else {
                None
            };
            let mut name = obj
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if name.is_empty() {
                let gen_prefix = obj
                    .get("metadata")
                    .and_then(|m| m.get("generateName"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if gen_prefix.is_empty() {
                    let err = k8s_status_error(400, "BadRequest", "metadata.name is required");
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
                for _ in 0..16 {
                    let candidate = generate_k8s_name(&gen_prefix);
                    let candidate_key = storage_key(&storage_group, route.plural, ns, &candidate);
                    if store.get(candidate_key.as_bytes()).is_none() {
                        name = candidate;
                        break;
                    }
                }
                if name.is_empty() {
                    name = generate_k8s_name(&gen_prefix);
                }
            }
            let key = storage_key(&storage_group, route.plural, ns, &name);
            if store.get(key.as_bytes()).is_some() {
                let err = k8s_status_error(
                    409,
                    "AlreadyExists",
                    &format!("{} \"{name}\" already exists", route.plural),
                );
                return json_value_response(StatusCode::CONFLICT, &err, version, keep_alive);
            }
            if let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
                m.insert("generation".to_string(), json!(1));
            }
            enrich_object(&mut obj, &meta, ns, &name, store.status().revision + 1);
            let (adm_group, adm_ver) = split_group_version(&route.group);
            let adm_req = AdmissionRequest {
                uid: format!("create-{}-{}", store.status().revision + 1, name),
                operation: AdmissionOperation::Create,
                group: adm_group,
                version: adm_ver,
                resource: route.plural.to_string(),
                namespace: ns.map(str::to_string),
                name: name.clone(),
                object: obj,
                old_object: None,
                user_info: admission_caller_user_info(
                    &caller_subject,
                    &caller_groups,
                    &caller_uid,
                    &caller_extra,
                ),
            };
            obj = match state
                .admission
                .admit_with_store(adm_req, Some(&state.store))
                .await
            {
                AdmissionDecision::Allow { mutated_object } => mutated_object,
                AdmissionDecision::Deny {
                    message,
                    status_code,
                    reason,
                } => {
                    let err = k8s_status_error(status_code, &reason, &message);
                    let code = StatusCode::from_u16(status_code).unwrap_or(StatusCode::FORBIDDEN);
                    return json_value_response(code, &err, version, keep_alive);
                }
            };
            if lookup_builtin_resource(&route.group, route.plural).is_none()
                && let Some(schema) = state
                    .crds
                    .lookup_entry(&route.group, route.plural)
                    .and_then(|e| e.schema)
            {
                prune_unknown_fields(&mut obj, &schema);
            }
            if route.group == "v1" && route.plural == "pods" {
                apply_pod_container_defaults(&mut obj);
            }
            if route.group == "v1"
                && let Err(msg) = validate_configmap_or_secret(route.plural, &obj, None)
            {
                let err = k8s_status_error(422, "Invalid", &msg);
                return json_value_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &err,
                    version,
                    keep_alive,
                );
            }
            if route.group == "v1" && route.plural == "pods" {
                if let Err(msg) =
                    validate_pod_sysctls(&obj).and_then(|()| validate_pod_certificate_volumes(&obj))
                {
                    let err = k8s_status_error(422, "Invalid", &msg);
                    return json_value_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &err,
                        version,
                        keep_alive,
                    );
                }
                if let Err(msg) = validate_and_apply_runtime_class(store, &mut obj) {
                    let err = k8s_status_error(403, "Forbidden", &msg);
                    return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
                }
                inject_service_account_automount(store, ns.unwrap_or("default"), &mut obj);
                if let Err(msg) = resolve_pod_priority(store, &mut obj) {
                    let err = k8s_status_error(403, "Forbidden", &msg);
                    return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
                }
                if let Some(ns_name) = ns {
                    apply_pod_security_defaults(
                        &mut obj,
                        ns_name,
                        state.config.default_seccomp_runtime_default,
                        state.config.default_user_namespaces,
                        &state.config.pod_security_exempt_namespaces,
                    );
                }
                if let Some(ns_name) = ns
                    && let Err(msg) = validate_pod_security_standards(
                        store,
                        ns_name,
                        &obj,
                        state.config.multi_tenancy_isolation,
                        state.config.default_pod_security_level,
                        &state.config.pod_security_exempt_namespaces,
                    )
                {
                    let err = k8s_status_error(403, "Forbidden", &msg);
                    return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
                }
                if let Some(ns_name) = ns
                    && let Err(msg) = validate_mountable_secrets(store, ns_name, &obj)
                {
                    let err = k8s_status_error(403, "Forbidden", &msg);
                    return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
                }
                if let Some(ns_name) = ns
                    && let Err(msg) = apply_and_validate_limit_ranges(store, ns_name, &mut obj)
                {
                    let err = k8s_status_error(403, "Forbidden", &msg);
                    return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
                }
                let qos = crate::pod_bridge::compute_pod_qos_class(&obj);
                if let Some(root) = obj.as_object_mut() {
                    let st = root
                        .entry("status".to_string())
                        .or_insert_with(|| json!({}));
                    if let Some(stm) = st.as_object_mut() {
                        stm.insert("qosClass".to_string(), Value::String(qos.to_string()));
                    }
                }
            }
            if let Err((code, msg)) =
                validate_k8s_security_invariants(&route.group, route.plural, &obj)
            {
                let status = StatusCode::from_u16(code).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY);
                let reason = if code == 403 { "Forbidden" } else { "Invalid" };
                let err = k8s_status_error(code, reason, &msg);
                return json_value_response(status, &err, version, keep_alive);
            }
            if route.group == "v1"
                && route.plural == "persistentvolumeclaims"
                && let Some(ns_name) = ns
                && let Err(msg) = apply_and_validate_pvc_limit_ranges(store, ns_name, &mut obj)
            {
                let err = k8s_status_error(403, "Forbidden", &msg);
                return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
            }
            if let Some(ns_name) = ns
                && let Err(msg) =
                    check_resource_quota(store, ns_name, &route.group, route.plural, &obj)
            {
                let err = k8s_status_error(403, "Forbidden", &msg);
                return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
            }
            if route.group == "v1" && route.plural == "namespaces" {
                let has_phase = obj
                    .get("status")
                    .and_then(|s| s.get("phase"))
                    .and_then(Value::as_str)
                    .is_some_and(|p| !p.is_empty());
                if !has_phase {
                    set_namespace_phase(&mut obj, "Active");
                }
                let has_spec_fins = obj.get("spec").and_then(|s| s.get("finalizers")).is_some();
                if !has_spec_fins && let Some(root) = obj.as_object_mut() {
                    let spec = root
                        .entry("spec".to_string())
                        .or_insert_with(|| Value::Object(Map::new()));
                    if let Some(sm) = spec.as_object_mut() {
                        sm.insert("finalizers".to_string(), json!(["kubernetes"]));
                    }
                }
            }
            if route.group == "v1" && route.plural == "persistentvolumeclaims" {
                let has_phase = obj
                    .get("status")
                    .and_then(|s| s.get("phase"))
                    .and_then(Value::as_str)
                    .is_some_and(|p| !p.is_empty());
                if !has_phase && let Some(root) = obj.as_object_mut() {
                    let st = root
                        .entry("status".to_string())
                        .or_insert_with(|| json!({}));
                    if let Some(stm) = st.as_object_mut() {
                        stm.insert("phase".to_string(), Value::String("Pending".to_string()));
                    }
                }
            }
            if route.group == "v1" && route.plural == "persistentvolumes" {
                let has_phase = obj
                    .get("status")
                    .and_then(|s| s.get("phase"))
                    .and_then(Value::as_str)
                    .is_some_and(|p| !p.is_empty());
                if !has_phase && let Some(root) = obj.as_object_mut() {
                    let st = root
                        .entry("status".to_string())
                        .or_insert_with(|| json!({}));
                    if let Some(stm) = st.as_object_mut() {
                        stm.insert("phase".to_string(), Value::String("Available".to_string()));
                    }
                }
            }
            if dry_run {
                return json_value_response(StatusCode::CREATED, &obj, version, keep_alive);
            }
            if (route.group == ADMISSION_GROUP_VERSION
                || route.group == ADMISSION_BETA_GROUP_VERSION)
                && let Err(msg) = state.admission.upsert_from_object(route.plural, &obj)
            {
                let err = k8s_status_error(422, "Invalid", &msg);
                return json_value_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &err,
                    version,
                    keep_alive,
                );
            }
            if route.group == CRD_GROUP_VERSION && route.plural == CRD_PLURAL {
                let crd_name_for_mig = obj
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let prev_storage = crd_name_for_mig
                    .as_deref()
                    .and_then(|n| state.crds.storage_version_for_crd_name(n));
                if let Err(msg) = state.crds.upsert_from_crd(&obj) {
                    let err = k8s_status_error(400, "Invalid", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
                if let (Some((old_gv, plural)), Some(new_name)) =
                    (prev_storage, crd_name_for_mig.as_deref())
                    && let Some((new_gv, _)) = state.crds.storage_version_for_crd_name(new_name)
                {
                    migrate_crd_storage_version(store, &old_gv, &new_gv, &plural);
                }
                let ts = rfc3339_now();
                populate_crd_status(&mut obj, &ts);
            }
            if route.group == "apiregistration.k8s.io/v1" && route.plural == "apiservices" {
                let has_conds = obj
                    .get("status")
                    .and_then(|s| s.get("conditions"))
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                if !has_conds && let Some(root) = obj.as_object_mut() {
                    let ts = rfc3339_now();
                    root.insert(
                        "status".to_string(),
                        json!({
                            "conditions": [{
                                "type": "Available",
                                "status": "True",
                                "lastTransitionTime": ts,
                                "reason": "Passed",
                                "message": "all checks passed"
                            }]
                        }),
                    );
                }
            }
            if route.group == "v1" && route.plural == "services" {
                state.net_allocator.allocate_for_service(&mut obj);
            }
            let encoded = if crd_version_override.is_some() {
                let conv_wh = state
                    .crds
                    .lookup_entry(&route.group, route.plural)
                    .and_then(|e| e.conversion_webhook);
                if let Some(ref wh) = conv_wh {
                    let cur_av = obj.get("apiVersion").and_then(Value::as_str).unwrap_or("");
                    if cur_av != storage_group.as_ref() {
                        match call_conversion_webhook(
                            wh,
                            storage_group.as_ref(),
                            vec![obj.clone()],
                            Some(store),
                        )
                        .await
                        {
                            Ok(mut converted) if !converted.is_empty() => {
                                serde_json::to_vec(&converted.remove(0)).unwrap_or_default()
                            }
                            Ok(_) => {
                                let err = k8s_status_error(
                                    500,
                                    "InternalError",
                                    "conversion webhook returned no objects",
                                );
                                return json_value_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    &err,
                                    version,
                                    keep_alive,
                                );
                            }
                            Err(msg) => {
                                let err = k8s_status_error(
                                    500,
                                    "InternalError",
                                    &format!("conversion webhook failed: {msg}"),
                                );
                                return json_value_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    &err,
                                    version,
                                    keep_alive,
                                );
                            }
                        }
                    } else {
                        serde_json::to_vec(&obj).unwrap_or_default()
                    }
                } else {
                    let mut storage_obj = obj.clone();
                    if let Some(m) = storage_obj.as_object_mut() {
                        m.insert(
                            "apiVersion".to_string(),
                            Value::String(storage_group.as_ref().to_string()),
                        );
                    }
                    serde_json::to_vec(&storage_obj).unwrap_or_default()
                }
            } else {
                serde_json::to_vec(&obj).unwrap_or_default()
            };
            let is_crd = route.group == CRD_GROUP_VERSION && route.plural == CRD_PLURAL;
            let rec = match store.put(key.clone().into_bytes(), encoded.clone()) {
                Ok(rec) => rec,
                Err(err) => return store_write_error_response(&err, version, keep_alive),
            };
            let post_rev = rec.revision;
            set_resource_version(&mut obj, rec.revision);
            if is_crd && post_rev > 0 {
                // Emit a follow-up MODIFIED watch event carrying Established=True shortly after
                // POST returns so clients opening a watch either from the POST resourceVersion or
                // without a resourceVersion (e.g., CreateNewV1CustomResourceDefinitionWatchUnsafe)
                // reliably observe CRD establishment.
                let delayed_store = Arc::clone(&state.store);
                let delayed_key = key.into_bytes();
                let delayed_encoded = encoded;
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    if let Some(cur) = delayed_store.get(&delayed_key)
                        && cur.mod_revision == post_rev
                    {
                        let _ = delayed_store.put(delayed_key, delayed_encoded);
                    }
                });
            }
            if route.group == "v1" && route.plural == "namespaces" {
                ensure_default_service_account(store, &name);
                ensure_kube_root_ca_configmap(store, &name);
            }
            sync_after_write(&state, &route.group, route.plural, ns, &name, &obj);
            json_value_response(StatusCode::CREATED, &obj, version, keep_alive)
        }
        ("PUT", Some(name)) => {
            let dry_run = match parse_dry_run(&query) {
                Ok(v) => v,
                Err(msg) => {
                    let err = k8s_status_error(400, "BadRequest", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let mut obj: Value = match decode_request_body(
                content_type.as_deref(),
                &body_bytes,
                &meta.api_version,
                &meta.kind,
            ) {
                Ok(v) => v,
                Err(e) => {
                    let err = k8s_status_error(400, "BadRequest", &e.to_string());
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let crd_entry = state.crds.lookup_entry(&route.group, route.plural);
            let crd_schema_arg = crd_entry.as_ref().map(|e| e.schema.as_ref());
            if let Err(msg) = validate_strict_fields(
                &query,
                &obj,
                &meta,
                if content_type
                    .as_deref()
                    .is_some_and(|ct| ct.contains("protobuf"))
                {
                    None
                } else {
                    Some(&body_bytes)
                },
                crd_schema_arg,
                false,
            ) {
                let err = k8s_status_error(400, "BadRequest", &msg);
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            }
            if let Some(Some(schema)) = crd_schema_arg {
                prune_unknown_fields(&mut obj, schema);
                apply_schema_defaults(&mut obj, schema);
                if let Err(msg) = validate_cr_against_schema(&obj, schema, "") {
                    let err = k8s_status_error(422, "Invalid", &msg);
                    return json_value_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &err,
                        version,
                        keep_alive,
                    );
                }
            }
            if let Some(body_name) = obj
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                && body_name != name
            {
                let err = k8s_status_error(
                    400,
                    "BadRequest",
                    &format!(
                        "the name of the object ({body_name}) does not match the name on the URL ({name})"
                    ),
                );
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            }
            let ns = if meta.namespaced {
                if let Some(url_ns) = route.namespace
                    && let Some(body_ns) = obj
                        .get("metadata")
                        .and_then(|m| m.get("namespace"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    && body_ns != url_ns
                {
                    let err = k8s_status_error(
                        400,
                        "BadRequest",
                        &format!(
                            "the namespace of the object ({body_ns}) does not match the namespace sent on the request ({url_ns})"
                        ),
                    );
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
                route.namespace
            } else {
                None
            };
            let key = storage_key(&storage_group, route.plural, ns, name);
            let Some(existing_entry) = store.get(key.as_bytes()) else {
                let err = k8s_status_error(
                    404,
                    "NotFound",
                    &format!("{} \"{name}\" not found", route.plural),
                );
                return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
            };
            let old_obj = serde_json::from_slice::<Value>(&existing_entry.value).ok();
            if let Some(ref old) = old_obj {
                if let Err(msg) =
                    check_resource_version_conflict(existing_entry.mod_revision, old, &obj)
                {
                    let err = k8s_status_error(409, "Conflict", &msg);
                    return json_value_response(StatusCode::CONFLICT, &err, version, keep_alive);
                }
                if let Some(old_md) = old.get("metadata").and_then(Value::as_object)
                    && let Some(md) = obj.as_object_mut().and_then(|r| {
                        r.entry("metadata".to_string())
                            .or_insert_with(|| Value::Object(Map::new()))
                            .as_object_mut()
                    })
                {
                    if let Some(uid) = old_md.get("uid") {
                        md.insert("uid".to_string(), uid.clone());
                    }
                    if let Some(ts) = old_md.get("creationTimestamp") {
                        md.insert("creationTimestamp".to_string(), ts.clone());
                    }
                    if let Some(dts) = old_md.get("deletionTimestamp") {
                        md.insert("deletionTimestamp".to_string(), dts.clone());
                    }
                    if let Some(gen_val) = old_md.get("generation") {
                        md.insert("generation".to_string(), gen_val.clone());
                    }
                }
                if meta.has_status
                    && let Some(root) = obj.as_object_mut()
                {
                    match old.get("status") {
                        Some(st) => {
                            root.insert("status".to_string(), st.clone());
                        }
                        None => {
                            root.remove("status");
                        }
                    }
                }
            }
            enrich_object(&mut obj, &meta, ns, name, store.status().revision + 1);
            let old_svc_type = if route.group == "v1" && route.plural == "services" {
                old_obj
                    .as_ref()
                    .and_then(|o| o.get("spec"))
                    .and_then(|s| s.get("type"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            } else {
                None
            };
            if route.group == "v1"
                && route.plural == "pods"
                && let Some(ref existing_pod) = old_obj
            {
                let old_containers = existing_pod
                    .get("spec")
                    .and_then(|s| s.get("containers"))
                    .and_then(Value::as_array);
                let new_containers = obj
                    .get("spec")
                    .and_then(|s| s.get("containers"))
                    .and_then(Value::as_array);
                let canonical_resources = |v: Option<&Value>| -> Value {
                    let Some(map) = v.and_then(Value::as_object) else {
                        return Value::Object(serde_json::Map::new());
                    };
                    let mut out = serde_json::Map::new();
                    for (k, val) in map {
                        match val {
                            Value::Null => {}
                            Value::Object(m) if m.is_empty() => {}
                            Value::Array(a) if a.is_empty() => {}
                            other => {
                                out.insert(k.clone(), other.clone());
                            }
                        }
                    }
                    Value::Object(out)
                };
                if let (Some(old_cs), Some(new_cs)) = (old_containers, new_containers) {
                    for new_c in new_cs {
                        let cname = new_c.get("name").and_then(Value::as_str).unwrap_or("");
                        if let Some(old_c) = old_cs
                            .iter()
                            .find(|c| c.get("name").and_then(Value::as_str) == Some(cname))
                            && canonical_resources(old_c.get("resources"))
                                != canonical_resources(new_c.get("resources"))
                        {
                            let err = k8s_status_error(
                                422,
                                "Invalid",
                                &format!(
                                    "Pod \"{name}\" is invalid: spec: Forbidden: pod updates may not change container resources directly"
                                ),
                            );
                            return json_value_response(
                                StatusCode::UNPROCESSABLE_ENTITY,
                                &err,
                                version,
                                keep_alive,
                            );
                        }
                    }
                }
            }
            if route.group == "v1"
                && let Err(msg) = validate_configmap_or_secret(route.plural, &obj, old_obj.as_ref())
            {
                let err = k8s_status_error(422, "Invalid", &msg);
                return json_value_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &err,
                    version,
                    keep_alive,
                );
            }
            if route.group == "scheduling.k8s.io/v1"
                && route.plural == "priorityclasses"
                && let Err(msg) = validate_priority_class_update(&obj, old_obj.as_ref())
            {
                let err = k8s_status_error(422, "Invalid", &msg);
                return json_value_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &err,
                    version,
                    keep_alive,
                );
            }
            if route.group == "v1" && route.plural == "pods" {
                apply_pod_container_defaults(&mut obj);
                if let Some(ns_name) = ns {
                    apply_pod_security_defaults(
                        &mut obj,
                        ns_name,
                        state.config.default_seccomp_runtime_default,
                        state.config.default_user_namespaces,
                        &state.config.pod_security_exempt_namespaces,
                    );
                    if let Err(msg) = validate_pod_security_standards(
                        store,
                        ns_name,
                        &obj,
                        state.config.multi_tenancy_isolation,
                        state.config.default_pod_security_level,
                        &state.config.pod_security_exempt_namespaces,
                    ) {
                        let err = k8s_status_error(403, "Forbidden", &msg);
                        return json_value_response(
                            StatusCode::FORBIDDEN,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                    if let Err(msg) = validate_mountable_secrets(store, ns_name, &obj) {
                        let err = k8s_status_error(403, "Forbidden", &msg);
                        return json_value_response(
                            StatusCode::FORBIDDEN,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                    if let Err(msg) = apply_and_validate_limit_ranges(store, ns_name, &mut obj) {
                        let err = k8s_status_error(403, "Forbidden", &msg);
                        return json_value_response(
                            StatusCode::FORBIDDEN,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                }
            }
            if let Err((code, msg)) =
                validate_k8s_security_invariants(&route.group, route.plural, &obj)
            {
                let status = StatusCode::from_u16(code).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY);
                let reason = if code == 403 { "Forbidden" } else { "Invalid" };
                let err = k8s_status_error(code, reason, &msg);
                return json_value_response(status, &err, version, keep_alive);
            }
            if route.group == "v1"
                && route.plural == "persistentvolumeclaims"
                && let Some(ns_name) = ns
                && let Err(msg) = apply_and_validate_pvc_limit_ranges(store, ns_name, &mut obj)
            {
                let err = k8s_status_error(403, "Forbidden", &msg);
                return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
            }
            if let Some(ns_name) = ns
                && let Err(msg) = check_resource_quota_with_existing(
                    store,
                    ns_name,
                    &route.group,
                    route.plural,
                    &obj,
                    old_obj.as_ref(),
                )
            {
                let err = k8s_status_error(403, "Forbidden", &msg);
                return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
            }
            let old_spec_for_gen = old_obj.as_ref().and_then(|o| o.get("spec")).cloned();
            let old_del_for_gen = old_obj
                .as_ref()
                .and_then(|o| o.get("metadata"))
                .and_then(|m| m.get("deletionTimestamp"))
                .cloned();
            let (adm_group, adm_ver) = split_group_version(&route.group);
            let adm_req = AdmissionRequest {
                uid: format!("update-{}-{}", store.status().revision + 1, name),
                operation: AdmissionOperation::Update,
                group: adm_group,
                version: adm_ver,
                resource: route.plural.to_string(),
                namespace: ns.map(str::to_string),
                name: name.to_string(),
                object: obj,
                old_object: old_obj,
                user_info: admission_caller_user_info(
                    &caller_subject,
                    &caller_groups,
                    &caller_uid,
                    &caller_extra,
                ),
            };
            obj = match state
                .admission
                .admit_with_store(adm_req, Some(&state.store))
                .await
            {
                AdmissionDecision::Allow { mutated_object } => mutated_object,
                AdmissionDecision::Deny {
                    message,
                    status_code,
                    reason,
                } => {
                    let err = k8s_status_error(status_code, &reason, &message);
                    let code = StatusCode::from_u16(status_code).unwrap_or(StatusCode::FORBIDDEN);
                    return json_value_response(code, &err, version, keep_alive);
                }
            };
            if lookup_builtin_resource(&route.group, route.plural).is_none()
                && let Some(schema) = state
                    .crds
                    .lookup_entry(&route.group, route.plural)
                    .and_then(|e| e.schema)
            {
                prune_unknown_fields(&mut obj, &schema);
            }
            if route.group == "v1" && route.plural == "pods" {
                apply_pod_container_defaults(&mut obj);
            }
            let should_bump_gen =
                !optional_values_semantically_eq(old_spec_for_gen.as_ref(), obj.get("spec"))
                    || old_del_for_gen.as_ref()
                        != obj.get("metadata").and_then(|m| m.get("deletionTimestamp"));
            if dry_run {
                if should_bump_gen {
                    bump_generation(&mut obj);
                }
                return json_value_response(StatusCode::OK, &obj, version, keep_alive);
            }
            if (route.group == ADMISSION_GROUP_VERSION
                || route.group == ADMISSION_BETA_GROUP_VERSION)
                && let Err(msg) = state.admission.upsert_from_object(route.plural, &obj)
            {
                let err = k8s_status_error(422, "Invalid", &msg);
                return json_value_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &err,
                    version,
                    keep_alive,
                );
            }
            if route.group == CRD_GROUP_VERSION && route.plural == CRD_PLURAL {
                let crd_name_for_mig = obj
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let prev_storage = crd_name_for_mig
                    .as_deref()
                    .and_then(|n| state.crds.storage_version_for_crd_name(n));
                if let Err(msg) = state.crds.upsert_from_crd(&obj) {
                    let err = k8s_status_error(400, "Invalid", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
                if let (Some((old_gv, plural)), Some(new_name)) =
                    (prev_storage, crd_name_for_mig.as_deref())
                    && let Some((new_gv, _)) = state.crds.storage_version_for_crd_name(new_name)
                {
                    migrate_crd_storage_version(store, &old_gv, &new_gv, &plural);
                }
                let ts = rfc3339_now();
                populate_crd_status(&mut obj, &ts);
            }
            let has_active_fins = if route.group == "v1" && route.plural == "namespaces" {
                has_namespace_finalizers(&obj)
            } else {
                has_finalizers(&obj)
            };
            if has_deletion_timestamp(&obj) && !has_active_fins {
                let ts = rfc3339_now();
                let finalized = finalize_object_deletion(
                    &state,
                    &route.group,
                    route.plural,
                    ns,
                    name,
                    &key,
                    &mut obj,
                    &ts,
                );
                if finalized {
                    return json_value_response(StatusCode::OK, &obj, version, keep_alive);
                }
            }
            if route.group == "v1" && route.plural == "services" {
                state
                    .net_allocator
                    .allocate_for_service_update(old_svc_type.as_deref(), &mut obj);
            }
            if should_bump_gen {
                bump_generation(&mut obj);
            }
            let encoded = if crd_version_override.is_some() {
                let conv_wh = state
                    .crds
                    .lookup_entry(&route.group, route.plural)
                    .and_then(|e| e.conversion_webhook);
                if let Some(ref wh) = conv_wh {
                    let cur_av = obj.get("apiVersion").and_then(Value::as_str).unwrap_or("");
                    if cur_av != storage_group.as_ref() {
                        match call_conversion_webhook(
                            wh,
                            storage_group.as_ref(),
                            vec![obj.clone()],
                            Some(store),
                        )
                        .await
                        {
                            Ok(mut converted) if !converted.is_empty() => {
                                serde_json::to_vec(&converted.remove(0)).unwrap_or_default()
                            }
                            Ok(_) => {
                                let err = k8s_status_error(
                                    500,
                                    "InternalError",
                                    "conversion webhook returned no objects",
                                );
                                return json_value_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    &err,
                                    version,
                                    keep_alive,
                                );
                            }
                            Err(msg) => {
                                let err = k8s_status_error(
                                    500,
                                    "InternalError",
                                    &format!("conversion webhook failed: {msg}"),
                                );
                                return json_value_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    &err,
                                    version,
                                    keep_alive,
                                );
                            }
                        }
                    } else {
                        serde_json::to_vec(&obj).unwrap_or_default()
                    }
                } else {
                    let mut storage_obj = obj.clone();
                    if let Some(m) = storage_obj.as_object_mut() {
                        m.insert(
                            "apiVersion".to_string(),
                            Value::String(storage_group.as_ref().to_string()),
                        );
                    }
                    serde_json::to_vec(&storage_obj).unwrap_or_default()
                }
            } else {
                serde_json::to_vec(&obj).unwrap_or_default()
            };
            let rec = match store.put(key.into_bytes(), encoded) {
                Ok(rec) => rec,
                Err(err) => return store_write_error_response(&err, version, keep_alive),
            };
            set_resource_version(&mut obj, rec.revision);
            sync_after_write(&state, &route.group, route.plural, ns, name, &obj);
            json_value_response(StatusCode::OK, &obj, version, keep_alive)
        }
        ("PATCH", Some(name)) => {
            let dry_run = match parse_dry_run(&query) {
                Ok(v) => v,
                Err(msg) => {
                    let err = k8s_status_error(400, "BadRequest", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let patch_kind = match PatchKind::from_content_type(content_type.as_deref()) {
                Ok(k) => k,
                Err(msg) => {
                    let err = k8s_status_error(415, "UnsupportedMediaType", &msg);
                    return json_value_response(
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        &err,
                        version,
                        keep_alive,
                    );
                }
            };
            let patch = match parse_patch_payload(patch_kind, &body_bytes) {
                Ok(v) => v,
                Err(msg) => {
                    let err = k8s_status_error(400, "BadRequest", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let ns = if meta.namespaced {
                route.namespace
            } else {
                None
            };
            let key = storage_key(&storage_group, route.plural, ns, name);
            let existing = store.get(key.as_bytes());
            let mut created = false;
            let (old_obj, mut obj): (Option<Value>, Value) = match existing {
                Some(entry) => match serde_json::from_slice::<Value>(&entry.value) {
                    Ok(parsed) => (Some(parsed.clone()), parsed),
                    Err(_) => (None, json!({})),
                },
                None if patch_kind.is_apply() => {
                    created = true;
                    (None, json!({}))
                }
                None => {
                    let err = k8s_status_error(
                        404,
                        "NotFound",
                        &format!("{} \"{name}\" not found", route.plural),
                    );
                    return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
                }
            };
            match patch_kind {
                PatchKind::JsonPatch => {
                    let Some(ops) = patch.as_array() else {
                        let err = k8s_status_error(
                            400,
                            "BadRequest",
                            "JSON Patch payload must be an array of operations",
                        );
                        return json_value_response(
                            StatusCode::BAD_REQUEST,
                            &err,
                            version,
                            keep_alive,
                        );
                    };
                    if let Err(msg) = crate::admission::apply_json_patch(&mut obj, ops) {
                        let err = k8s_status_error(422, "Invalid", &msg);
                        return json_value_response(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                }
                PatchKind::MergePatch => apply_merge_patch(&mut obj, &patch),
                PatchKind::StrategicMergePatch => apply_strategic_merge_patch(&mut obj, &patch),
                PatchKind::ApplyYaml | PatchKind::ApplyJson => {
                    let field_manager = query.get("fieldManager").map(String::as_str).unwrap_or("");
                    let force = query.get("force").is_some_and(|v| v == "true" || v == "1");
                    let ts = rfc3339_now();
                    if let Err(e) = apply_server_side(
                        &mut obj,
                        &patch,
                        &meta.api_version,
                        field_manager,
                        force,
                        None,
                        &ts,
                    ) {
                        let (status, reason, msg) = match e {
                            ApplyError::BadRequest(m) => (StatusCode::BAD_REQUEST, "BadRequest", m),
                            ApplyError::Conflict(m) => (StatusCode::CONFLICT, "Conflict", m),
                        };
                        let err = k8s_status_error(status.as_u16(), reason, &msg);
                        return json_value_response(status, &err, version, keep_alive);
                    }
                }
            }
            if !created && let Some(ref old) = old_obj {
                if let Some(old_md) = old.get("metadata").and_then(Value::as_object)
                    && let Some(md) = obj.as_object_mut().and_then(|r| {
                        r.entry("metadata".to_string())
                            .or_insert_with(|| Value::Object(Map::new()))
                            .as_object_mut()
                    })
                {
                    if let Some(uid) = old_md.get("uid") {
                        md.insert("uid".to_string(), uid.clone());
                    }
                    if let Some(ts) = old_md.get("creationTimestamp") {
                        md.insert("creationTimestamp".to_string(), ts.clone());
                    }
                    if let Some(dts) = old_md.get("deletionTimestamp") {
                        md.insert("deletionTimestamp".to_string(), dts.clone());
                    }
                    if let Some(old_gen) = old_md.get("generation") {
                        md.insert("generation".to_string(), old_gen.clone());
                    }
                }
                if meta.has_status
                    && let Some(root) = obj.as_object_mut()
                {
                    match old.get("status") {
                        Some(st) => {
                            root.insert("status".to_string(), st.clone());
                        }
                        None => {
                            root.remove("status");
                        }
                    }
                }
            }
            enrich_object(&mut obj, &meta, ns, name, store.status().revision + 1);
            if route.group == "v1" && route.plural == "pods" {
                apply_pod_container_defaults(&mut obj);
                if let Some(ns_name) = ns {
                    apply_pod_security_defaults(
                        &mut obj,
                        ns_name,
                        state.config.default_seccomp_runtime_default,
                        state.config.default_user_namespaces,
                        &state.config.pod_security_exempt_namespaces,
                    );
                    if let Err(msg) = validate_pod_security_standards(
                        store,
                        ns_name,
                        &obj,
                        state.config.multi_tenancy_isolation,
                        state.config.default_pod_security_level,
                        &state.config.pod_security_exempt_namespaces,
                    ) {
                        let err = k8s_status_error(403, "Forbidden", &msg);
                        return json_value_response(
                            StatusCode::FORBIDDEN,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                    if let Err(msg) = validate_mountable_secrets(store, ns_name, &obj) {
                        let err = k8s_status_error(403, "Forbidden", &msg);
                        return json_value_response(
                            StatusCode::FORBIDDEN,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                    if let Err(msg) = apply_and_validate_limit_ranges(store, ns_name, &mut obj) {
                        let err = k8s_status_error(403, "Forbidden", &msg);
                        return json_value_response(
                            StatusCode::FORBIDDEN,
                            &err,
                            version,
                            keep_alive,
                        );
                    }
                }
            }
            if let Err((code, msg)) =
                validate_k8s_security_invariants(&route.group, route.plural, &obj)
            {
                let status = StatusCode::from_u16(code).unwrap_or(StatusCode::UNPROCESSABLE_ENTITY);
                let reason = if code == 403 { "Forbidden" } else { "Invalid" };
                let err = k8s_status_error(code, reason, &msg);
                return json_value_response(status, &err, version, keep_alive);
            }
            if route.group == "v1"
                && route.plural == "persistentvolumeclaims"
                && let Some(ns_name) = ns
                && let Err(msg) = apply_and_validate_pvc_limit_ranges(store, ns_name, &mut obj)
            {
                let err = k8s_status_error(403, "Forbidden", &msg);
                return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
            }
            if let Some(ns_name) = ns
                && let Err(msg) = check_resource_quota_with_existing(
                    store,
                    ns_name,
                    &route.group,
                    route.plural,
                    &obj,
                    old_obj.as_ref(),
                )
            {
                let err = k8s_status_error(403, "Forbidden", &msg);
                return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
            }
            let (adm_group, adm_ver) = split_group_version(&route.group);
            let old_svc_type = if route.group == "v1" && route.plural == "services" {
                old_obj
                    .as_ref()
                    .and_then(|o| o.get("spec"))
                    .and_then(|s| s.get("type"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            } else {
                None
            };
            let adm_op = if created {
                AdmissionOperation::Create
            } else {
                AdmissionOperation::Update
            };
            if route.group == "v1"
                && let Err(msg) = validate_configmap_or_secret(route.plural, &obj, old_obj.as_ref())
            {
                let err = k8s_status_error(422, "Invalid", &msg);
                return json_value_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &err,
                    version,
                    keep_alive,
                );
            }
            if route.group == "scheduling.k8s.io/v1"
                && route.plural == "priorityclasses"
                && let Err(msg) = validate_priority_class_update(&obj, old_obj.as_ref())
            {
                let err = k8s_status_error(422, "Invalid", &msg);
                return json_value_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &err,
                    version,
                    keep_alive,
                );
            }
            let old_spec_for_gen = old_obj.as_ref().and_then(|o| o.get("spec")).cloned();
            let old_del_for_gen = old_obj
                .as_ref()
                .and_then(|o| o.get("metadata"))
                .and_then(|m| m.get("deletionTimestamp"))
                .cloned();
            let adm_req = AdmissionRequest {
                uid: format!("patch-{}-{}", store.status().revision + 1, name),
                operation: adm_op,
                group: adm_group,
                version: adm_ver,
                resource: route.plural.to_string(),
                namespace: ns.map(str::to_string),
                name: name.to_string(),
                object: obj,
                old_object: old_obj,
                user_info: admission_caller_user_info(
                    &caller_subject,
                    &caller_groups,
                    &caller_uid,
                    &caller_extra,
                ),
            };
            obj = match state
                .admission
                .admit_with_store(adm_req, Some(&state.store))
                .await
            {
                AdmissionDecision::Allow { mutated_object } => mutated_object,
                AdmissionDecision::Deny {
                    message,
                    status_code,
                    reason,
                } => {
                    let err = k8s_status_error(status_code, &reason, &message);
                    let code = StatusCode::from_u16(status_code).unwrap_or(StatusCode::FORBIDDEN);
                    return json_value_response(code, &err, version, keep_alive);
                }
            };
            let crd_entry = state.crds.lookup_entry(&route.group, route.plural);
            let crd_schema_arg = crd_entry.as_ref().map(|e| e.schema.as_ref());
            if let Err(msg) = validate_strict_fields(
                &query,
                &obj,
                &meta,
                if content_type
                    .as_deref()
                    .is_some_and(|ct| ct.contains("protobuf"))
                {
                    None
                } else {
                    Some(&body_bytes)
                },
                crd_schema_arg,
                patch_kind.is_apply(),
            ) {
                let err = k8s_status_error(400, "BadRequest", &msg);
                return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
            }
            if let Some(Some(schema)) = crd_schema_arg {
                prune_unknown_fields(&mut obj, schema);
                apply_schema_defaults(&mut obj, schema);
                if let Err(msg) = validate_cr_against_schema(&obj, schema, "") {
                    let err = k8s_status_error(422, "Invalid", &msg);
                    return json_value_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &err,
                        version,
                        keep_alive,
                    );
                }
            }
            if route.group == "v1" && route.plural == "pods" {
                apply_pod_container_defaults(&mut obj);
            }
            let should_bump_gen = !created
                && (!optional_values_semantically_eq(old_spec_for_gen.as_ref(), obj.get("spec"))
                    || old_del_for_gen.as_ref()
                        != obj.get("metadata").and_then(|m| m.get("deletionTimestamp")));
            if dry_run {
                if should_bump_gen {
                    bump_generation(&mut obj);
                }
                let status_code = if created {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                };
                return json_value_response(status_code, &obj, version, keep_alive);
            }
            if (route.group == ADMISSION_GROUP_VERSION
                || route.group == ADMISSION_BETA_GROUP_VERSION)
                && let Err(msg) = state.admission.upsert_from_object(route.plural, &obj)
            {
                let err = k8s_status_error(422, "Invalid", &msg);
                return json_value_response(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &err,
                    version,
                    keep_alive,
                );
            }
            if route.group == CRD_GROUP_VERSION && route.plural == CRD_PLURAL {
                let crd_name_for_mig = obj
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let prev_storage = crd_name_for_mig
                    .as_deref()
                    .and_then(|n| state.crds.storage_version_for_crd_name(n));
                if let Err(msg) = state.crds.upsert_from_crd(&obj) {
                    let err = k8s_status_error(400, "Invalid", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
                if let (Some((old_gv, plural)), Some(new_name)) =
                    (prev_storage, crd_name_for_mig.as_deref())
                    && let Some((new_gv, _)) = state.crds.storage_version_for_crd_name(new_name)
                {
                    migrate_crd_storage_version(store, &old_gv, &new_gv, &plural);
                }
                let ts = rfc3339_now();
                populate_crd_status(&mut obj, &ts);
            }
            let has_active_fins = if route.group == "v1" && route.plural == "namespaces" {
                has_namespace_finalizers(&obj)
            } else {
                has_finalizers(&obj)
            };
            if !created && has_deletion_timestamp(&obj) && !has_active_fins {
                let ts = rfc3339_now();
                let finalized = finalize_object_deletion(
                    &state,
                    &route.group,
                    route.plural,
                    ns,
                    name,
                    &key,
                    &mut obj,
                    &ts,
                );
                if finalized {
                    return json_value_response(StatusCode::OK, &obj, version, keep_alive);
                }
            }
            if route.group == "v1" && route.plural == "services" {
                if created {
                    state.net_allocator.allocate_for_service(&mut obj);
                } else {
                    state
                        .net_allocator
                        .allocate_for_service_update(old_svc_type.as_deref(), &mut obj);
                }
            }
            if should_bump_gen {
                bump_generation(&mut obj);
            }
            let encoded = if crd_version_override.is_some() {
                let conv_wh = state
                    .crds
                    .lookup_entry(&route.group, route.plural)
                    .and_then(|e| e.conversion_webhook);
                if let Some(ref wh) = conv_wh {
                    let cur_av = obj.get("apiVersion").and_then(Value::as_str).unwrap_or("");
                    if cur_av != storage_group.as_ref() {
                        match call_conversion_webhook(
                            wh,
                            storage_group.as_ref(),
                            vec![obj.clone()],
                            Some(store),
                        )
                        .await
                        {
                            Ok(mut converted) if !converted.is_empty() => {
                                serde_json::to_vec(&converted.remove(0)).unwrap_or_default()
                            }
                            Ok(_) => {
                                let err = k8s_status_error(
                                    500,
                                    "InternalError",
                                    "conversion webhook returned no objects",
                                );
                                return json_value_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    &err,
                                    version,
                                    keep_alive,
                                );
                            }
                            Err(msg) => {
                                let err = k8s_status_error(
                                    500,
                                    "InternalError",
                                    &format!("conversion webhook failed: {msg}"),
                                );
                                return json_value_response(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    &err,
                                    version,
                                    keep_alive,
                                );
                            }
                        }
                    } else {
                        serde_json::to_vec(&obj).unwrap_or_default()
                    }
                } else {
                    let mut storage_obj = obj.clone();
                    if let Some(m) = storage_obj.as_object_mut() {
                        m.insert(
                            "apiVersion".to_string(),
                            Value::String(storage_group.as_ref().to_string()),
                        );
                    }
                    serde_json::to_vec(&storage_obj).unwrap_or_default()
                }
            } else {
                serde_json::to_vec(&obj).unwrap_or_default()
            };
            let rec = match store.put(key.into_bytes(), encoded) {
                Ok(rec) => rec,
                Err(err) => return store_write_error_response(&err, version, keep_alive),
            };
            set_resource_version(&mut obj, rec.revision);
            sync_after_write(&state, &route.group, route.plural, ns, name, &obj);
            let status_code = if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            json_value_response(status_code, &obj, version, keep_alive)
        }
        ("DELETE", Some(name)) => {
            let dry_run = match parse_dry_run(&query) {
                Ok(v) => v,
                Err(msg) => {
                    let err = k8s_status_error(400, "BadRequest", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let policy = match PropagationPolicy::parse(&query, &body_bytes) {
                Ok(p) => p,
                Err(msg) => {
                    let err = k8s_status_error(400, "BadRequest", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            if route.group == "v1" && route.plural == "namespaces" && is_protected_namespace(name) {
                let err = k8s_status_error(
                    403,
                    "Forbidden",
                    &format!("namespace \"{name}\" may not be deleted"),
                );
                return json_value_response(StatusCode::FORBIDDEN, &err, version, keep_alive);
            }
            let ns = if meta.namespaced {
                route.namespace
            } else {
                None
            };
            let key = storage_key(&storage_group, route.plural, ns, name);
            let Some(existing_entry) = store.get(key.as_bytes()) else {
                let err = k8s_status_error(
                    404,
                    "NotFound",
                    &format!("{} \"{name}\" not found", route.plural),
                );
                return json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive);
            };
            let mut obj = serde_json::from_slice::<Value>(&existing_entry.value)
                .unwrap_or_else(|_| json!({}));
            let (adm_group, adm_ver) = split_group_version(&route.group);
            let adm_req = AdmissionRequest {
                uid: format!("delete-{}-{}", store.status().revision + 1, name),
                operation: AdmissionOperation::Delete,
                group: adm_group,
                version: adm_ver,
                resource: route.plural.to_string(),
                namespace: ns.map(str::to_string),
                name: name.to_string(),
                object: Value::Null,
                old_object: Some(obj.clone()),
                user_info: admission_caller_user_info(
                    &caller_subject,
                    &caller_groups,
                    &caller_uid,
                    &caller_extra,
                ),
            };
            if let AdmissionDecision::Deny {
                message,
                status_code,
                reason,
            } = state
                .admission
                .admit_with_store(adm_req, Some(&state.store))
                .await
            {
                let err = k8s_status_error(status_code, &reason, &message);
                let code = StatusCode::from_u16(status_code).unwrap_or(StatusCode::FORBIDDEN);
                return json_value_response(code, &err, version, keep_alive);
            }
            let ts = rfc3339_now();
            if dry_run {
                if has_finalizers(&obj) {
                    set_deletion_timestamp(&mut obj, &ts);
                    return json_value_response(StatusCode::OK, &obj, version, keep_alive);
                }
                let status = json!({
                    "kind": "Status",
                    "apiVersion": "v1",
                    "metadata": {},
                    "status": "Success",
                    "details": { "name": name, "kind": route.plural }
                });
                return json_value_response(StatusCode::OK, &status, version, keep_alive);
            }

            // Namespace deletion lifecycle
            if route.group == "v1" && route.plural == "namespaces" {
                set_deletion_timestamp(&mut obj, &ts);
                set_namespace_phase(&mut obj, "Terminating");
                let terminating = serde_json::to_vec(&obj).unwrap_or_default();
                if let Err(err) = store.put(key.as_bytes().to_vec(), terminating) {
                    return store_write_error_response(&err, version, keep_alive);
                }
                let remaining =
                    purge_namespace_resources(store, &state.crds, &state.admission, name, &ts);
                if remaining == 0 {
                    remove_namespace_spec_finalizer(&mut obj, "kubernetes");
                }
                if has_namespace_finalizers(&obj) || remaining > 0 {
                    set_namespace_deletion_conditions(&mut obj, &ts, remaining);
                    let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                    let rec = match store.put(key.into_bytes(), encoded) {
                        Ok(rec) => rec,
                        Err(err) => return store_write_error_response(&err, version, keep_alive),
                    };
                    set_resource_version(&mut obj, rec.revision);
                    return json_value_response(StatusCode::OK, &obj, version, keep_alive);
                }
                if let Err(err) = store.delete(key.as_bytes()) {
                    return store_write_error_response(&err, version, keep_alive);
                }
                let status = json!({
                    "kind": "Status",
                    "apiVersion": "v1",
                    "metadata": {},
                    "status": "Success",
                    "details": { "name": name, "kind": route.plural }
                });
                return json_value_response(StatusCode::OK, &status, version, keep_alive);
            }

            // Foreground deletion: cascade dependents first; if any dependent remains held by
            // finalizers, retain the owner with the foregroundDeletion finalizer.
            if policy == PropagationPolicy::Foreground
                && let Some(uid) = extract_uid(&obj)
            {
                let has_remaining_deps =
                    cascade_delete_dependents(store, &state.crds, &state.admission, &uid, &ts);
                if has_remaining_deps {
                    add_finalizer(&mut obj, FOREGROUND_DELETION_FINALIZER);
                }
            }

            if has_finalizers(&obj) {
                let was_deleting = has_deletion_timestamp(&obj);
                set_deletion_timestamp(&mut obj, &ts);
                if route.group == "v1" && route.plural == "pods" {
                    set_pod_deletion_grace_period(&mut obj, &query, &body_bytes);
                }
                if !was_deleting {
                    bump_generation(&mut obj);
                }
                let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                let rec = match store.put(key.into_bytes(), encoded) {
                    Ok(rec) => rec,
                    Err(err) => return store_write_error_response(&err, version, keep_alive),
                };
                set_resource_version(&mut obj, rec.revision);
                return json_value_response(StatusCode::OK, &obj, version, keep_alive);
            }

            if route.group == "v1" && route.plural == "pods" {
                let was_deleting = has_deletion_timestamp(&obj);
                set_deletion_timestamp(&mut obj, &ts);
                let grace = set_pod_deletion_grace_period(&mut obj, &query, &body_bytes);
                if !was_deleting {
                    bump_generation(&mut obj);
                }
                set_resource_version(&mut obj, store.status().revision + 1);
                let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                if let Ok(rec) = store.put(key.as_bytes().to_vec(), encoded) {
                    set_resource_version(&mut obj, rec.revision);
                }
                let has_node = obj
                    .get("spec")
                    .and_then(|s| s.get("nodeName"))
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                let is_terminal = matches!(
                    obj.get("status")
                        .and_then(|s| s.get("phase"))
                        .and_then(Value::as_str),
                    Some("Succeeded" | "Failed")
                );
                if !was_deleting && grace > 0 && has_node && !is_terminal {
                    if let Some(ns_name) = ns {
                        let term_key = format!("pod_terminated/{ns_name}/{name}");
                        let _ = store.delete(term_key.as_bytes());
                        let had_native = store
                            .get(format!("pods/{ns_name}/{name}").as_bytes())
                            .is_some();
                        delete_bridged_native_pod(store, ns_name, name);
                        let state_bg = Arc::clone(&state);
                        let key_bg = key.clone();
                        let ns_bg = ns_name.to_string();
                        let name_bg = name.to_string();
                        let obj_bg = obj.clone();
                        let deleted_uid_bg = extract_uid(&obj);
                        let owner_uids_bg = extract_owner_uids(&obj);
                        let max_wait = Duration::from_secs(if had_native {
                            (grace as u64).clamp(1, 30)
                        } else {
                            1
                        });
                        tokio::spawn(async move {
                            let min_visible = Duration::from_millis(400);
                            let start = tokio::time::Instant::now();
                            let deadline = start + max_wait;
                            loop {
                                let elapsed = start.elapsed();
                                let agent_done = state_bg.store.get(term_key.as_bytes()).is_some();
                                if elapsed >= min_visible && (agent_done || !had_native) {
                                    break;
                                }
                                if tokio::time::Instant::now() >= deadline {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            let _ = state_bg.store.delete(term_key.as_bytes());
                            let still_same = state_bg
                                .store
                                .get(key_bg.as_bytes())
                                .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                                .is_some_and(|cur| {
                                    has_deletion_timestamp(&cur)
                                        && extract_uid(&cur) == deleted_uid_bg
                                });
                            if !still_same {
                                return;
                            }
                            let _ = state_bg.store.delete(key_bg.as_bytes());
                            let now_ts = rfc3339_now();
                            sync_after_delete(
                                &state_bg,
                                "v1",
                                "pods",
                                Some(&ns_bg),
                                &name_bg,
                                &obj_bg,
                                &now_ts,
                            );
                            if let Some(uid) = deleted_uid_bg {
                                if policy == PropagationPolicy::Orphan {
                                    orphan_dependents(&state_bg.store, &uid);
                                } else {
                                    cascade_delete_dependents(
                                        &state_bg.store,
                                        &state_bg.crds,
                                        &state_bg.admission,
                                        &uid,
                                        &now_ts,
                                    );
                                }
                            }
                            try_finalize_terminating_namespace(
                                &state_bg.store,
                                &state_bg.crds,
                                &state_bg.admission,
                                &ns_bg,
                                &now_ts,
                            );
                            try_finalize_foreground_owners(
                                &state_bg.store,
                                &state_bg.crds,
                                &state_bg.admission,
                                &owner_uids_bg,
                            );
                        });
                    }
                    return json_value_response(StatusCode::OK, &obj, version, keep_alive);
                }
            }

            let owner_uids = extract_owner_uids(&obj);
            let deleted_uid = extract_uid(&obj);
            if let Err(err) = store.delete(key.as_bytes()) {
                return store_write_error_response(&err, version, keep_alive);
            }
            if route.group == ADMISSION_GROUP_VERSION || route.group == ADMISSION_BETA_GROUP_VERSION
            {
                state.admission.remove_by_name(route.plural, name);
            }
            if route.group == CRD_GROUP_VERSION && route.plural == CRD_PLURAL {
                state.crds.remove_by_crd_name(name);
            }
            sync_after_delete(&state, &route.group, route.plural, ns, name, &obj, &ts);
            if let Some(uid) = deleted_uid {
                if policy == PropagationPolicy::Orphan {
                    orphan_dependents(store, &uid);
                } else {
                    cascade_delete_dependents(store, &state.crds, &state.admission, &uid, &ts);
                }
            }
            if let Some(ns_name) = ns {
                try_finalize_terminating_namespace(
                    store,
                    &state.crds,
                    &state.admission,
                    ns_name,
                    &rfc3339_now(),
                );
            }
            try_finalize_foreground_owners(store, &state.crds, &state.admission, &owner_uids);
            let status = json!({
                "kind": "Status",
                "apiVersion": "v1",
                "metadata": {},
                "status": "Success",
                "details": { "name": name, "kind": route.plural }
            });
            json_value_response(StatusCode::OK, &status, version, keep_alive)
        }
        ("DELETE", None) => {
            let dry_run = match parse_dry_run(&query) {
                Ok(v) => v,
                Err(msg) => {
                    let err = k8s_status_error(400, "BadRequest", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let policy = match PropagationPolicy::parse(&query, &body_bytes) {
                Ok(p) => p,
                Err(msg) => {
                    let err = k8s_status_error(400, "BadRequest", &msg);
                    return json_value_response(StatusCode::BAD_REQUEST, &err, version, keep_alive);
                }
            };
            let selector = query.get("labelSelector").map(String::as_str).unwrap_or("");
            let field_selector = query.get("fieldSelector").map(String::as_str).unwrap_or("");
            let prefix = storage_prefix(&storage_group, route.plural, route.namespace);
            let entries = store.list_prefix(prefix.as_bytes());
            let ts = rfc3339_now();
            let mut deleted_items: Vec<Value> = Vec::new();

            for entry in entries {
                let raw = trim_ascii_bytes(&entry.value);
                let Ok(mut obj) = serde_json::from_slice::<Value>(raw) else {
                    continue;
                };
                if !obj.is_object() {
                    continue;
                }
                if (!selector.is_empty() && !matches_label_selector(&obj, selector))
                    || (!field_selector.is_empty() && !matches_field_selector(&obj, field_selector))
                {
                    continue;
                }
                let obj_name = obj
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if obj_name.is_empty() {
                    continue;
                }
                if route.group == "v1"
                    && route.plural == "namespaces"
                    && is_protected_namespace(&obj_name)
                {
                    continue;
                }
                let obj_ns_owned = if meta.namespaced {
                    obj.get("metadata")
                        .and_then(|m| m.get("namespace"))
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                        .or_else(|| route.namespace.map(ToString::to_string))
                } else {
                    None
                };
                let obj_ns = obj_ns_owned.as_deref();

                if dry_run {
                    if has_finalizers(&obj) {
                        set_deletion_timestamp(&mut obj, &ts);
                    }
                    deleted_items.push(obj);
                    continue;
                }

                if route.group == "v1" && route.plural == "namespaces" {
                    set_deletion_timestamp(&mut obj, &ts);
                    set_namespace_phase(&mut obj, "Terminating");
                    let terminating = serde_json::to_vec(&obj).unwrap_or_default();
                    if let Err(err) = store.put(entry.key.clone(), terminating) {
                        return store_write_error_response(&err, version, keep_alive);
                    }
                    let remaining = purge_namespace_resources(
                        store,
                        &state.crds,
                        &state.admission,
                        &obj_name,
                        &ts,
                    );
                    if remaining == 0 {
                        remove_namespace_spec_finalizer(&mut obj, "kubernetes");
                    }
                    if has_namespace_finalizers(&obj) || remaining > 0 {
                        let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                        let rec = match store.put(entry.key.clone(), encoded) {
                            Ok(rec) => rec,
                            Err(err) => {
                                return store_write_error_response(&err, version, keep_alive);
                            }
                        };
                        set_resource_version(&mut obj, rec.revision);
                    } else if let Err(err) = store.delete(&entry.key) {
                        return store_write_error_response(&err, version, keep_alive);
                    }
                    deleted_items.push(obj);
                    continue;
                }

                if policy == PropagationPolicy::Foreground
                    && let Some(uid) = extract_uid(&obj)
                {
                    let has_remaining_deps =
                        cascade_delete_dependents(store, &state.crds, &state.admission, &uid, &ts);
                    if has_remaining_deps {
                        add_finalizer(&mut obj, FOREGROUND_DELETION_FINALIZER);
                    }
                }

                if has_finalizers(&obj) {
                    set_deletion_timestamp(&mut obj, &ts);
                    let encoded = serde_json::to_vec(&obj).unwrap_or_default();
                    let rec = match store.put(entry.key.clone(), encoded) {
                        Ok(rec) => rec,
                        Err(err) => return store_write_error_response(&err, version, keep_alive),
                    };
                    set_resource_version(&mut obj, rec.revision);
                    deleted_items.push(obj);
                    continue;
                }

                let owner_uids = extract_owner_uids(&obj);
                let deleted_uid = extract_uid(&obj);
                if let Err(err) = store.delete(&entry.key) {
                    return store_write_error_response(&err, version, keep_alive);
                }
                if route.group == ADMISSION_GROUP_VERSION
                    || route.group == ADMISSION_BETA_GROUP_VERSION
                {
                    state.admission.remove_by_name(route.plural, &obj_name);
                }
                if route.group == CRD_GROUP_VERSION && route.plural == CRD_PLURAL {
                    state.crds.remove_by_crd_name(&obj_name);
                }
                sync_after_delete(
                    &state,
                    &route.group,
                    route.plural,
                    obj_ns,
                    &obj_name,
                    &obj,
                    &ts,
                );
                if let Some(uid) = deleted_uid {
                    if policy == PropagationPolicy::Orphan {
                        orphan_dependents(store, &uid);
                    } else {
                        cascade_delete_dependents(store, &state.crds, &state.admission, &uid, &ts);
                    }
                }
                if let Some(ns_name) = obj_ns {
                    try_finalize_terminating_namespace(
                        store,
                        &state.crds,
                        &state.admission,
                        ns_name,
                        &rfc3339_now(),
                    );
                }
                try_finalize_foreground_owners(store, &state.crds, &state.admission, &owner_uids);
                deleted_items.push(obj);
            }

            let rev = store.status().revision;
            let list_resp = json!({
                "apiVersion": meta.api_version,
                "kind": meta.list_kind,
                "metadata": {
                    "resourceVersion": rev.to_string(),
                },
                "items": deleted_items,
            });
            json_value_response(StatusCode::OK, &list_resp, version, keep_alive)
        }
        _ => {
            let err = k8s_status_error(405, "MethodNotAllowed", "method not allowed");
            json_value_response(StatusCode::METHOD_NOT_ALLOWED, &err, version, keep_alive)
        }
    }
}

fn sync_after_write(
    state: &ShimState,
    group: &str,
    plural: &str,
    ns: Option<&str>,
    name: &str,
    obj: &Value,
) {
    let ts = rfc3339_now();
    if let Some(ns_name) = ns {
        reconcile_resource_quotas(&state.store, ns_name);
        if (group == "policy/v1" && plural == "poddisruptionbudgets")
            || (group == "v1" && plural == "pods")
        {
            reconcile_pdbs_in_namespace(&state.store, ns_name);
        }
    }
    if group == "v1" && plural == "nodes" {
        reconcile_no_execute_taints(
            &state.store,
            &state.taint_manager,
            std::time::Instant::now(),
            &ts,
        );
        schedule_pending_pods(&state.store, &state.token_signer, state.listen_port);
        reconcile_on_node_event(&state.store, &state.config.endpoint_registry, &ts);
        return;
    }
    if group == "v1" && plural == "namespaces" {
        if let Ok(raw) = serde_json::to_vec(obj) {
            state
                .config
                .endpoint_registry
                .upsert_k8s_namespace_json(name.to_string(), &raw);
        }
        return;
    }
    let Some(ns_name) = ns else {
        return;
    };
    match (group, plural) {
        ("v1", "secrets" | "configmaps") => {
            if plural == "configmaps" && name == "kube-root-ca.crt" {
                let ns_key = storage_key("v1", "namespaces", None, ns_name);
                let is_terminating = state
                    .store
                    .get(ns_key.as_bytes())
                    .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                    .is_some_and(|n| {
                        n.get("status")
                            .and_then(|s| s.get("phase"))
                            .and_then(Value::as_str)
                            == Some("Terminating")
                    });
                if !is_terminating {
                    ensure_kube_root_ca_configmap(&state.store, ns_name);
                }
            }
            refresh_namespace_pod_volumes(
                &state.store,
                &state.token_signer,
                state.listen_port,
                ns_name,
            );
        }
        ("v1", "services") => {
            reconcile_service(
                &state.store,
                &state.config.endpoint_registry,
                ns_name,
                name,
                obj,
                &ts,
            );
        }
        ("v1", "endpoints") => {
            mirror_custom_endpoints(&state.store, ns_name, name, obj, &ts);
        }
        ("v1" | "events.k8s.io/v1", "events") => {
            mirror_event_between_apis(&state.store, group, ns_name, name, obj);
        }
        ("certificates.k8s.io/v1" | "certificates.k8s.io/v1beta1", "clustertrustbundles") => {
            mirror_cert_resource_between_apis(
                &state.store,
                group,
                "clustertrustbundles",
                None,
                name,
                obj,
            );
            schedule_pending_pods(&state.store, &state.token_signer, state.listen_port);
            refresh_all_pod_volumes(&state.store, &state.token_signer, state.listen_port);
        }
        ("certificates.k8s.io/v1" | "certificates.k8s.io/v1beta1", "podcertificaterequests") => {
            mirror_cert_resource_between_apis(
                &state.store,
                group,
                "podcertificaterequests",
                Some(ns_name),
                name,
                obj,
            );
            schedule_pending_pods(&state.store, &state.token_signer, state.listen_port);
            refresh_namespace_pod_volumes(
                &state.store,
                &state.token_signer,
                state.listen_port,
                ns_name,
            );
        }
        ("networking.k8s.io/v1", "networkpolicies") => {
            if let Ok(raw) = serde_json::to_vec(obj) {
                let np_key = format!("k8s/networking.k8s.io/v1/networkpolicies/{ns_name}/{name}");
                state
                    .config
                    .endpoint_registry
                    .upsert_k8s_network_policy_json(np_key, &raw);
            }
        }
        ("v1", "resourcequotas") => {
            reconcile_rc_and_rs_in_namespace(
                &state.store,
                &state.config.endpoint_registry,
                ns_name,
                &ts,
            );
            schedule_pending_pods(&state.store, &state.token_signer, state.listen_port);
        }
        ("v1", "persistentvolumeclaims") => {
            state
                .storage
                .reconcile_pvc(&state.store, ns_name, name, &ts);
            refresh_namespace_pod_volumes(
                &state.store,
                &state.token_signer,
                state.listen_port,
                ns_name,
            );
        }
        (SNAPSHOT_API_VERSION, "volumesnapshots") => {
            state
                .storage
                .reconcile_volume_snapshot(&state.store, ns_name, name, &ts);
        }
        ("v1", "pods") => {
            schedule_and_bridge_k8s_pod(
                &state.store,
                &state.token_signer,
                state.listen_port,
                ns_name,
                name,
                obj,
            );
            let pod_key = format!("k8s/v1/pods/{ns_name}/{name}");
            let latest_pod = state
                .store
                .get(pod_key.as_bytes())
                .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok());
            if state.storage.on_pod_changed(
                &state.store,
                ns_name,
                latest_pod.as_ref().unwrap_or(obj),
                &ts,
            ) {
                refresh_namespace_pod_volumes(
                    &state.store,
                    &state.token_signer,
                    state.listen_port,
                    ns_name,
                );
            }
            on_pod_changed(
                &state.store,
                &state.config.endpoint_registry,
                ns_name,
                obj,
                &ts,
            );
            reconcile_on_pod_event(
                &state.store,
                &state.config.endpoint_registry,
                ns_name,
                obj,
                &ts,
            );
        }
        ("apps/v1", "deployments" | "replicasets" | "statefulsets" | "daemonsets")
        | ("v1", "replicationcontrollers")
        | ("batch/v1", "jobs" | "cronjobs") => {
            reconcile_workload(
                &state.store,
                &state.config.endpoint_registry,
                group,
                plural,
                ns_name,
                name,
                &ts,
            );
            schedule_pending_pods(&state.store, &state.token_signer, state.listen_port);
        }
        _ => {}
    }
}

/// Mirrors writes between `certificates.k8s.io/v1` and `certificates.k8s.io/v1beta1`
/// for ClusterTrustBundle and PodCertificateRequest so watchers on either version stay in sync.
fn mirror_cert_resource_between_apis(
    store: &Store,
    source_group: &str,
    plural: &str,
    ns: Option<&str>,
    name: &str,
    obj: &Value,
) {
    let target_group = if source_group == "certificates.k8s.io/v1" {
        "certificates.k8s.io/v1beta1"
    } else if source_group == "certificates.k8s.io/v1beta1" {
        "certificates.k8s.io/v1"
    } else {
        return;
    };
    let mut mirrored = obj.clone();
    if let Some(m) = mirrored.as_object_mut() {
        m.insert(
            "apiVersion".to_string(),
            Value::String(target_group.to_string()),
        );
    }
    let scope = ns.unwrap_or("_cluster");
    let target_key = format!("k8s/{target_group}/{plural}/{scope}/{name}");
    if let Ok(encoded) = serde_json::to_vec(&mirrored) {
        let _ = store.put(target_key.into_bytes(), encoded);
    }
}

/// Mirrors writes between `core/v1` Events and `events.k8s.io/v1` Events because
/// Kubernetes serves both APIs from the same underlying Event storage.
fn mirror_event_between_apis(store: &Store, source_group: &str, ns: &str, name: &str, obj: &Value) {
    let Some(src) = obj.as_object() else {
        return;
    };
    let (target_group, converted) = if source_group == "events.k8s.io/v1" {
        let mut out = Map::new();
        out.insert("apiVersion".to_string(), Value::String("v1".to_string()));
        out.insert("kind".to_string(), Value::String("Event".to_string()));
        if let Some(md) = src.get("metadata") {
            out.insert("metadata".to_string(), md.clone());
        }
        if let Some(v) = src.get("regarding") {
            out.insert("involvedObject".to_string(), v.clone());
        }
        if let Some(v) = src.get("note") {
            out.insert("message".to_string(), v.clone());
        }
        for k in ["reason", "type", "action", "related", "eventTime", "series"] {
            if let Some(v) = src.get(k) {
                out.insert(k.to_string(), v.clone());
            }
        }
        if let Some(v) = src.get("reportingController") {
            out.insert("reportingComponent".to_string(), v.clone());
        }
        if let Some(v) = src.get("reportingInstance") {
            out.insert("reportingInstance".to_string(), v.clone());
        }
        if let Some(dep_src) = src.get("deprecatedSource") {
            out.insert("source".to_string(), dep_src.clone());
        } else {
            let mut s = Map::new();
            if let Some(rc) = src.get("reportingController").and_then(Value::as_str)
                && !rc.is_empty()
            {
                s.insert("component".to_string(), Value::String(rc.to_string()));
            }
            if let Some(ri) = src.get("reportingInstance").and_then(Value::as_str)
                && !ri.is_empty()
            {
                s.insert("host".to_string(), Value::String(ri.to_string()));
            }
            if !s.is_empty() {
                out.insert("source".to_string(), Value::Object(s));
            }
        }
        if let Some(v) = src.get("deprecatedFirstTimestamp") {
            out.insert("firstTimestamp".to_string(), v.clone());
        }
        if let Some(v) = src.get("deprecatedLastTimestamp") {
            out.insert("lastTimestamp".to_string(), v.clone());
        }
        if let Some(v) = src.get("deprecatedCount") {
            out.insert("count".to_string(), v.clone());
        }
        ("v1", Value::Object(out))
    } else {
        let mut out = Map::new();
        out.insert(
            "apiVersion".to_string(),
            Value::String("events.k8s.io/v1".to_string()),
        );
        out.insert("kind".to_string(), Value::String("Event".to_string()));
        if let Some(md) = src.get("metadata") {
            out.insert("metadata".to_string(), md.clone());
        }
        if let Some(v) = src.get("involvedObject") {
            out.insert("regarding".to_string(), v.clone());
        }
        if let Some(v) = src.get("message") {
            out.insert("note".to_string(), v.clone());
        }
        for k in ["reason", "type", "action", "related", "eventTime", "series"] {
            if let Some(v) = src.get(k) {
                out.insert(k.to_string(), v.clone());
            }
        }
        if let Some(v) = src.get("reportingComponent") {
            out.insert("reportingController".to_string(), v.clone());
        } else if let Some(comp) = src
            .get("source")
            .and_then(|s| s.get("component"))
            .and_then(Value::as_str)
            && !comp.is_empty()
        {
            out.insert(
                "reportingController".to_string(),
                Value::String(comp.to_string()),
            );
        }
        if let Some(v) = src.get("reportingInstance") {
            out.insert("reportingInstance".to_string(), v.clone());
        } else if let Some(host) = src
            .get("source")
            .and_then(|s| s.get("host"))
            .and_then(Value::as_str)
            && !host.is_empty()
        {
            out.insert(
                "reportingInstance".to_string(),
                Value::String(host.to_string()),
            );
        }
        if let Some(v) = src.get("source") {
            out.insert("deprecatedSource".to_string(), v.clone());
        }
        if let Some(v) = src.get("firstTimestamp") {
            out.insert("deprecatedFirstTimestamp".to_string(), v.clone());
        }
        if let Some(v) = src.get("lastTimestamp") {
            out.insert("deprecatedLastTimestamp".to_string(), v.clone());
        }
        if let Some(v) = src.get("count") {
            out.insert("deprecatedCount".to_string(), v.clone());
        }
        ("events.k8s.io/v1", Value::Object(out))
    };

    let target_key = storage_key(target_group, "events", Some(ns), name);
    if let Ok(encoded) = serde_json::to_vec(&converted) {
        let _ = store.put(target_key.into_bytes(), encoded);
    }
}

fn delete_mirrored_event(store: &Store, source_group: &str, ns: &str, name: &str) {
    let target_group = if source_group == "events.k8s.io/v1" {
        "v1"
    } else {
        "events.k8s.io/v1"
    };
    let target_key = storage_key(target_group, "events", Some(ns), name);
    let _ = store.delete(target_key.as_bytes());
}

fn sync_after_delete(
    state: &ShimState,
    group: &str,
    plural: &str,
    ns: Option<&str>,
    name: &str,
    obj: &Value,
    ts: &str,
) {
    if let Some(ns_name) = ns {
        reconcile_resource_quotas(&state.store, ns_name);
        if group == "v1" && plural == "pods" {
            reconcile_pdbs_in_namespace(&state.store, ns_name);
        }
    }
    if group == "v1" && plural == "nodes" {
        reconcile_on_node_event(&state.store, &state.config.endpoint_registry, ts);
        return;
    }
    if group == "v1" && plural == "namespaces" {
        state.config.endpoint_registry.remove_k8s_namespace(name);
        return;
    }
    let Some(ns_name) = ns else {
        return;
    };
    match (group, plural) {
        ("v1", "secrets" | "configmaps") => {
            if plural == "configmaps" && name == "kube-root-ca.crt" {
                let ns_key = storage_key("v1", "namespaces", None, ns_name);
                let is_terminating = state
                    .store
                    .get(ns_key.as_bytes())
                    .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                    .is_some_and(|n| {
                        n.get("status")
                            .and_then(|s| s.get("phase"))
                            .and_then(Value::as_str)
                            == Some("Terminating")
                    });
                if !is_terminating {
                    ensure_kube_root_ca_configmap(&state.store, ns_name);
                }
            }
            refresh_namespace_pod_volumes(
                &state.store,
                &state.token_signer,
                state.listen_port,
                ns_name,
            );
        }
        ("v1", "services") => {
            on_service_deleted(
                &state.store,
                &state.net_allocator,
                &state.config.endpoint_registry,
                ns_name,
                name,
                obj,
            );
        }
        ("v1", "endpoints") => {
            delete_mirrored_endpoint_slice(&state.store, ns_name, name);
        }
        ("discovery.k8s.io/v1", "endpointslices") => {
            let svc_name = obj
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(|l| l.get("kubernetes.io/service-name"))
                .and_then(Value::as_str)
                .or_else(|| {
                    obj.get("metadata")
                        .and_then(|m| m.get("ownerReferences"))
                        .and_then(Value::as_array)
                        .and_then(|refs| {
                            refs.iter().find_map(|r| {
                                if r.get("kind").and_then(Value::as_str) == Some("Service") {
                                    r.get("name").and_then(Value::as_str)
                                } else {
                                    None
                                }
                            })
                        })
                });
            if let Some(svc_name) = svc_name {
                let svc_key = storage_key("v1", "services", Some(ns_name), svc_name);
                if let Some(svc_entry) = state.store.get(svc_key.as_bytes())
                    && let Ok(svc_obj) = serde_json::from_slice::<Value>(&svc_entry.value)
                {
                    let has_selector = svc_obj
                        .get("spec")
                        .and_then(|s| s.get("selector"))
                        .and_then(Value::as_object)
                        .is_some_and(|m| !m.is_empty());
                    if has_selector {
                        reconcile_service(
                            &state.store,
                            &state.config.endpoint_registry,
                            ns_name,
                            svc_name,
                            &svc_obj,
                            ts,
                        );
                    } else {
                        let ep_key = storage_key("v1", "endpoints", Some(ns_name), svc_name);
                        if let Some(ep_entry) = state.store.get(ep_key.as_bytes())
                            && let Ok(ep_obj) = serde_json::from_slice::<Value>(&ep_entry.value)
                        {
                            mirror_custom_endpoints(&state.store, ns_name, svc_name, &ep_obj, ts);
                        }
                    }
                }
            }
        }
        ("v1" | "events.k8s.io/v1", "events") => {
            delete_mirrored_event(&state.store, group, ns_name, name);
        }
        ("v1", "pods") => {
            delete_bridged_native_pod(&state.store, ns_name, name);
            schedule_pending_pods(&state.store, &state.token_signer, state.listen_port);
            on_pod_deleted(
                &state.store,
                &state.config.endpoint_registry,
                ns_name,
                name,
                ts,
            );
            reconcile_on_pod_deleted(
                &state.store,
                &state.config.endpoint_registry,
                ns_name,
                obj,
                ts,
            );
            schedule_pending_pods(&state.store, &state.token_signer, state.listen_port);
        }
        ("networking.k8s.io/v1", "networkpolicies") => {
            let np_key = format!("k8s/networking.k8s.io/v1/networkpolicies/{ns_name}/{name}");
            state
                .config
                .endpoint_registry
                .remove_k8s_network_policy(&np_key);
        }
        ("v1", "resourcequotas") => {
            reconcile_rc_and_rs_in_namespace(
                &state.store,
                &state.config.endpoint_registry,
                ns_name,
                ts,
            );
            schedule_pending_pods(&state.store, &state.token_signer, state.listen_port);
        }
        ("apps/v1", "replicasets") => {
            reconcile_on_replicaset_deleted(
                &state.store,
                &state.config.endpoint_registry,
                ns_name,
                obj,
                ts,
            );
        }
        ("v1", "persistentvolumeclaims") => {
            state.storage.on_pvc_deleted(&state.store, ns_name, obj, ts);
        }
        (SNAPSHOT_API_VERSION, "volumesnapshots") => {
            state
                .storage
                .on_volume_snapshot_deleted(&state.store, ns_name, obj);
        }
        (SNAPSHOT_API_VERSION, "volumesnapshotcontents") => {
            state
                .storage
                .on_volume_snapshot_content_deleted(&state.store, obj);
        }
        ("batch/v1", "jobs") => {
            reconcile_on_job_deleted(&state.store, ns_name, obj);
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_object_deletion(
    state: &ShimState,
    group: &str,
    plural: &str,
    ns: Option<&str>,
    name: &str,
    key: &str,
    obj: &mut Value,
    ts: &str,
) -> bool {
    let store = &state.store;
    if group == "v1" && plural == "namespaces" {
        let remaining = purge_namespace_resources(store, &state.crds, &state.admission, name, ts);
        if remaining > 0 {
            return false;
        }
        let _ = store.delete(key.as_bytes());
        return true;
    }
    let owner_uids = extract_owner_uids(obj);
    let deleted_uid = extract_uid(obj);
    let _ = store.delete(key.as_bytes());
    if group == ADMISSION_GROUP_VERSION || group == ADMISSION_BETA_GROUP_VERSION {
        state.admission.remove_by_name(plural, name);
    }
    if group == CRD_GROUP_VERSION && plural == CRD_PLURAL {
        state.crds.remove_by_crd_name(name);
    }
    sync_after_delete(state, group, plural, ns, name, obj, ts);
    if let Some(uid) = deleted_uid {
        cascade_delete_dependents(store, &state.crds, &state.admission, &uid, ts);
    }
    if let Some(ns_name) = ns {
        try_finalize_terminating_namespace(
            store,
            &state.crds,
            &state.admission,
            ns_name,
            &rfc3339_now(),
        );
    }
    try_finalize_foreground_owners(store, &state.crds, &state.admission, &owner_uids);
    true
}

async fn maybe_convert_watch_event(
    ev: &BroadcastWatchEvent,
    desired_av: Option<&str>,
    conv_wh: Option<&WebhookClientConfig>,
    store: &Store,
) -> Option<BroadcastWatchEvent> {
    let (Some(target_av), Some(wh), Some(raw)) = (desired_av, conv_wh, ev.raw_object.as_ref())
    else {
        return None;
    };
    let Ok(obj) = serde_json::from_slice::<Value>(raw) else {
        return None;
    };
    if obj.get("apiVersion").and_then(Value::as_str) == Some(target_av) {
        return None;
    }
    let Ok(mut converted) = call_conversion_webhook(wh, target_av, vec![obj], Some(store)).await
    else {
        return None;
    };
    let conv_obj = converted.pop()?;
    let conv_raw = Bytes::from(serde_json::to_vec(&conv_obj).ok()?);
    let frame = if ev.is_delete {
        build_deleted_frame(&conv_raw, ev.revision)
    } else if ev.prev_object.is_some() {
        build_modified_frame(&conv_raw, ev.revision)
    } else {
        build_added_frame(&conv_raw, ev.revision)
    };
    Some(BroadcastWatchEvent {
        key: ev.key.clone(),
        revision: ev.revision,
        is_delete: ev.is_delete,
        raw_object: Some(conv_raw),
        prev_object: ev.prev_object.clone(),
        frame: Arc::new(frame),
    })
}

#[inline]
fn maybe_rewrite_watch_frame(frame: Bytes, override_api_version: Option<&str>) -> Bytes {
    let Some(target_av) = override_api_version else {
        return frame;
    };
    let Ok(mut val) = serde_json::from_slice::<Value>(&frame) else {
        return frame;
    };
    if let Some(obj) = val.get_mut("object").and_then(Value::as_object_mut) {
        obj.insert(
            "apiVersion".to_string(),
            Value::String(target_av.to_string()),
        );
        if let Ok(mut buf) = serde_json::to_vec(&val) {
            buf.push(b'\n');
            return Bytes::from(buf);
        }
    }
    frame
}

/// Fixed-size zero-allocation sliding bitset deduplicating out-of-order watch revisions
/// across a 4096-revision window without per-event HashSet hashing or retain pauses.
struct RevWindow {
    max_rev: u64,
    bits: [u64; 64],
}

impl RevWindow {
    const WINDOW: u64 = 4096;

    #[inline]
    fn new() -> Self {
        Self {
            max_rev: 0,
            bits: [0u64; 64],
        }
    }

    #[inline]
    fn insert(&mut self, rev: u64) -> bool {
        if rev == 0 {
            return false;
        }
        if rev > self.max_rev {
            let delta = rev - self.max_rev;
            if delta >= Self::WINDOW {
                self.bits = [0u64; 64];
            } else {
                for r in (self.max_rev + 1)..=rev {
                    let slot = (r & (Self::WINDOW - 1)) as usize;
                    self.bits[slot >> 6] &= !(1u64 << (slot & 63));
                }
            }
            self.max_rev = rev;
            let slot = (rev & (Self::WINDOW - 1)) as usize;
            self.bits[slot >> 6] |= 1u64 << (slot & 63);
            return true;
        }
        if self.max_rev - rev >= Self::WINDOW {
            return false;
        }
        let slot = (rev & (Self::WINDOW - 1)) as usize;
        let mask = 1u64 << (slot & 63);
        let word = &mut self.bits[slot >> 6];
        if (*word & mask) != 0 {
            return false;
        }
        *word |= mask;
        true
    }
}

#[allow(clippy::too_many_arguments)]
fn start_watch_stream(
    state: Arc<ShimState>,
    meta: ResourceMeta,
    prefix: String,
    selector: String,
    field_selector: String,
    requested_rv: Option<u64>,
    allow_bookmarks: bool,
    send_initial_events: bool,
    timeout_seconds: Option<u64>,
    override_api_version: Option<String>,
    conversion_webhook: Option<WebhookClientConfig>,
    version: Version,
) -> Response<ShimBody> {
    // Subscribe BEFORE collecting replay state so no concurrent writes are missed.
    let mut rx = state.watch_hub.subscribe();
    let (tx, body_rx) = mpsc::channel::<Bytes>(WATCH_CLIENT_CHANNEL_CAPACITY);

    state
        .watch_hub
        .active_streams
        .fetch_add(1, Ordering::Relaxed);
    let bookmark_interval = state.config.bookmark_interval;

    tokio::spawn(async move {
        let _guard = ActiveStreamGuard {
            hub: Arc::clone(&state.watch_hub),
        };
        let initial_cutoff_rev: u64 = if send_initial_events {
            0
        } else {
            requested_rv.unwrap_or(0)
        };
        let mut last_sent_rev: u64 = initial_cutoff_rev;
        let mut sent_revs = RevWindow::new();
        let has_filters = !selector.is_empty() || !field_selector.is_empty();
        let is_resumed_watch = !send_initial_events && requested_rv.unwrap_or(0) > 0;
        let mut matched_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut seen_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
        let ov = override_api_version.as_deref();

        // 1. K8s 1.38 WatchListClient (sendInitialEvents=true), initial ADDED snapshot
        // (no resourceVersion or resourceVersion=0), or resourceVersion=N resume replay.
        if send_initial_events {
            let snapshot_rev = state.store.current_revision();
            let mut initial_items: Vec<(u64, Bytes)> = Vec::new();
            let entries = state.store.list_prefix(prefix.as_bytes());
            for entry in entries {
                let raw = trim_ascii_bytes(&entry.value);
                if !is_json_object(raw) {
                    continue;
                }
                let converted_raw: Option<Bytes> = if let (Some(wh), Some(target_av)) =
                    (conversion_webhook.as_ref(), ov)
                    && let Ok(obj) = serde_json::from_slice::<Value>(raw)
                    && obj.get("apiVersion").and_then(Value::as_str) != Some(target_av)
                {
                    match call_conversion_webhook(wh, target_av, vec![obj], Some(&state.store))
                        .await
                    {
                        Ok(mut out) if !out.is_empty() => {
                            serde_json::to_vec(&out.remove(0)).ok().map(Bytes::from)
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                let effective_raw: &[u8] = converted_raw.as_deref().unwrap_or(raw);
                if has_filters {
                    let Ok(obj) = serde_json::from_slice::<Value>(effective_raw) else {
                        continue;
                    };
                    if (!selector.is_empty() && !matches_label_selector(&obj, &selector))
                        || (!field_selector.is_empty()
                            && !matches_field_selector(&obj, &field_selector))
                    {
                        continue;
                    }
                }
                if has_filters {
                    matched_keys.insert(String::from_utf8_lossy(&entry.key).into_owned());
                }
                initial_items.push((
                    entry.mod_revision,
                    build_added_frame(effective_raw, entry.mod_revision),
                ));
            }
            initial_items.sort_by_key(|(rev, _)| *rev);
            for (rev, frame) in initial_items {
                if tx.send(maybe_rewrite_watch_frame(frame, ov)).await.is_err() {
                    return;
                }
                if rev > last_sent_rev {
                    last_sent_rev = rev;
                }
            }
            let current_rev = state.store.current_revision().max(snapshot_rev);
            if current_rev > last_sent_rev {
                last_sent_rev = current_rev;
            }
            let bm = build_initial_events_end_bookmark_frame(&meta, last_sent_rev);
            if tx.send(bm).await.is_err() {
                return;
            }
        } else {
            let min_rev = requested_rv.unwrap_or(0);
            if min_rev == 0 {
                // No resourceVersion or resourceVersion=0: emit current matching objects as ADDED frames.
                let snapshot_rev = state.store.current_revision();
                let mut replay_items: Vec<(u64, Bytes)> = Vec::new();
                for entry in state.store.list_prefix(prefix.as_bytes()) {
                    let raw = trim_ascii_bytes(&entry.value);
                    if !is_json_object(raw) {
                        continue;
                    }
                    let converted_raw: Option<Bytes> = if let (Some(wh), Some(target_av)) =
                        (conversion_webhook.as_ref(), ov)
                        && let Ok(obj) = serde_json::from_slice::<Value>(raw)
                        && obj.get("apiVersion").and_then(Value::as_str) != Some(target_av)
                    {
                        match call_conversion_webhook(wh, target_av, vec![obj], Some(&state.store))
                            .await
                        {
                            Ok(mut out) if !out.is_empty() => {
                                serde_json::to_vec(&out.remove(0)).ok().map(Bytes::from)
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    let effective_raw: &[u8] = converted_raw.as_deref().unwrap_or(raw);
                    if has_filters {
                        let Ok(obj) = serde_json::from_slice::<Value>(effective_raw) else {
                            continue;
                        };
                        if (!selector.is_empty() && !matches_label_selector(&obj, &selector))
                            || (!field_selector.is_empty()
                                && !matches_field_selector(&obj, &field_selector))
                        {
                            continue;
                        }
                    }
                    if has_filters {
                        matched_keys.insert(String::from_utf8_lossy(&entry.key).into_owned());
                    }
                    replay_items.push((
                        entry.mod_revision,
                        build_added_frame(effective_raw, entry.mod_revision),
                    ));
                }
                replay_items.sort_by_key(|(rev, _)| *rev);
                for (rev, frame) in replay_items {
                    if tx.send(maybe_rewrite_watch_frame(frame, ov)).await.is_err() {
                        return;
                    }
                    sent_revs.insert(rev);
                    if rev > last_sent_rev {
                        last_sent_rev = rev;
                    }
                }
                if snapshot_rev > last_sent_rev {
                    last_sent_rev = snapshot_rev;
                }
            } else {
                // resourceVersion=N (N > 0): replay exact ADDED/MODIFIED/DELETED history from WatchHub.
                let hist_events = match state.watch_hub.events_after(&prefix, min_rev) {
                    Ok(evs) => evs,
                    Err(oldest_rev) => {
                        let _ = tx
                            .send(build_expired_error_frame(min_rev, oldest_rev))
                            .await;
                        return;
                    }
                };
                if has_filters {
                    for entry in state.store.list_prefix(prefix.as_bytes()) {
                        if entry.mod_revision > min_rev {
                            continue;
                        }
                        let raw = trim_ascii_bytes(&entry.value);
                        if let Ok(obj) = serde_json::from_slice::<Value>(raw)
                            && (selector.is_empty() || matches_label_selector(&obj, &selector))
                            && (field_selector.is_empty()
                                || matches_field_selector(&obj, &field_selector))
                        {
                            matched_keys.insert(String::from_utf8_lossy(&entry.key).into_owned());
                        }
                    }
                }
                for ev in hist_events {
                    if ev.revision <= initial_cutoff_rev || !sent_revs.insert(ev.revision) {
                        continue;
                    }
                    if has_filters {
                        if seen_keys.insert(ev.key.clone())
                            && !matched_keys.contains(&ev.key)
                            && let Some(ref prev) = ev.prev_object
                            && let Ok(prev_obj) = serde_json::from_slice::<Value>(prev)
                            && (selector.is_empty() || matches_label_selector(&prev_obj, &selector))
                            && (field_selector.is_empty()
                                || matches_field_selector(&prev_obj, &field_selector))
                        {
                            matched_keys.insert(ev.key.clone());
                        }
                        let now_matches =
                            watch_event_matches_filters(&ev, &selector, &field_selector);
                        if ev.is_delete {
                            let was_matched = matched_keys.remove(&ev.key);
                            if !was_matched && !now_matches {
                                last_sent_rev = ev.revision;
                                continue;
                            }
                            if tx
                                .send(maybe_rewrite_watch_frame(Bytes::clone(&ev.frame), ov))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        } else {
                            let was_matched = matched_keys.contains(&ev.key);
                            match (was_matched, now_matches) {
                                (true, true) => {
                                    if tx
                                        .send(maybe_rewrite_watch_frame(
                                            Bytes::clone(&ev.frame),
                                            ov,
                                        ))
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                                (false, true) => {
                                    matched_keys.insert(ev.key.clone());
                                    let frame = ev
                                        .raw_object
                                        .as_deref()
                                        .map(|raw| build_added_frame(raw, ev.revision))
                                        .unwrap_or_else(|| Bytes::clone(&ev.frame));
                                    if tx.send(maybe_rewrite_watch_frame(frame, ov)).await.is_err()
                                    {
                                        return;
                                    }
                                }
                                (true, false) => {
                                    matched_keys.remove(&ev.key);
                                    let frame = ev
                                        .raw_object
                                        .as_deref()
                                        .map(|raw| build_deleted_frame(raw, ev.revision))
                                        .unwrap_or_else(|| Bytes::clone(&ev.frame));
                                    if tx.send(maybe_rewrite_watch_frame(frame, ov)).await.is_err()
                                    {
                                        return;
                                    }
                                }
                                (false, false) => {}
                            }
                        }
                        last_sent_rev = ev.revision;
                        continue;
                    }
                    if tx
                        .send(maybe_rewrite_watch_frame(Bytes::clone(&ev.frame), ov))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    last_sent_rev = ev.revision;
                }
            }
            if allow_bookmarks && last_sent_rev > 0 {
                let bm = build_bookmark_frame(&meta, last_sent_rev);
                if tx.send(bm).await.is_err() {
                    return;
                }
            }
        }

        // 2. Live zero-copy broadcast loop + optional periodic BOOKMARK frames + timeoutSeconds.
        let mut ticker = tokio::time::interval(bookmark_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await; // consume immediate initial tick
        let deadline = timeout_seconds
            .map(|s| tokio::time::Instant::now() + std::time::Duration::from_secs(s));

        loop {
            tokio::select! {
                () = async {
                    if let Some(dl) = deadline {
                        tokio::time::sleep_until(dl).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    break;
                }
                ev_res = rx.recv() => {
                    match ev_res {
                        Ok(raw_ev) => {
                            if !raw_ev.key.starts_with(&prefix) {
                                continue;
                            }
                            if raw_ev.revision <= initial_cutoff_rev
                                || raw_ev.revision.saturating_add(4096) <= last_sent_rev
                                || !sent_revs.insert(raw_ev.revision)
                            {
                                continue;
                            }

                            let converted_ev = if conversion_webhook.is_some() {
                                maybe_convert_watch_event(
                                    &raw_ev,
                                    ov,
                                    conversion_webhook.as_ref(),
                                    &state.store,
                                )
                                .await
                            } else {
                                None
                            };
                            let ev: &BroadcastWatchEvent = converted_ev.as_ref().unwrap_or(&raw_ev);
                            if has_filters {
                                if is_resumed_watch
                                    && seen_keys.insert(ev.key.clone())
                                    && !matched_keys.contains(&ev.key)
                                    && let Some(ref prev) = ev.prev_object
                                    && let Ok(prev_obj) = serde_json::from_slice::<Value>(prev)
                                    && (selector.is_empty()
                                        || matches_label_selector(&prev_obj, &selector))
                                    && (field_selector.is_empty()
                                        || matches_field_selector(&prev_obj, &field_selector))
                                {
                                    matched_keys.insert(ev.key.clone());
                                }
                                let now_matches =
                                    watch_event_matches_filters(ev, &selector, &field_selector);
                                if ev.is_delete {
                                    let was_matched = matched_keys.remove(&ev.key);
                                    if !was_matched && !now_matches {
                                        if ev.revision > last_sent_rev {
                                            last_sent_rev = ev.revision;
                                        }
                                        continue;
                                    }
                                    if tx.send(maybe_rewrite_watch_frame(Bytes::clone(&ev.frame), ov)).await.is_err() {
                                        break;
                                    }
                                } else {
                                    let was_matched = matched_keys.contains(&ev.key);
                                    match (was_matched, now_matches) {
                                        (true, true) => {
                                            if tx.send(maybe_rewrite_watch_frame(Bytes::clone(&ev.frame), ov)).await.is_err() {
                                                break;
                                            }
                                        }
                                        (false, true) => {
                                            matched_keys.insert(ev.key.clone());
                                            let frame = ev
                                                .raw_object
                                                .as_deref()
                                                .map(|raw| build_added_frame(raw, ev.revision))
                                                .unwrap_or_else(|| Bytes::clone(&ev.frame));
                                            if tx.send(maybe_rewrite_watch_frame(frame, ov)).await.is_err() {
                                                break;
                                            }
                                        }
                                        (true, false) => {
                                            matched_keys.remove(&ev.key);
                                            let frame = ev
                                                .raw_object
                                                .as_deref()
                                                .map(|raw| build_deleted_frame(raw, ev.revision))
                                                .unwrap_or_else(|| Bytes::clone(&ev.frame));
                                            if tx.send(maybe_rewrite_watch_frame(frame, ov)).await.is_err() {
                                                break;
                                            }
                                        }
                                        (false, false) => {
                                            if ev.revision > last_sent_rev {
                                                last_sent_rev = ev.revision;
                                            }
                                            continue;
                                        }
                                    }
                                }
                                if ev.revision > last_sent_rev {
                                    last_sent_rev = ev.revision;
                                }
                                continue;
                            }
                            // Zero-copy Bytes clone from the shared Arc<Bytes> frame.
                            if tx.send(maybe_rewrite_watch_frame(Bytes::clone(&ev.frame), ov)).await.is_err() {
                                break;
                            }
                            if ev.revision > last_sent_rev {
                                last_sent_rev = ev.revision;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            let replay_from = last_sent_rev.saturating_sub(256).max(initial_cutoff_rev);
                            match state.watch_hub.events_after(&prefix, replay_from) {
                                Ok(missed) => {
                                    for missed_ev in missed {
                                        if missed_ev.revision <= initial_cutoff_rev
                                            || !sent_revs.insert(missed_ev.revision)
                                        {
                                            continue;
                                        }
                                        if tx
                                            .send(maybe_rewrite_watch_frame(
                                                Bytes::clone(&missed_ev.frame),
                                                ov,
                                            ))
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                        if missed_ev.revision > last_sent_rev {
                                            last_sent_rev = missed_ev.revision;
                                        }
                                    }
                                }
                                Err(oldest_rev) => {
                                    let _ = tx
                                        .send(build_expired_error_frame(last_sent_rev, oldest_rev))
                                        .await;
                                    break;
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                // The client went away. Without this branch a watch that filters
                // out every event (and did not ask for bookmarks) never tries to
                // send, so its task and subscription stay alive forever.
                () = tx.closed() => {
                    break;
                }
                _ = ticker.tick(), if allow_bookmarks => {
                    if last_sent_rev > 0 {
                        let bm = build_bookmark_frame(&meta, last_sent_rev);
                        if tx.send(bm).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    build_response(
        StatusCode::OK,
        "application/json",
        ShimBody::Stream(body_rx),
        version,
        false,
    )
}

fn generate_k8s_name(prefix: &str) -> String {
    const ALPHABET: &[u8] = b"bcdfghjklmnpqrstvwxz2456789";
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut x = nanos ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut suffix = String::with_capacity(5);
    for _ in 0..5 {
        x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let idx = (z as usize) % ALPHABET.len();
        suffix.push(ALPHABET[idx] as char);
    }
    format!("{prefix}{suffix}")
}

fn enrich_object(obj: &mut Value, meta: &ResourceMeta, ns: Option<&str>, name: &str, rev: u64) {
    if let Some(root) = obj.as_object_mut() {
        root.entry("apiVersion".to_string())
            .or_insert_with(|| Value::String(meta.api_version.to_string()));
        root.entry("kind".to_string())
            .or_insert_with(|| Value::String(meta.kind.to_string()));
        let md = root
            .entry("metadata".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(m) = md.as_object_mut() {
            m.insert("name".to_string(), Value::String(name.to_string()));
            if let Some(n) = ns {
                m.insert("namespace".to_string(), Value::String(n.to_string()));
            }
            m.entry("uid".to_string())
                .or_insert_with(|| Value::String(next_uid()));
            m.entry("creationTimestamp".to_string())
                .or_insert_with(|| Value::String(rfc3339_now()));
            m.entry("generation".to_string())
                .or_insert_with(|| json!(1));
            m.insert(
                "resourceVersion".to_string(),
                Value::String(rev.to_string()),
            );
        }
        if meta.api_version == "v1" && meta.kind == "Secret" {
            normalize_secret_string_data(root);
        }
    }
}

fn normalize_secret_string_data(root: &mut Map<String, Value>) {
    let Some(sdata) = root.remove("stringData") else {
        return;
    };
    let Some(smap) = sdata.as_object() else {
        return;
    };
    if smap.is_empty() {
        return;
    }
    let data_entry = root
        .entry("data".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(dmap) = data_entry.as_object_mut() {
        use base64::Engine as _;
        for (k, v) in smap {
            if let Some(s) = v.as_str() {
                dmap.insert(
                    k.clone(),
                    Value::String(base64::engine::general_purpose::STANDARD.encode(s.as_bytes())),
                );
            }
        }
    }
}

fn apply_pod_container_defaults(pod: &mut Value) {
    let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) else {
        return;
    };
    if spec
        .get("terminationGracePeriodSeconds")
        .is_none_or(Value::is_null)
    {
        spec.insert("terminationGracePeriodSeconds".to_string(), json!(30));
    }
    let sa_opt = spec
        .get("serviceAccountName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            spec.get("serviceAccount")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .map(ToString::to_string);
    if let Some(sa) = sa_opt {
        spec.entry("serviceAccountName".to_string())
            .or_insert_with(|| Value::String(sa.clone()));
        spec.entry("serviceAccount".to_string())
            .or_insert_with(|| Value::String(sa));
    }
    for field in ["containers", "initContainers", "ephemeralContainers"] {
        if let Some(arr) = spec.get_mut(field).and_then(Value::as_array_mut) {
            for c in arr {
                let Some(cm) = c.as_object_mut() else {
                    continue;
                };
                if cm
                    .get("terminationMessagePath")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
                {
                    cm.insert(
                        "terminationMessagePath".to_string(),
                        Value::String("/dev/termination-log".to_string()),
                    );
                }
                if cm
                    .get("terminationMessagePolicy")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
                {
                    cm.insert(
                        "terminationMessagePolicy".to_string(),
                        Value::String("File".to_string()),
                    );
                }
                if cm
                    .get("imagePullPolicy")
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
                {
                    let img = cm.get("image").and_then(Value::as_str).unwrap_or("");
                    let default_pull = if img.ends_with(":latest") || !img.contains(':') {
                        "Always"
                    } else {
                        "IfNotPresent"
                    };
                    cm.insert(
                        "imagePullPolicy".to_string(),
                        Value::String(default_pull.to_string()),
                    );
                }
                if let Some(ports) = cm.get_mut("ports").and_then(Value::as_array_mut) {
                    for p in ports {
                        if let Some(pm) = p.as_object_mut()
                            && pm
                                .get("protocol")
                                .and_then(Value::as_str)
                                .is_none_or(str::is_empty)
                        {
                            pm.insert("protocol".to_string(), Value::String("TCP".to_string()));
                        }
                    }
                }
            }
        }
    }
}

fn bump_generation(obj: &mut Value) {
    if obj.get("kind").and_then(Value::as_str) == Some("Event") {
        return;
    }
    if let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
        let next = m.get("generation").and_then(Value::as_i64).unwrap_or(1) + 1;
        m.insert("generation".to_string(), json!(next));
    }
}

/// Strips `null` values and empty objects/arrays recursively so semantically identical
/// specs (such as Go struct zero values `"resources": {}` or `"securityContext": {}`)
/// compare equal when deciding whether to increment `metadata.generation`.
fn canonicalize_for_spec_eq(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map {
                let c = canonicalize_for_spec_eq(val);
                let is_empty = match &c {
                    Value::Null => true,
                    Value::Object(m) => m.is_empty(),
                    Value::Array(a) => a.is_empty(),
                    _ => false,
                };
                if !is_empty {
                    out.insert(k.clone(), c);
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_for_spec_eq).collect()),
        other => other.clone(),
    }
}

fn optional_values_semantically_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(va), Some(vb)) => canonicalize_for_spec_eq(va) == canonicalize_for_spec_eq(vb),
        (Some(v), None) | (None, Some(v)) => match canonicalize_for_spec_eq(v) {
            Value::Null => true,
            Value::Object(m) => m.is_empty(),
            Value::Array(a) => a.is_empty(),
            _ => false,
        },
    }
}

fn set_pod_deletion_grace_period(
    obj: &mut Value,
    query: &HashMap<String, String>,
    body_bytes: &[u8],
) -> i64 {
    let from_query = query
        .get("gracePeriodSeconds")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|g| *g >= 0);
    let from_body =
        crate::protobuf::decode_request_body(None, body_bytes, "meta.k8s.io/v1", "DeleteOptions")
            .ok()
            .and_then(|v| v.get("gracePeriodSeconds").and_then(Value::as_i64))
            .filter(|g| *g >= 0);
    let from_spec = obj
        .get("spec")
        .and_then(|s| s.get("terminationGracePeriodSeconds"))
        .and_then(Value::as_i64)
        .filter(|g| *g >= 0);
    let grace = from_query.or(from_body).or(from_spec).unwrap_or(30);
    if let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
        if let Some(explicit) = from_query.or(from_body) {
            m.insert("deletionGracePeriodSeconds".to_string(), json!(explicit));
        } else {
            m.entry("deletionGracePeriodSeconds".to_string())
                .or_insert_with(|| json!(grace));
        }
    }
    grace
}

fn set_resource_version(obj: &mut Value, rev: u64) {
    if let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
        m.insert(
            "resourceVersion".to_string(),
            Value::String(rev.to_string()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use http_body_util::Full;
    use tachyk_store::StoreConfig;
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    async fn serve_k8s_http_on_listener<F>(
        listener: tokio::net::TcpListener,
        store: std::sync::Arc<tachyk_store::Store>,
        shutdown: F,
    ) -> std::io::Result<()>
    where
        F: std::future::Future<Output = ()>,
    {
        let mut config = super::HttpShimConfig::default();
        config.auth = None;
        super::serve_k8s_http_on_listener_with_config(listener, store, config, shutdown).await
    }

    #[tokio::test]
    async fn default_http_config_rejects_unauthenticated_requests() {
        let config = HttpShimConfig::default();
        let auth = config
            .auth
            .as_ref()
            .expect("default configuration must require authentication");
        assert!(!auth.trust_remote_user);
        assert!(auth.bearer_tokens.is_empty());

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = super::serve_k8s_http_on_listener(listener, store, async {
                let _ = stopped.await;
            })
            .await;
        });
        let (status, _) = http_req(addr, "GET", "/api/v1/namespaces/default/pods", None).await;
        assert_eq!(status, 401);
        let _ = stop.send(());
        let _ = handle.await;
    }

    async fn http_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        let (head, b) = resp
            .split_once("\r\n\r\n")
            .or_else(|| resp.split_once("\n\n"))
            .unwrap();
        let code: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, b.to_string())
    }

    #[tokio::test]
    async fn k8s_http_shim_discovery_crud_helm_labels_and_watch() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. Discovery & health
        let (c, b) = http_req(addr, "GET", "/version", None).await;
        assert_eq!(c, 200);
        assert!(b.contains("v1.38.0-tachyk"));
        let (c, b) = http_req(addr, "GET", "/readyz", None).await;
        assert_eq!(c, 200);
        assert_eq!(b, "ok");
        let (c, _) = http_req(addr, "GET", "/api/v1", None).await;
        assert_eq!(c, 200);
        let (c, _) = http_req(addr, "GET", "/apis/apps/v1", None).await;
        assert_eq!(c, 200);

        // 2. CRUD + 409 conflict + Helm v3 secret labelSelector
        let secret_body = r#"{"metadata":{"name":"sh.helm.release.v1.demo.v1","labels":{"owner":"helm","name":"demo"}},"type":"helm.sh/release.v1","data":{"release":"ZGF0YQ=="}}"#;
        let (c, b) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/secrets",
            Some(secret_body),
        )
        .await;
        assert_eq!(c, 201);
        assert!(b.contains("resourceVersion"));
        let (c, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/secrets",
            Some(secret_body),
        )
        .await;
        assert_eq!(c, 409);

        let other_secret =
            r#"{"metadata":{"name":"plain-sec","labels":{"owner":"app"}},"data":{}}"#;
        let (c, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/secrets",
            Some(other_secret),
        )
        .await;
        assert_eq!(c, 201);

        let (c, b) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/secrets?labelSelector=owner%3Dhelm",
            None,
        )
        .await;
        assert_eq!(c, 200);
        let list: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(list["items"].as_array().unwrap().len(), 1);
        assert_eq!(
            list["items"][0]["metadata"]["name"],
            "sh.helm.release.v1.demo.v1"
        );

        // 3. PATCH & DELETE
        let (c, b) = http_req(
            addr,
            "PATCH",
            "/api/v1/namespaces/default/secrets/plain-sec",
            Some(r#"{"metadata":{"labels":{"patched":"yes"}}}"#),
        )
        .await;
        assert_eq!(c, 200);
        assert!(b.contains(r#""patched":"yes""#));

        // 4. Watch streaming
        let mut ws = TcpStream::connect(addr).await.unwrap();
        ws.write_all(
            b"GET /api/v1/namespaces/default/configmaps?watch=true HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let (c, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(r#"{"metadata":{"name":"watch-cm"},"data":{"k":"v"}}"#),
        )
        .await;
        assert_eq!(c, 201);
        let mut buf = [0u8; 2048];
        let mut collected = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !collected.contains("watch-cm") && tokio::time::Instant::now() < deadline {
            let n = tokio::time::timeout(Duration::from_millis(500), ws.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            if n == 0 {
                break;
            }
            collected.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        assert!(
            collected.contains("watch-cm"),
            "watch stream must emit created configmap: {collected}"
        );

        let (c, _) = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/secrets/plain-sec",
            None,
        )
        .await;
        assert_eq!(c, 200);
        let (c, _) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/secrets/plain-sec",
            None,
        )
        .await;
        assert_eq!(c, 404);

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn k8s_http_shim_keep_alive_and_raw_json_passthrough() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut reader = BufReader::new(&mut stream);

        async fn send_and_read(
            reader: &mut BufReader<&mut TcpStream>,
            req: &str,
        ) -> (u16, String, String) {
            reader.get_mut().write_all(req.as_bytes()).await.unwrap();
            let mut status_line = String::new();
            reader.read_line(&mut status_line).await.unwrap();
            let code: u16 = status_line
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let mut cl = 0usize;
            let mut conn = String::new();
            loop {
                let mut h = String::new();
                reader.read_line(&mut h).await.unwrap();
                if h == "\r\n" || h == "\n" {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("content-length") {
                        cl = v.trim().parse().unwrap();
                    } else if k.trim().eq_ignore_ascii_case("connection") {
                        conn = v.trim().to_string();
                    }
                }
            }
            let mut body = vec![0u8; cl];
            reader.read_exact(&mut body).await.unwrap();
            (code, conn, String::from_utf8(body).unwrap())
        }

        let body = r#"{"metadata":{"name":"ka-cm"},"data":{"a":"1"}}"#;
        let post_req = format!(
            "POST /api/v1/namespaces/default/configmaps HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let (code, conn, _) = send_and_read(&mut reader, &post_req).await;
        assert_eq!(code, 201);
        assert_eq!(conn, "keep-alive");

        // Reuse the same TCP connection for GET and unfiltered LIST.
        let (code, conn, got) = send_and_read(
            &mut reader,
            "GET /api/v1/namespaces/default/configmaps/ka-cm HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(conn, "keep-alive");
        let got_v: Value = serde_json::from_str(&got).unwrap();
        assert_eq!(got_v["metadata"]["name"], "ka-cm");

        let (code, conn, list_body) = send_and_read(
            &mut reader,
            "GET /api/v1/namespaces/default/configmaps HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(conn, "close");
        let list_v: Value = serde_json::from_str(&list_body).unwrap();
        let items = list_v["items"].as_array().unwrap();
        assert!(items.iter().any(|i| i["metadata"]["name"] == "ka-cm"));
        assert!(
            items
                .iter()
                .any(|i| i["metadata"]["name"] == "kube-root-ca.crt")
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn watch_task_ends_when_client_disconnects_without_bookmarks() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener_with_config(
                listener,
                store,
                HttpShimConfig {
                    auth: None,
                    ..HttpShimConfig::default()
                },
                async {
                    let _ = rx.await;
                },
            )
            .await;
        });

        // Watch pods without bookmarks, then disconnect before any pod event.
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        client
            .write_all(
                b"GET /api/v1/pods?watch=true HTTP/1.1
Host: localhost

",
            )
            .await
            .unwrap();
        let mut buf = vec![0u8; 1024];
        let _ = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf)).await;
        let (_, metrics) = http_req(addr, "GET", "/metrics", None).await;
        assert!(
            metrics.contains("tachyk_watch_active_streams 1"),
            "{metrics}"
        );
        drop(client);

        // Only unrelated writes happen afterwards, so the watch never sends a frame.
        let (c, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(r#"{"metadata":{"name":"unrelated"},"data":{"k":"1"}}"#),
        )
        .await;
        assert_eq!(c, 201);

        let mut released = false;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let (_, metrics) = http_req(addr, "GET", "/metrics", None).await;
            if metrics.contains("tachyk_watch_active_streams 0") {
                released = true;
                break;
            }
        }
        assert!(released, "disconnected watch stream was not released");
        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn k8s_http_shim_watch_fanout_resource_version_resume_and_bookmarks() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let cfg = HttpShimConfig {
            bookmark_interval: Duration::from_millis(80),
            auth: None,
            ..HttpShimConfig::default()
        };
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener_with_config(listener, store, cfg, async {
                let _ = rx.await;
            })
            .await;
        });
        // Create two configmaps; record resourceVersion of the first.
        let (c, b1) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(r#"{"metadata":{"name":"cm-old"},"data":{"k":"1"}}"#),
        )
        .await;
        assert_eq!(c, 201);
        let v1: Value = serde_json::from_str(&b1).unwrap();
        let rv1 = v1["metadata"]["resourceVersion"].as_str().unwrap();
        let (c, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(r#"{"metadata":{"name":"cm-newer"},"data":{"k":"2"}}"#),
        )
        .await;
        assert_eq!(c, 201);

        // Open two concurrent watchers resuming from rv1 with allowWatchBookmarks=true.
        let mut w1 = TcpStream::connect(addr).await.unwrap();
        let mut w2 = TcpStream::connect(addr).await.unwrap();
        let watch_req = format!(
            "GET /api/v1/namespaces/default/configmaps?watch=true&resourceVersion={rv1}&allowWatchBookmarks=true HTTP/1.1\r\nHost: localhost\r\n\r\n"
        );
        w1.write_all(watch_req.as_bytes()).await.unwrap();
        w2.write_all(watch_req.as_bytes()).await.unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;
        // Now trigger a live mutation broadcast to both watchers.
        let (c, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(r#"{"metadata":{"name":"cm-live"},"data":{"k":"3"}}"#),
        )
        .await;
        assert_eq!(c, 201);

        async fn read_until(s: &mut TcpStream, needle: &str) -> String {
            let mut out = String::new();
            let mut buf = [0u8; 4096];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while !out.contains(needle) && tokio::time::Instant::now() < deadline {
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(400), s.read(&mut buf)).await
                {
                    if n == 0 {
                        break;
                    }
                    out.push_str(&String::from_utf8_lossy(&buf[..n]));
                }
            }
            out
        }

        let (out1, out2) = tokio::join!(
            read_until(&mut w1, "cm-live"),
            read_until(&mut w2, "cm-live")
        );
        for out in [&out1, &out2] {
            assert!(
                !out.contains("cm-old"),
                "must not replay objects at or before rv1: {out}"
            );
            assert!(out.contains("cm-newer"), "must replay newer object: {out}");
            assert!(
                out.contains(r#""type":"BOOKMARK""#),
                "must emit BOOKMARK frame: {out}"
            );
            assert!(
                out.contains("cm-live"),
                "must broadcast live event to all watchers: {out}"
            );
            assert_eq!(
                out.matches("cm-newer").count(),
                1,
                "must not duplicate replayed objects: {out}"
            );
        }

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn k8s_http_shim_http2_multiplexed_requests_and_watch() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // Stream 1: open a long-lived HTTP/2 watch stream with bookmarks.
        let watch_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=0&allowWatchBookmarks=true")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let watch_resp = sender.send_request(watch_req).await.unwrap();
        assert_eq!(watch_resp.version(), Version::HTTP_2);
        assert_eq!(watch_resp.status(), StatusCode::OK);
        let mut watch_body = watch_resp.into_body();

        // Stream 2: multiplex a POST over the exact same HTTP/2 connection.
        let post_req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/namespaces/default/configmaps")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"metadata":{"name":"h2-cm"},"data":{"proto":"h2"}}"#,
            )))
            .unwrap();
        let post_resp = sender.send_request(post_req).await.unwrap();
        assert_eq!(post_resp.version(), Version::HTTP_2);
        assert_eq!(post_resp.status(), StatusCode::CREATED);

        // Stream 3: multiplex a GET over the exact same HTTP/2 connection.
        let get_req = Request::builder()
            .method(Method::GET)
            .uri("/api/v1/namespaces/default/configmaps/h2-cm")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let get_resp = sender.send_request(get_req).await.unwrap();
        assert_eq!(get_resp.version(), Version::HTTP_2);
        assert_eq!(get_resp.status(), StatusCode::OK);
        let get_bytes = get_resp.into_body().collect().await.unwrap().to_bytes();
        assert!(std::str::from_utf8(&get_bytes).unwrap().contains("h2-cm"));

        // Verify the multiplexed HTTP/2 watch stream receives both BOOKMARK and h2-cm.
        let mut watch_text = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while (!watch_text.contains("h2-cm") || !watch_text.contains("BOOKMARK"))
            && tokio::time::Instant::now() < deadline
        {
            if let Ok(Some(Ok(frame))) =
                tokio::time::timeout(Duration::from_millis(500), watch_body.frame()).await
                && let Some(data) = frame.data_ref()
            {
                watch_text.push_str(&String::from_utf8_lossy(data));
            }
        }
        assert!(
            watch_text.contains("BOOKMARK") && watch_text.contains("h2-cm"),
            "h2 watch stream must emit BOOKMARK and h2-cm: {watch_text}"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    async fn http_req_with_headers(
        addr: SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let payload = body.unwrap_or("");
        let mut extra = String::new();
        for (k, v) in headers {
            extra.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        let (head, b) = resp
            .split_once("\r\n\r\n")
            .or_else(|| resp.split_once("\n\n"))
            .unwrap();
        let code: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (code, b.to_string())
    }

    #[tokio::test]
    async fn k8s_http_shim_rbac_authn_401_and_403_enforcement() {
        use tachyk_security::{PolicyRule, Role, RoleBinding};

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let rbac = RbacEngine::with_default_roles();
        rbac.upsert_role(Role {
            name: "team-a-dev".to_string(),
            rules: vec![PolicyRule {
                verbs: vec![Verb::Get, Verb::List, Verb::Watch, Verb::Put],
                resource_prefixes: vec!["configmaps/".to_string()],
                namespaces: vec!["team-a".to_string()],
            }],
        });
        rbac.bind(RoleBinding {
            subject: "alice".to_string(),
            role: "team-a-dev".to_string(),
        });

        let mut tokens = HashMap::new();
        tokens.insert("tok-admin".to_string(), "admin".to_string());
        tokens.insert("tok-viewer".to_string(), "viewer".to_string());
        tokens.insert("tok-alice".to_string(), "alice".to_string());

        let mut cfg = HttpShimConfig {
            // Unit test explicitly exercising opt-in proxy header auth.
            auth: Some(HttpAuthConfig {
                rbac,
                bearer_tokens: tokens,
                trust_remote_user: false,
                oidc: None,
            }),
            ..HttpShimConfig::default()
        };
        if let Some(auth) = cfg.auth.as_mut() {
            auth.trust_remote_user = true;
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener_with_config(listener, store, cfg, async {
                let _ = rx.await;
            })
            .await;
        });

        // Health probes stay open even with RBAC enabled.
        let (c, b) = http_req(addr, "GET", "/readyz", None).await;
        assert_eq!(c, 200);
        assert_eq!(b, "ok");

        // Missing credentials -> 401 Unauthorized K8s Status JSON.
        let (c, b) = http_req(addr, "GET", "/api/v1/namespaces/default/configmaps", None).await;
        assert_eq!(c, 401);
        let status: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(status["kind"], "Status");
        assert_eq!(status["reason"], "Unauthorized");
        assert_eq!(status["code"], 401);

        // Invalid bearer token -> 401 Unauthorized.
        let (c, _) = http_req_with_headers(
            addr,
            "GET",
            "/api/v1/namespaces/default/configmaps",
            &[("Authorization", "Bearer bad-token")],
            None,
        )
        .await;
        assert_eq!(c, 401);

        // Viewer can list, but cannot create -> 403 Forbidden K8s Status JSON.
        let (c, _) = http_req_with_headers(
            addr,
            "GET",
            "/api/v1/namespaces/default/configmaps",
            &[("Authorization", "Bearer tok-viewer")],
            None,
        )
        .await;
        assert_eq!(c, 200);

        let (c, b) = http_req_with_headers(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            &[("Authorization", "Bearer tok-viewer")],
            Some(r#"{"metadata":{"name":"denied-cm"}}"#),
        )
        .await;
        assert_eq!(c, 403);
        let status: Value = serde_json::from_str(&b).unwrap();
        assert_eq!(status["kind"], "Status");
        assert_eq!(status["reason"], "Forbidden");
        assert_eq!(status["code"], 403);

        // Admin can create and delete.
        let (c, _) = http_req_with_headers(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            &[("Authorization", "Bearer tok-admin")],
            Some(r#"{"metadata":{"name":"admin-cm"}}"#),
        )
        .await;
        assert_eq!(c, 201);

        // Namespace-scoped role (alice): allowed on configmaps in team-a, forbidden in team-b and on secrets.
        let (c, _) = http_req_with_headers(
            addr,
            "POST",
            "/api/v1/namespaces/team-a/configmaps",
            &[("Authorization", "Bearer tok-alice")],
            Some(r#"{"metadata":{"name":"a-cm"}}"#),
        )
        .await;
        assert_eq!(c, 201);

        let (c, _) = http_req_with_headers(
            addr,
            "POST",
            "/api/v1/namespaces/team-b/configmaps",
            &[("Authorization", "Bearer tok-alice")],
            Some(r#"{"metadata":{"name":"b-cm"}}"#),
        )
        .await;
        assert_eq!(c, 403);

        let (c, _) = http_req_with_headers(
            addr,
            "GET",
            "/api/v1/namespaces/team-a/secrets",
            &[("Authorization", "Bearer tok-alice")],
            None,
        )
        .await;
        assert_eq!(c, 403);

        // X-Remote-User authentication when trust_remote_user is enabled.
        let (c, _) = http_req_with_headers(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/configmaps/admin-cm",
            &[("X-Remote-User", "admin")],
            None,
        )
        .await;
        assert_eq!(c, 200);

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn k8s_http_shim_prometheus_metrics_endpoint() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        // Drive a real POST + GET to populate store and HTTP metrics.
        let (c, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(r#"{"metadata":{"name":"metrics-cm"},"data":{"a":"b"}}"#),
        )
        .await;
        assert_eq!(c, 201);
        let (c, _) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/configmaps/metrics-cm",
            None,
        )
        .await;
        assert_eq!(c, 200);

        // Fetch /metrics and inspect headers + Prometheus exposition format.
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        let (head, body) = resp
            .split_once("\r\n\r\n")
            .or_else(|| resp.split_once("\n\n"))
            .unwrap();
        assert!(
            head.starts_with("HTTP/1.1 200 OK"),
            "unexpected head: {head}"
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("content-type: text/plain; version=0.0.4; charset=utf-8"),
            "missing prometheus content-type: {head}"
        );
        assert!(
            body.contains(
                r#"tachyk_http_requests_total{method="POST",resource="configmaps",status="201"} 1"#
            ),
            "missing POST counter: {body}"
        );
        assert!(
            body.contains(
                r#"tachyk_http_requests_total{method="GET",resource="configmaps",status="200"} 1"#
            ),
            "missing GET counter: {body}"
        );
        assert!(
            body.contains("tachyk_http_request_duration_seconds_sum "),
            "{body}"
        );
        assert!(
            body.contains("tachyk_http_request_duration_seconds_count 2"),
            "{body}"
        );
        assert!(body.contains("tachyk_watch_active_streams 0"), "{body}");
        assert!(
            body.contains("tachyk_watch_events_broadcast_total 0"),
            "{body}"
        );
        assert!(body.contains("tachyk_store_live_keys "), "{body}");
        assert!(body.contains("tachyk_store_revision "), "{body}");
        assert!(body.contains("tachyk_csi_volumes_total 0"), "{body}");
        assert!(body.contains("tachyk_csi_snapshots_total 0"), "{body}");
        assert!(body.contains("tachyk_store_durable_revision "), "{body}");
        assert!(body.contains("tachyk_wal_bytes_total "), "{body}");
        assert!(
            body.contains("tachyk_wal_backend_info{backend=\""),
            "{body}"
        );
        assert!(
            body.contains("tachyk_kernel_feature_enabled{feature=\"splice\"}"),
            "{body}"
        );
        assert!(body.contains("tachyk_landlock_abi_version "), "{body}");
        assert!(
            body.contains("tachyk_process_resident_memory_bytes "),
            "{body}"
        );
        assert!(body.contains("tachyk_process_open_fds "), "{body}");
        assert!(
            body.contains("tachyk_proxy_forward_bytes_total{mode=\"splice\"}"),
            "{body}"
        );
        assert!(
            body.contains("tachyk_proxy_forward_bytes_total{mode=\"userspace\"}"),
            "{body}"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn admission_policy_and_mutating_webhook_enforce_on_http_shim() {
        use base64::Engine;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), Default::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        // Start a tiny local mutating webhook server that injects metadata.labels.mutated = "yes"
        let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wh_addr = wh_listener.local_addr().unwrap();
        let wh_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = wh_listener.accept().await {
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await;
                let patch = serde_json::json!([
                    { "op": "add", "path": "/metadata/labels/mutated", "value": "yes" }
                ]);
                let patch_b64 = base64::engine::general_purpose::STANDARD
                    .encode(serde_json::to_vec(&patch).unwrap());
                let resp_json = serde_json::json!({
                    "apiVersion": "admission.k8s.io/v1",
                    "kind": "AdmissionReview",
                    "response": {
                        "uid": "any",
                        "allowed": true,
                        "patchType": "JSONPatch",
                        "patch": patch_b64
                    }
                });
                let body = serde_json::to_vec(&resp_json).unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            }
        });

        // 1. Register ValidatingAdmissionPolicy requiring app label
        let policy = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": { "name": "require-app-label" },
            "spec": {
                "matchConstraints": {
                    "resourceRules": [{
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE", "UPDATE"],
                        "resources": ["pods"]
                    }]
                },
                "validations": [{
                    "expression": "has(object.metadata.labels) && has(object.metadata.labels.app)",
                    "message": "pods must carry metadata.labels.app"
                }]
            }
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
            Some(&policy.to_string()),
        )
        .await;
        assert_eq!(st, 201);

        let binding = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": { "name": "require-app-label-binding" },
            "spec": {
                "policyName": "require-app-label",
                "validationActions": ["Deny"]
            }
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings",
            Some(&binding.to_string()),
        )
        .await;
        assert_eq!(st, 201);

        // 2. Register MutatingWebhookConfiguration
        let mwh = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingWebhookConfiguration",
            "metadata": { "name": "inject-mutated-label" },
            "webhooks": [{
                "name": "mutate.tachyk.dev",
                "rules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["pods"]
                }],
                "clientConfig": { "url": format!("http://{wh_addr}/mutate") },
                "failurePolicy": "Fail"
            }]
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations",
            Some(&mwh.to_string()),
        )
        .await;
        assert_eq!(st, 201);

        // 3. Compliant Pod: mutated by webhook and allowed by CEL policy
        let good_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "ok-pod", "labels": { "app": "demo" } },
            "spec": { "containers": [] }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&good_pod.to_string()),
        )
        .await;
        assert_eq!(st, 201, "{body}");
        let created: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(created["metadata"]["labels"]["mutated"], "yes");

        // Remove mutating webhook before testing denial
        let (st, _) = http_req(
            addr,
            "DELETE",
            "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations/inject-mutated-label",
            None,
        )
        .await;
        assert_eq!(st, 200);

        // 4. Non-compliant Pod: denied with 403 Forbidden and policy message
        let bad_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "bad-pod" },
            "spec": { "containers": [] }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&bad_pod.to_string()),
        )
        .await;
        assert_eq!(st, 422, "{body}");
        assert!(
            body.contains("pods must carry metadata.labels.app"),
            "{body}"
        );

        let _ = wh_task.await;
        let _ = tx.send(());
        let _ = srv.await;
    }
    #[test]
    fn field_selector_matches_booleans_numbers_and_default_unschedulable() {
        let schedulable_explicit = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "n1" },
            "spec": { "unschedulable": false }
        });
        let schedulable_default = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "n2" },
            "spec": {}
        });
        let unschedulable = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "n3" },
            "spec": { "unschedulable": true }
        });
        let numbered = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "p1", "generation": 3 }
        });

        assert!(matches_field_selector(
            &schedulable_explicit,
            "spec.unschedulable=false"
        ));
        assert!(matches_field_selector(
            &schedulable_explicit,
            "spec.unschedulable!=true"
        ));
        assert!(!matches_field_selector(
            &schedulable_explicit,
            "spec.unschedulable=true"
        ));

        assert!(matches_field_selector(
            &schedulable_default,
            "spec.unschedulable=false"
        ));
        assert!(matches_field_selector(
            &schedulable_default,
            "spec.unschedulable!=true"
        ));
        assert!(!matches_field_selector(
            &schedulable_default,
            "spec.unschedulable=true"
        ));

        assert!(matches_field_selector(
            &unschedulable,
            "spec.unschedulable=true"
        ));
        assert!(!matches_field_selector(
            &unschedulable,
            "spec.unschedulable=false"
        ));

        assert!(matches_field_selector(&numbered, "metadata.generation=3"));
        assert!(!matches_field_selector(&numbered, "metadata.generation=4"));
    }

    #[tokio::test]
    async fn aggregated_discovery_returns_negotiated_content_type_header() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        // Raw HTTP/1.1 request to inspect exact Content-Type header on /api and /apis
        async fn raw_get_ct(
            addr: std::net::SocketAddr,
            path: &str,
            accept: &str,
        ) -> (u16, String, Value) {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            let (head, body) = text.split_once("\r\n\r\n").unwrap();
            let status: u16 = head
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let ct = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-type") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap_or_default();
            let json_val: Value = serde_json::from_str(body).unwrap();
            (status, ct, json_val)
        }

        let v2_accept = "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList,application/json";
        let (st, ct, v) = raw_get_ct(addr, "/api", v2_accept).await;
        assert_eq!(st, 200);
        assert_eq!(
            ct,
            "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList"
        );
        assert_eq!(v["apiVersion"], "apidiscovery.k8s.io/v2");
        assert_eq!(v["kind"], "APIGroupDiscoveryList");

        let (st, ct, v) = raw_get_ct(addr, "/apis", v2_accept).await;
        assert_eq!(st, 200);
        assert_eq!(
            ct,
            "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList"
        );
        assert_eq!(v["apiVersion"], "apidiscovery.k8s.io/v2");

        let v2beta1_accept =
            "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList";
        let (st, ct, v) = raw_get_ct(addr, "/api", v2beta1_accept).await;
        assert_eq!(st, 200);
        assert_eq!(
            ct,
            "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList"
        );
        assert_eq!(v["apiVersion"], "apidiscovery.k8s.io/v2beta1");

        let (st, ct, v) = raw_get_ct(addr, "/api", "application/json").await;
        assert_eq!(st, 200);
        assert_eq!(ct, "application/json");
        assert_eq!(v["kind"], "APIVersions");

        let _ = tx.send(());
        let _ = srv.await;
    }
    #[tokio::test]
    async fn protobuf_namespace_create_and_auto_default_service_account() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let captured = b"k8s\x00\n\x0f\n\x02v1\x12\tNamespace\x12#\n\x1b\n\x0bconformance\x12\x00\x1a\x00\"\x00*\x002\x008\x00B\x00\x12\x00\x1a\x02\n\x00\x1a\x00\"\x00";
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let header = format!(
            "POST /api/v1/namespaces HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/vnd.kubernetes.protobuf\r\nAccept: application/vnd.kubernetes.protobuf,application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            captured.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(captured).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(
            head.starts_with("HTTP/1.1 201"),
            "unexpected response: {head}\n{body}"
        );
        let created: Value = serde_json::from_str(body).unwrap();
        assert_eq!(created["kind"], "Namespace");
        assert_eq!(created["metadata"]["name"], "conformance");
        assert_eq!(created["status"]["phase"], "Active");

        // Verify auto-created default ServiceAccount in the new namespace.
        let (st, sa_body) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/conformance/serviceaccounts/default",
            None,
        )
        .await;
        assert_eq!(st, 200, "{sa_body}");
        let sa: Value = serde_json::from_str(&sa_body).unwrap();
        assert_eq!(sa["kind"], "ServiceAccount");
        assert_eq!(sa["metadata"]["name"], "default");
        assert_eq!(sa["metadata"]["namespace"], "conformance");

        // Verify auto-created kube-root-ca.crt ConfigMap in both default and conformance namespaces.
        for ns in ["default", "conformance"] {
            let (st, ca_body) = http_req(
                addr,
                "GET",
                &format!("/api/v1/namespaces/{ns}/configmaps/kube-root-ca.crt"),
                None,
            )
            .await;
            assert_eq!(st, 200, "missing kube-root-ca.crt in {ns}: {ca_body}");
            let ca_cm: Value = serde_json::from_str(&ca_body).unwrap();
            assert_eq!(ca_cm["kind"], "ConfigMap");
            assert_eq!(ca_cm["metadata"]["name"], "kube-root-ca.crt");
            let pem = ca_cm["data"]["ca.crt"].as_str().unwrap_or("");
            assert!(pem.contains("-----BEGIN CERTIFICATE-----"), "{pem}");
            assert!(pem.contains("-----END CERTIFICATE-----"), "{pem}");
        }

        let _ = tx.send(());
        let _ = srv.await;
    }
    #[tokio::test]
    async fn watch_list_client_send_initial_events_and_bookmark() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        // Pre-seed two ConfigMaps before starting WatchListClient stream.
        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(r#"{"metadata":{"name":"wl-keep","labels":{"app":"wl"}}}"#),
        )
        .await;
        assert_eq!(st, 201);
        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(r#"{"metadata":{"name":"wl-skip","labels":{"app":"other"}}}"#),
        )
        .await;
        assert_eq!(st, 201);

        let mut watch = TcpStream::connect(addr).await.unwrap();
        watch
            .write_all(
                b"GET /api/v1/namespaces/default/configmaps?watch=true&sendInitialEvents=true&allowWatchBookmarks=true&labelSelector=app%3Dwl HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .await
            .unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut live_posted = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(200), watch.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    buf.extend_from_slice(&tmp[..n]);
                    let text = String::from_utf8_lossy(&buf);
                    if !live_posted && text.contains("k8s.io/initial-events-end") {
                        live_posted = true;
                        let (st, _) = http_req(
                            addr,
                            "POST",
                            "/api/v1/namespaces/default/configmaps",
                            Some(r#"{"metadata":{"name":"wl-live","labels":{"app":"wl"}}}"#),
                        )
                        .await;
                        assert_eq!(st, 201);
                    }
                    if text.contains("wl-live") {
                        break;
                    }
                }
                _ => {}
            }
        }

        let text = String::from_utf8_lossy(&buf);
        let idx_keep = text.find("wl-keep").expect("missing initial ADDED wl-keep");
        let idx_bm = text
            .find(r#""k8s.io/initial-events-end":"true""#)
            .expect("missing initial-events-end BOOKMARK");
        let idx_live = text.find("wl-live").expect("missing live ADDED wl-live");
        assert!(idx_keep < idx_bm, "initial ADDED must precede BOOKMARK");
        assert!(idx_bm < idx_live, "BOOKMARK must precede live ADDED");
        assert!(!text.contains("wl-skip"), "filtered object must not appear");

        let _ = tx.send(());
        let _ = srv.await;
    }
    #[tokio::test]
    async fn rbac_v1_crud_protobuf_discovery_and_all_categories() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. Legacy discovery: /apis/rbac.authorization.k8s.io/v1 & categories: ["all"] on /api/v1
        let (st, rbac_list) =
            http_req(addr, "GET", "/apis/rbac.authorization.k8s.io/v1", None).await;
        assert_eq!(st, 200, "{rbac_list}");
        let rbac_v: Value = serde_json::from_str(&rbac_list).unwrap();
        let rbac_names: Vec<&str> = rbac_v["resources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["name"].as_str())
            .collect();
        for expected in [
            "clusterroles",
            "clusterrolebindings",
            "roles",
            "rolebindings",
        ] {
            assert!(
                rbac_names.contains(&expected),
                "missing {expected} in {rbac_names:?}"
            );
        }

        let (st, core_list) = http_req(addr, "GET", "/api/v1", None).await;
        assert_eq!(st, 200);
        let core_v: Value = serde_json::from_str(&core_list).unwrap();
        let pods_entry = core_v["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == "pods")
            .unwrap();
        assert_eq!(pods_entry["categories"], json!(["all"]));

        // 2. Aggregated Discovery v2 includes rbac.authorization.k8s.io and categories: ["all"]
        let (st, agg_apis) = http_req_with_headers(
            addr,
            "GET",
            "/apis",
            &[(
                "Accept",
                "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList",
            )],
            None,
        )
        .await;
        assert_eq!(st, 200);
        let agg_v: Value = serde_json::from_str(&agg_apis).unwrap();
        assert!(
            agg_v["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["metadata"]["name"] == "rbac.authorization.k8s.io"),
            "rbac.authorization.k8s.io missing from aggregated /apis"
        );
        let apps_group = agg_v["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["metadata"]["name"] == "apps")
            .unwrap();
        let dep_entry = apps_group["versions"][0]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["resource"] == "deployments")
            .unwrap();
        assert_eq!(dep_entry["categories"], json!(["all"]));

        // 3. JSON CRUD for ClusterRole, ClusterRoleBinding, Role, RoleBinding
        let (st, cr_body) = http_req(
            addr,
            "POST",            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            Some(r#"{"metadata":{"name":"conformance-role"},"rules":[{"apiGroups":["*"],"resources":["*"],"verbs":["*"]}]}"#),
        )
        .await;
        assert_eq!(st, 201, "{cr_body}");
        assert_eq!(
            serde_json::from_str::<Value>(&cr_body).unwrap()["kind"],
            "ClusterRole"
        );

        let (st, role_body) = http_req(
            addr,
            "POST",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
            Some(r#"{"metadata":{"name":"ns-reader"},"rules":[{"apiGroups":[""],"resources":["pods"],"verbs":["get","list"]}]}"#),
        )
        .await;
        assert_eq!(st, 201, "{role_body}");

        let (st, rb_body) = http_req(
            addr,
            "POST",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings",
            Some(r#"{"metadata":{"name":"ns-reader-binding"},"subjects":[{"kind":"ServiceAccount","name":"default","namespace":"default"}],"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":"ns-reader"}}"#),
        )
        .await;
        assert_eq!(st, 201, "{rb_body}");

        // 4. Protobuf POST /apis/rbac.authorization.k8s.io/v1/clusterrolebindings
        fn pb_field(out: &mut Vec<u8>, num: u32, data: &[u8]) {
            let mut tag = (u64::from(num) << 3) | 2;
            loop {
                let mut b = (tag & 0x7f) as u8;
                tag >>= 7;
                if tag != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if tag == 0 {
                    break;
                }
            }
            let mut len = data.len() as u64;
            loop {
                let mut b = (len & 0x7f) as u8;
                len >>= 7;
                if len != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if len == 0 {
                    break;
                }
            }
            out.extend_from_slice(data);
        }
        let mut md = Vec::new();
        pb_field(&mut md, 1, b"conformance-crb");
        let mut subj = Vec::new();
        pb_field(&mut subj, 1, b"ServiceAccount");
        pb_field(&mut subj, 3, b"conformance-sa");
        pb_field(&mut subj, 4, b"conformance");
        let mut rref = Vec::new();
        pb_field(&mut rref, 1, b"rbac.authorization.k8s.io");
        pb_field(&mut rref, 2, b"ClusterRole");
        pb_field(&mut rref, 3, b"conformance-role");
        let mut crb_raw = Vec::new();
        pb_field(&mut crb_raw, 1, &md);
        pb_field(&mut crb_raw, 2, &subj);
        pb_field(&mut crb_raw, 3, &rref);
        let mut tm = Vec::new();
        pb_field(&mut tm, 1, b"rbac.authorization.k8s.io/v1");
        pb_field(&mut tm, 2, b"ClusterRoleBinding");
        let mut wire = Vec::from(&b"k8s\x00"[..]);
        pb_field(&mut wire, 1, &tm);
        pb_field(&mut wire, 2, &crb_raw);

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let hdr = format!(
            "POST /apis/rbac.authorization.k8s.io/v1/clusterrolebindings HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/vnd.kubernetes.protobuf\r\nAccept: application/vnd.kubernetes.protobuf,application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            wire.len()
        );
        stream.write_all(hdr.as_bytes()).await.unwrap();
        stream.write_all(&wire).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(
            head.starts_with("HTTP/1.1 201"),
            "unexpected: {head}\n{body}"
        );
        let crb: Value = serde_json::from_str(body).unwrap();
        assert_eq!(crb["kind"], "ClusterRoleBinding");
        assert_eq!(crb["metadata"]["name"], "conformance-crb");
        assert_eq!(crb["roleRef"]["name"], "conformance-role");

        let _ = tx.send(());
        let _ = srv.await;
    }
    #[test]
    fn rfc3339_now_returns_real_utc_timestamp() {
        let ts = rfc3339_now();
        assert_eq!(ts.len(), 20, "expected YYYY-MM-DDTHH:MM:SSZ, got {ts}");
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[7..8], "-");
        assert_eq!(&ts[10..11], "T");
        assert_eq!(&ts[13..14], ":");
        assert_eq!(&ts[16..17], ":");
        let year: u32 = ts[0..4].parse().unwrap();
        let month: u32 = ts[5..7].parse().unwrap();
        let day: u32 = ts[8..10].parse().unwrap();
        let hour: u32 = ts[11..13].parse().unwrap();
        let min: u32 = ts[14..16].parse().unwrap();
        let sec: u32 = ts[17..19].parse().unwrap();
        assert!(year >= 2024);
        assert!((1..=12).contains(&month));
        assert!((1..=31).contains(&day));
        assert!(hour <= 23 && min <= 59 && sec <= 59);
    }
    #[tokio::test]
    async fn watch_restart_replays_added_modified_deleted_since_last_rv() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        // (a) Create ConfigMap 1 and capture rv1
        let (st, b1) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(r#"{"metadata":{"name":"cm-base"}}"#),
        )
        .await;
        assert_eq!(st, 201);
        let rv1 = serde_json::from_str::<Value>(&b1).unwrap()["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .to_string();

        // (b) While disconnected: create cm-2 (ADDED), modify cm-2 (MODIFIED), delete cm-2 (DELETED)
        let (st, b2) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(r#"{"metadata":{"name":"cm-2"},"data":{"v":"1"}}"#),
        )
        .await;
        assert_eq!(st, 201);
        let rv2 = serde_json::from_str::<Value>(&b2).unwrap()["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .to_string();
        let (st, _) = http_req(
            addr,
            "PUT",
            "/api/v1/namespaces/default/configmaps/cm-2",
            Some(&format!(
                r#"{{"metadata":{{"name":"cm-2","resourceVersion":"{rv2}"}},"data":{{"v":"2"}}}}"#
            )),
        )
        .await;
        assert_eq!(st, 200);
        let (st, _) = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/configmaps/cm-2",
            None,
        )
        .await;
        assert_eq!(st, 200);
        tokio::time::sleep(Duration::from_millis(30)).await;

        // (c) Restart watch at resourceVersion=rv1 -> must replay ADDED, MODIFIED, DELETED in order, then live ADDED
        let mut watch = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /api/v1/namespaces/default/configmaps?watch=true&resourceVersion={rv1} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        );
        watch.write_all(req.as_bytes()).await.unwrap();

        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let mut posted_live = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(200), watch.read(&mut tmp)).await {
                Ok(Ok(n)) if n > 0 => {
                    buf.extend_from_slice(&tmp[..n]);
                    let text = String::from_utf8_lossy(&buf);
                    if !posted_live && text.contains(r#""type":"DELETED""#) {
                        posted_live = true;
                        let (st, _) = http_req(
                            addr,
                            "POST",
                            "/api/v1/namespaces/default/configmaps",
                            Some(r#"{"metadata":{"name":"cm-live"}}"#),
                        )
                        .await;
                        assert_eq!(st, 201);
                    }
                    if text.contains("cm-live") {
                        break;
                    }
                }
                _ => {}
            }
        }

        let text = String::from_utf8_lossy(&buf);
        let i_add = text.find(r#""type":"ADDED""#).expect("missing ADDED cm-2");
        let i_mod = text
            .find(r#""type":"MODIFIED""#)
            .expect("missing MODIFIED cm-2");
        let i_del = text
            .find(r#""type":"DELETED""#)
            .expect("missing DELETED cm-2");
        let i_live = text.find("cm-live").expect("missing live ADDED cm-live");
        assert!(
            i_add < i_mod && i_mod < i_del && i_del < i_live,
            "wrong order: {text}"
        );
        assert!(
            !text.contains("cm-base"),
            "must not replay rv1 object: {text}"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }
    #[tokio::test]
    async fn resource_quota_status_hard_and_used_tracks_quotas_and_services_over_protobuf() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces",
            Some(r#"{"metadata":{"name":"rq-ns"}}"#),
        )
        .await;
        assert_eq!(st, 201);

        // Encode ResourceQuota with spec.hard = { resourcequotas: "2", services: "5" } in K8s Protobuf
        fn pb_bytes(out: &mut Vec<u8>, num: u32, data: &[u8]) {
            let mut tag = (u64::from(num) << 3) | 2;
            loop {
                let mut b = (tag & 0x7f) as u8;
                tag >>= 7;
                if tag != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if tag == 0 {
                    break;
                }
            }
            let mut len = data.len() as u64;
            loop {
                let mut b = (len & 0x7f) as u8;
                len >>= 7;
                if len != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if len == 0 {
                    break;
                }
            }
            out.extend_from_slice(data);
        }
        fn pb_hard_entry(k: &str, v: &str) -> Vec<u8> {
            let mut q = Vec::new();
            pb_bytes(&mut q, 1, v.as_bytes());
            let mut e = Vec::new();
            pb_bytes(&mut e, 1, k.as_bytes());
            pb_bytes(&mut e, 2, &q);
            e
        }
        let mut md = Vec::new();
        pb_bytes(&mut md, 1, b"test-quota");
        pb_bytes(&mut md, 3, b"rq-ns");
        let mut spec = Vec::new();
        pb_bytes(&mut spec, 1, &pb_hard_entry("resourcequotas", "2"));
        pb_bytes(&mut spec, 1, &pb_hard_entry("services", "5"));
        let mut rq_raw = Vec::new();
        pb_bytes(&mut rq_raw, 1, &md);
        pb_bytes(&mut rq_raw, 2, &spec);
        let mut tm = Vec::new();
        pb_bytes(&mut tm, 1, b"v1");
        pb_bytes(&mut tm, 2, b"ResourceQuota");
        let mut wire = Vec::from(&b"k8s\x00"[..]);
        pb_bytes(&mut wire, 1, &tm);
        pb_bytes(&mut wire, 2, &rq_raw);

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let hdr = format!(
            "POST /api/v1/namespaces/rq-ns/resourcequotas HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/vnd.kubernetes.protobuf\r\nAccept: application/vnd.kubernetes.protobuf,application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            wire.len()
        );
        stream.write_all(hdr.as_bytes()).await.unwrap();
        stream.write_all(&wire).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 201"), "{text}");

        let (st, q_body) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/rq-ns/resourcequotas/test-quota",
            None,
        )
        .await;
        assert_eq!(st, 200);
        let q: Value = serde_json::from_str(&q_body).unwrap();
        assert_eq!(q["status"]["used"]["resourcequotas"], "1");
        assert_eq!(q["status"]["used"]["services"], "0");

        // Create a Service -> status.used.services becomes "1"
        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/rq-ns/services",
            Some(r#"{"metadata":{"name":"rq-svc"},"spec":{"ports":[{"port":80}]}}"#),
        )
        .await;
        assert_eq!(st, 201);
        let (st, q_body) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/rq-ns/resourcequotas/test-quota",
            None,
        )
        .await;
        assert_eq!(st, 200);
        let q: Value = serde_json::from_str(&q_body).unwrap();
        assert_eq!(q["status"]["used"]["services"], "1");

        // Delete the Service -> status.used.services returns to "0"
        let (st, _) = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/rq-ns/services/rq-svc",
            None,
        )
        .await;
        assert_eq!(st, 200);
        let (st, q_body) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/rq-ns/resourcequotas/test-quota",
            None,
        )
        .await;
        assert_eq!(st, 200);
        let q: Value = serde_json::from_str(&q_body).unwrap();
        assert_eq!(q["status"]["used"]["services"], "0");

        let _ = tx.send(());
        let _ = srv.await;
    }
    #[tokio::test]
    async fn k8s_pod_bridges_to_node_scheduling_native_status_and_kubelet_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let store_for_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_for_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. Register a Ready native node via store (simulating tachyk agent)
        let mut labels = std::collections::BTreeMap::new();
        labels.insert(
            "kubernetes.io/hostname".to_string(),
            "tachyk-node-1".to_string(),
        );
        let node = tachyk_scheduler::Node {
            name: "tachyk-node-1".to_string(),
            cpu_capacity_millis: 4000,
            mem_capacity_mib: 8192,
            cpu_allocatable_millis: 4000,
            mem_allocatable_mib: 8192,
            labels,
            taints: Vec::new(),
            ready: true,
            extended_allocatable: std::collections::BTreeMap::new(),
        };
        store
            .put(
                tachyk_scheduler::node_key(&node.name).into_bytes(),
                node.encode().to_vec(),
            )
            .unwrap();
        for _ in 0..40 {
            if store.get(b"k8s/v1/nodes/_cluster/tachyk-node-1").is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // 2. Create K8s Pod without spec.nodeName -> must auto-bind to tachyk-node-1 & bridge to native pods/
        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(r#"{"metadata":{"name":"bridge-pod"},"spec":{"containers":[{"name":"app","image":"busybox","command":["sleep","5"]}]}}"#),
        )
        .await;
        assert_eq!(st, 201);

        let (st, got) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/bridge-pod",
            None,
        )
        .await;
        assert_eq!(st, 200);
        let pod_v: Value = serde_json::from_str(&got).unwrap();
        assert_eq!(pod_v["spec"]["nodeName"], "tachyk-node-1");
        assert_eq!(pod_v["status"]["phase"], "Pending");
        assert!(
            pod_v["status"]["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["type"] == "PodScheduled" && c["status"] == "True")
        );

        // 3. Simulate tachyk-agent transitioning native pod to Running -> projects back to K8s Pod
        let nkey = tachyk_scheduler::pod_key("default", "bridge-pod");
        let n_entry = store
            .get(nkey.as_bytes())
            .expect("missing bridged native pod");
        let mut native_pod = tachyk_scheduler::Pod::decode(&n_entry.value).unwrap();
        assert_eq!(native_pod.node_name.as_deref(), Some("tachyk-node-1"));
        native_pod.phase = tachyk_scheduler::PodPhase::Running;
        native_pod.pod_ip = Some("10.244.0.9".to_string());
        store
            .put(nkey.into_bytes(), native_pod.encode().to_vec())
            .unwrap();

        let mut running_ok = false;
        for _ in 0..40 {
            let (_, body) = http_req(
                addr,
                "GET",
                "/api/v1/namespaces/default/pods/bridge-pod",
                None,
            )
            .await;
            let pv: Value = serde_json::from_str(&body).unwrap();
            if pv["status"]["phase"] == "Running" {
                assert_eq!(pv["status"]["podIP"], "10.244.0.9");
                assert_eq!(pv["status"]["containerStatuses"][0]["ready"], true);
                running_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            running_ok,
            "native Running status did not project back to K8s Pod"
        );

        // 4. Verify kubelet proxy endpoint /api/v1/nodes/tachyk-node-1:10250/proxy/pods
        let (st, proxy_body) = http_req(
            addr,
            "GET",
            "/api/v1/nodes/tachyk-node-1:10250/proxy/pods",
            None,
        )
        .await;
        assert_eq!(st, 200, "{proxy_body}");
        let plist: Value = serde_json::from_str(&proxy_body).unwrap();
        assert_eq!(plist["kind"], "PodList");
        assert!(
            plist["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["metadata"]["name"] == "bridge-pod")
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn watch_closed_set_based_selector_resume_from_last_rv() {
        // Verify set-based and equality label selector semantics directly.
        let cm_match = json!({
            "metadata": {
                "name": "e2e-watch-test-watch-closed",
                "labels": {
                    "watch-this-configmap": "watch-closed-and-restarted",
                    "tier": "backend"
                }
            }
        });
        assert!(matches_label_selector(
            &cm_match,
            "watch-this-configmap in (watch-closed-and-restarted)"
        ));
        assert!(matches_label_selector(
            &cm_match,
            "watch-this-configmap in (a, watch-closed-and-restarted), tier==backend, !excluded"
        ));
        assert!(!matches_label_selector(
            &cm_match,
            "watch-this-configmap notin (watch-closed-and-restarted)"
        ));
        assert!(!matches_label_selector(&cm_match, "!tier"));

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let store_for_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_for_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. Open watch #1 with set-based labelSelector (exact K8s watch.go query)
        let mut w1 = TcpStream::connect(addr).await.unwrap();
        w1.write_all(
            b"GET /api/v1/namespaces/default/configmaps?watch=true&labelSelector=watch-this-configmap+in+%28watch-closed-and-restarted%29 HTTP/1.1\r\nHost: localhost\r\nAccept: application/vnd.kubernetes.protobuf,application/json\r\n\r\n",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        // 2. Create ConfigMap and update it once
        let (st_c, body_c) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(
                r#"{"metadata":{"name":"e2e-watch-test-watch-closed","labels":{"watch-this-configmap":"watch-closed-and-restarted"}}}"#,
            ),
        )
        .await;
        assert_eq!(st_c, 201);
        let created: Value = serde_json::from_str(&body_c).unwrap();
        let mut updated1 = created.clone();
        updated1["data"] = json!({"mutation": "1"});
        let (st_u1, body_u1) = http_req(
            addr,
            "PUT",
            "/api/v1/namespaces/default/configmaps/e2e-watch-test-watch-closed",
            Some(&updated1.to_string()),
        )
        .await;
        assert_eq!(st_u1, 200);

        // 3. Read ADDED + MODIFIED from watch #1 and close it
        let mut acc1 = String::new();
        let mut buf = [0u8; 4096];
        for _ in 0..20 {
            let n = tokio::time::timeout(Duration::from_millis(500), w1.read(&mut buf))
                .await
                .expect("watch #1 timed out waiting for ADDED/MODIFIED")
                .unwrap();
            if n == 0 {
                break;
            }
            acc1.push_str(&String::from_utf8_lossy(&buf[..n]));
            if acc1.contains("\"type\":\"ADDED\"") && acc1.contains("\"mutation\":\"1\"") {
                break;
            }
        }
        assert!(acc1.contains("\"type\":\"ADDED\""), "missing ADDED: {acc1}");
        assert!(
            acc1.contains("\"type\":\"MODIFIED\"") && acc1.contains("\"mutation\":\"1\""),
            "missing MODIFIED #1: {acc1}"
        );

        // Extract last observed resourceVersion from the MODIFIED event
        let mut last_rv = String::new();
        for line in acc1.lines() {
            if line.starts_with('{')
                && let Ok(ev) = serde_json::from_str::<Value>(line)
                && ev["type"] == "MODIFIED"
            {
                last_rv = ev["object"]["metadata"]["resourceVersion"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
            }
        }
        assert!(!last_rv.is_empty(), "expected non-empty last_rv in {acc1}");
        drop(w1);

        // 4. While disconnected: update ConfigMap a second time AND create a second matching ConfigMap
        let mut updated2: Value = serde_json::from_str(&body_u1).unwrap();
        updated2["data"] = json!({"mutation": "2"});
        let (st_u2, _) = http_req(
            addr,
            "PUT",
            "/api/v1/namespaces/default/configmaps/e2e-watch-test-watch-closed",
            Some(&updated2.to_string()),
        )
        .await;
        assert_eq!(st_u2, 200);

        let (st_c2, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(
                r#"{"metadata":{"name":"e2e-watch-test-missed-cm","labels":{"watch-this-configmap":"watch-closed-and-restarted"}}}"#,
            ),
        )
        .await;
        assert_eq!(st_c2, 201);

        // 5. Resume watch #2 from last_rv and delete the first ConfigMap
        let mut w2 = TcpStream::connect(addr).await.unwrap();
        let req2 = format!(
            "GET /api/v1/namespaces/default/configmaps?watch=true&resourceVersion={last_rv}&labelSelector=watch-this-configmap+in+%28watch-closed-and-restarted%29 HTTP/1.1\r\nHost: localhost\r\nAccept: application/vnd.kubernetes.protobuf,application/json\r\n\r\n"
        );
        w2.write_all(req2.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let (st_d, _) = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/configmaps/e2e-watch-test-watch-closed",
            None,
        )
        .await;
        assert_eq!(st_d, 200);

        // 6. Verify MODIFIED (#2), missed ADDED (second CM), and DELETED all arrive
        let mut acc2 = String::new();
        for _ in 0..20 {
            let n = tokio::time::timeout(Duration::from_millis(500), w2.read(&mut buf))
                .await
                .expect("watch #2 timed out waiting for resumed events")
                .unwrap();
            if n == 0 {
                break;
            }
            acc2.push_str(&String::from_utf8_lossy(&buf[..n]));
            if acc2.contains("\"mutation\":\"2\"")
                && acc2.contains("e2e-watch-test-missed-cm")
                && acc2.contains("\"type\":\"DELETED\"")
            {
                break;
            }
        }
        assert!(
            acc2.contains("\"mutation\":\"2\""),
            "missing MODIFIED #2: {acc2}"
        );
        assert!(
            acc2.contains("e2e-watch-test-missed-cm") && acc2.contains("\"type\":\"ADDED\""),
            "missing missed ADDED: {acc2}"
        );
        assert!(
            acc2.contains("\"type\":\"DELETED\""),
            "missing DELETED: {acc2}"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn protobuf_deployment_reconciles_replicaset_and_scale_subresource() {
        fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
            loop {
                let mut b = (v & 0x7f) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if v == 0 {
                    break;
                }
            }
        }
        fn pb_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
            pb_varint(out, ((field as u64) << 3) | 2);
            pb_varint(out, data.len() as u64);
            out.extend_from_slice(data);
        }
        fn pb_int(out: &mut Vec<u8>, field: u32, val: i64) {
            pb_varint(out, (field as u64) << 3);
            pb_varint(out, val as u64);
        }
        fn pb_kv(k: &str, v: &str) -> Vec<u8> {
            let mut m = Vec::new();
            pb_bytes(&mut m, 1, k.as_bytes());
            pb_bytes(&mut m, 2, v.as_bytes());
            m
        }
        fn wrap_k8s_pb(api_version: &str, kind: &str, raw: &[u8]) -> Vec<u8> {
            let mut tm = Vec::new();
            pb_bytes(&mut tm, 1, api_version.as_bytes());
            pb_bytes(&mut tm, 2, kind.as_bytes());
            let mut out = b"k8s\x00".to_vec();
            pb_bytes(&mut out, 1, &tm);
            pb_bytes(&mut out, 2, raw);
            out
        }

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let store_for_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_for_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        // Build Protobuf apps/v1 Deployment with replicas=2, selector app=web, container agnhost
        let mut dep_meta = Vec::new();
        pb_bytes(&mut dep_meta, 1, b"test-new-deployment");
        let mut selector = Vec::new();
        pb_bytes(&mut selector, 1, &pb_kv("app", "web"));
        let mut tmpl_meta = Vec::new();
        pb_bytes(&mut tmpl_meta, 11, &pb_kv("app", "web"));
        let mut container = Vec::new();
        pb_bytes(&mut container, 1, b"web");
        pb_bytes(
            &mut container,
            2,
            b"registry.k8s.io/e2e-test-images/agnhost:2.68.0",
        );
        let mut pod_spec = Vec::new();
        pb_bytes(&mut pod_spec, 2, &container);
        let mut tmpl = Vec::new();
        pb_bytes(&mut tmpl, 1, &tmpl_meta);
        pb_bytes(&mut tmpl, 2, &pod_spec);
        let mut dep_spec = Vec::new();
        pb_int(&mut dep_spec, 1, 2);
        pb_bytes(&mut dep_spec, 2, &selector);
        pb_bytes(&mut dep_spec, 3, &tmpl);
        let mut dep_raw = Vec::new();
        pb_bytes(&mut dep_raw, 1, &dep_meta);
        pb_bytes(&mut dep_raw, 2, &dep_spec);
        let dep_pb = wrap_k8s_pb("apps/v1", "Deployment", &dep_raw);

        // 1. POST Deployment over Protobuf
        let mut s1 = TcpStream::connect(addr).await.unwrap();
        let hdr1 = format!(
            "POST /apis/apps/v1/namespaces/default/deployments HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/vnd.kubernetes.protobuf\r\nAccept: application/vnd.kubernetes.protobuf,application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            dep_pb.len()
        );
        s1.write_all(hdr1.as_bytes()).await.unwrap();
        s1.write_all(&dep_pb).await.unwrap();
        let mut resp1 = Vec::new();
        s1.read_to_end(&mut resp1).await.unwrap();
        let resp1_str = String::from_utf8_lossy(&resp1);
        assert!(
            resp1_str.starts_with("HTTP/1.1 201"),
            "unexpected create resp: {resp1_str}"
        );

        // 2. Verify owned ReplicaSet was created with replicas=2 and pod-template-hash
        let (st_rs, body_rs) = http_req(
            addr,
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets",
            None,
        )
        .await;
        assert_eq!(st_rs, 200);
        let rs_list: Value = serde_json::from_str(&body_rs).unwrap();
        let rs_items = rs_list["items"].as_array().unwrap();
        assert_eq!(
            rs_items.len(),
            1,
            "expected 1 owned ReplicaSet, got: {body_rs}"
        );
        assert_eq!(rs_items[0]["spec"]["replicas"], 2);
        assert_eq!(
            rs_items[0]["metadata"]["ownerReferences"][0]["name"],
            "test-new-deployment"
        );
        assert!(
            rs_items[0]["metadata"]["labels"]["pod-template-hash"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );

        // 3. GET /scale -> replicas=2
        let (st_gs, body_gs) = http_req(
            addr,
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/test-new-deployment/scale",
            None,
        )
        .await;
        assert_eq!(st_gs, 200);
        let scale_v: Value = serde_json::from_str(&body_gs).unwrap();
        assert_eq!(scale_v["spec"]["replicas"], 2);

        // 4. PUT /scale over Protobuf -> replicas=3
        let mut scale_meta = Vec::new();
        pb_bytes(&mut scale_meta, 1, b"test-new-deployment");
        let mut scale_spec = Vec::new();
        pb_int(&mut scale_spec, 1, 3);
        let mut scale_raw = Vec::new();
        pb_bytes(&mut scale_raw, 1, &scale_meta);
        pb_bytes(&mut scale_raw, 2, &scale_spec);
        let scale_pb = wrap_k8s_pb("autoscaling/v1", "Scale", &scale_raw);

        let mut s2 = TcpStream::connect(addr).await.unwrap();
        let hdr2 = format!(
            "PUT /apis/apps/v1/namespaces/default/deployments/test-new-deployment/scale HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/vnd.kubernetes.protobuf\r\nAccept: application/vnd.kubernetes.protobuf,application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            scale_pb.len()
        );
        s2.write_all(hdr2.as_bytes()).await.unwrap();
        s2.write_all(&scale_pb).await.unwrap();
        let mut resp2 = Vec::new();
        s2.read_to_end(&mut resp2).await.unwrap();
        let resp2_str = String::from_utf8_lossy(&resp2);
        assert!(
            resp2_str.starts_with("HTTP/1.1 200"),
            "unexpected scale PUT resp: {resp2_str}"
        );

        let (_, body_rs2) = http_req(
            addr,
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets",
            None,
        )
        .await;
        let rs_list2: Value = serde_json::from_str(&body_rs2).unwrap();
        assert_eq!(rs_list2["items"][0]["spec"]["replicas"], 3);

        // 5. PATCH /scale -> replicas=1
        let mut s3 = TcpStream::connect(addr).await.unwrap();
        let patch_body = r#"{"spec":{"replicas":1}}"#;
        let hdr3 = format!(
            "PATCH /apis/apps/v1/namespaces/default/deployments/test-new-deployment/scale HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/merge-patch+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            patch_body.len(),
            patch_body
        );
        s3.write_all(hdr3.as_bytes()).await.unwrap();
        let mut resp3 = Vec::new();
        s3.read_to_end(&mut resp3).await.unwrap();
        let resp3_str = String::from_utf8_lossy(&resp3);
        assert!(
            resp3_str.starts_with("HTTP/1.1 200"),
            "unexpected scale PATCH resp: {resp3_str}"
        );

        let (_, body_rs3) = http_req(
            addr,
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets",
            None,
        )
        .await;
        let rs_list3: Value = serde_json::from_str(&body_rs3).unwrap();
        assert_eq!(rs_list3["items"][0]["spec"]["replicas"], 1);

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn crd_populates_established_status_over_null_fields_and_updates_openapi_on_version_rename()
     {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let store_for_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_for_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. Create multi-version CRD with client-go's zero-value status (conditions: null)
        let crd_body = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "widgets.multi-ver.example.com" },
            "spec": {
                "group": "multi-ver.example.com",
                "names": {
                    "plural": "widgets",
                    "singular": "widget",
                    "kind": "Widget",
                    "listKind": "WidgetList"
                },
                "scope": "Namespaced",
                "versions": [
                    {
                        "name": "v2",
                        "served": true,
                        "storage": true,
                        "schema": {
                            "openAPIV3Schema": {
                                "description": "Widget CRD for Testing",
                                "type": "object",
                                "properties": {
                                    "spec": {
                                        "type": "object",
                                        "properties": {
                                            "color": { "type": "string" }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    {
                        "name": "v3",
                        "served": true,
                        "storage": false,
                        "schema": {
                            "openAPIV3Schema": {
                                "description": "Widget CRD for Testing",
                                "type": "object",
                                "properties": {
                                    "spec": {
                                        "type": "object",
                                        "properties": {
                                            "color": { "type": "string" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                ]
            },
            "status": {
                "conditions": null,
                "acceptedNames": { "plural": "", "kind": "" },
                "storedVersions": null
            }
        });

        let (st, created_body) = http_req(
            addr,
            "POST",
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            Some(&crd_body.to_string()),
        )
        .await;
        assert_eq!(st, 201, "CRD create failed: {created_body}");
        let created: Value = serde_json::from_str(&created_body).unwrap();
        let conds = created["status"]["conditions"].as_array().unwrap();
        assert!(
            conds.iter().any(|c| c["type"] == "NamesAccepted"
                && c["status"] == "True"
                && c["reason"] == "NoConflicts"),
            "missing NamesAccepted=True: {created_body}"
        );
        assert!(
            conds.iter().any(|c| c["type"] == "Established"
                && c["status"] == "True"
                && c["reason"] == "InitialNamesAccepted"),
            "missing Established=True: {created_body}"
        );
        assert_eq!(created["status"]["acceptedNames"]["plural"], "widgets");
        assert_eq!(created["status"]["acceptedNames"]["kind"], "Widget");
        assert_eq!(created["status"]["storedVersions"], json!(["v2"]));

        // 2. Dynamic resource CRUD works immediately on v2 and v3
        let (st_disc, disc_body) =
            http_req(addr, "GET", "/apis/multi-ver.example.com/v2", None).await;
        assert_eq!(st_disc, 200, "discovery v2 failed: {disc_body}");
        let (st_cr, cr_body) = http_req(
            addr,
            "POST",
            "/apis/multi-ver.example.com/v2/namespaces/default/widgets",
            Some(r#"{"apiVersion":"multi-ver.example.com/v2","kind":"Widget","metadata":{"name":"w1"},"spec":{"color":"blue"}}"#),
        )
        .await;
        assert_eq!(st_cr, 201, "CR create failed: {cr_body}");

        // 3. OpenAPI v2 and v3 expose v2 and v3 definitions with CRD schema description
        let (st_v2, oa2_body) = http_req(addr, "GET", "/openapi/v2", None).await;
        assert_eq!(st_v2, 200);
        let oa2: Value = serde_json::from_str(&oa2_body).unwrap();
        assert_eq!(
            oa2["definitions"]["com.example.multi-ver.v2.Widget"]["description"],
            "Widget CRD for Testing"
        );
        assert!(oa2["definitions"]["com.example.multi-ver.v3.Widget"].is_object());

        let (st_v3, oa3_body) = http_req(addr, "GET", "/openapi/v3", None).await;
        assert_eq!(st_v3, 200);
        let oa3: Value = serde_json::from_str(&oa3_body).unwrap();
        assert!(oa3["paths"]["apis/multi-ver.example.com/v3"].is_object());

        // 4. Rename v3 -> v4 via RFC 6902 JSON Patch (exact K8s crd_publish_openapi.go patch)
        let patch_body = r#"[{"op":"test","path":"/spec/versions/1/name","value":"v3"},{"op":"replace","path":"/spec/versions/1/name","value":"v4"}]"#;
        let mut s_patch = TcpStream::connect(addr).await.unwrap();
        let hdr = format!(
            "PATCH /apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.multi-ver.example.com HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json-patch+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            patch_body.len(),
            patch_body
        );
        s_patch.write_all(hdr.as_bytes()).await.unwrap();
        let mut patch_resp = Vec::new();
        s_patch.read_to_end(&mut patch_resp).await.unwrap();
        let patch_resp_str = String::from_utf8_lossy(&patch_resp);
        assert!(
            patch_resp_str.starts_with("HTTP/1.1 200"),
            "CRD version rename PATCH failed: {patch_resp_str}"
        );

        // 5. Verify OpenAPI v2 and v3 now serve v4 and v2, and removed v3
        let (_, oa2_after_body) = http_req(addr, "GET", "/openapi/v2", None).await;
        let oa2_after: Value = serde_json::from_str(&oa2_after_body).unwrap();
        assert!(oa2_after["definitions"]["com.example.multi-ver.v4.Widget"].is_object());
        assert!(oa2_after["definitions"]["com.example.multi-ver.v2.Widget"].is_object());
        assert!(
            oa2_after["definitions"]
                .get("com.example.multi-ver.v3.Widget")
                .is_none()
        );

        let (_, oa3_after_body) = http_req(addr, "GET", "/openapi/v3", None).await;
        let oa3_after: Value = serde_json::from_str(&oa3_after_body).unwrap();
        assert!(oa3_after["paths"]["apis/multi-ver.example.com/v4"].is_object());
        assert!(
            oa3_after["paths"]
                .get("apis/multi-ver.example.com/v3")
                .is_none()
        );

        let (st_v4_gv, _) = http_req(
            addr,
            "GET",
            "/openapi/v3/apis/multi-ver.example.com/v4",
            None,
        )
        .await;
        assert_eq!(st_v4_gv, 200);

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn replicaset_status_subresource_get_put_patch_and_protobuf() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let rs_body = serde_json::json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": {
                "name": "test-rs",
                "namespace": "default",
                "labels": { "name": "sample-pod" }
            },
            "spec": {
                "replicas": 1,
                "selector": { "matchLabels": { "name": "sample-pod" } },
                "template": {
                    "metadata": { "labels": { "name": "sample-pod" } },
                    "spec": {
                        "containers": [{ "name": "app", "image": "busybox" }]
                    }
                }
            }
        })
        .to_string();
        let (st, body) = http_req(
            addr,
            "POST",
            "/apis/apps/v1/namespaces/default/replicasets",
            Some(&rs_body),
        )
        .await;
        assert_eq!(st, 201, "RS create failed: {body}");

        // GET /status
        let (st_get, get_body) = http_req(
            addr,
            "GET",
            "/apis/apps/v1/namespaces/default/replicasets/test-rs/status",
            None,
        )
        .await;
        assert_eq!(st_get, 200, "GET /status failed: {get_body}");
        let rs_obj: Value = serde_json::from_str(&get_body).unwrap();
        assert_eq!(rs_obj["status"]["replicas"], 1);
        assert_eq!(rs_obj["status"]["readyReplicas"], 1);
        let rv = rs_obj["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .to_string();

        // PUT /status via Kubernetes Protobuf with StatusUpdate condition
        fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
            loop {
                let mut b = (v & 0x7f) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if v == 0 {
                    break;
                }
            }
        }
        fn pb_bytes(out: &mut Vec<u8>, f: u32, data: &[u8]) {
            pb_varint(out, (u64::from(f) << 3) | 2);
            pb_varint(out, data.len() as u64);
            out.extend_from_slice(data);
        }
        fn pb_varint_f(out: &mut Vec<u8>, f: u32, v: u64) {
            pb_varint(out, u64::from(f) << 3);
            pb_varint(out, v);
        }
        let mut meta = Vec::new();
        pb_bytes(&mut meta, 1, b"test-rs");
        pb_bytes(&mut meta, 3, b"default");
        pb_bytes(&mut meta, 6, rv.as_bytes());

        let mut cond = Vec::new();
        pb_bytes(&mut cond, 1, b"StatusUpdate");
        pb_bytes(&mut cond, 2, b"True");
        pb_bytes(&mut cond, 4, b"E2E");
        pb_bytes(&mut cond, 5, b"Set from e2e test");

        let mut status_pb = Vec::new();
        pb_varint_f(&mut status_pb, 1, 1);
        pb_varint_f(&mut status_pb, 4, 1);
        pb_varint_f(&mut status_pb, 5, 1);
        pb_bytes(&mut status_pb, 6, &cond);

        let mut rs_pb = Vec::new();
        pb_bytes(&mut rs_pb, 1, &meta);
        pb_bytes(&mut rs_pb, 3, &status_pb);

        let mut tm = Vec::new();
        pb_bytes(&mut tm, 1, b"apps/v1");
        pb_bytes(&mut tm, 2, b"ReplicaSet");
        let mut wire = b"k8s\x00".to_vec();
        pb_bytes(&mut wire, 1, &tm);
        pb_bytes(&mut wire, 2, &rs_pb);

        let mut s = TcpStream::connect(addr).await.unwrap();
        let req_hdr = format!(
            "PUT /apis/apps/v1/namespaces/default/replicasets/test-rs/status HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/vnd.kubernetes.protobuf\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            wire.len()
        );
        s.write_all(req_hdr.as_bytes()).await.unwrap();
        s.write_all(&wire).await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200"),
            "PUT /status failed: {resp_str}"
        );
        let body_start = resp_str.find("\r\n\r\n").unwrap() + 4;
        let put_val: Value = serde_json::from_str(&resp_str[body_start..]).unwrap();
        assert_eq!(put_val["status"]["conditions"][0]["type"], "StatusUpdate");
        assert_eq!(put_val["status"]["conditions"][0]["reason"], "E2E");

        // PATCH /status via MergePatch
        let patch_payload =
            r#"{"status":{"conditions":[{"type":"StatusPatched","status":"True"}]}}"#;
        let mut s2 = TcpStream::connect(addr).await.unwrap();
        let patch_hdr = format!(
            "PATCH /apis/apps/v1/namespaces/default/replicasets/test-rs/status HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/merge-patch+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            patch_payload.len(),
            patch_payload
        );
        s2.write_all(patch_hdr.as_bytes()).await.unwrap();
        let mut resp2 = Vec::new();
        s2.read_to_end(&mut resp2).await.unwrap();
        let resp2_str = String::from_utf8_lossy(&resp2);
        assert!(
            resp2_str.starts_with("HTTP/1.1 200"),
            "PATCH /status failed: {resp2_str}"
        );
        let body2_start = resp2_str.find("\r\n\r\n").unwrap() + 4;
        let patch_val: Value = serde_json::from_str(&resp2_str[body2_start..]).unwrap();
        assert_eq!(
            patch_val["status"]["conditions"][0]["type"],
            "StatusPatched"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn pod_log_reads_per_container_files_with_tail_and_follow() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        let pod_body = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "multi-pod", "namespace": "default" },
            "spec": {
                "containers": [
                    { "name": "worker", "image": "busybox" },
                    { "name": "sidecar", "image": "busybox" }
                ]
            }
        })
        .to_string();
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&pod_body),
        )
        .await;
        assert_eq!(st, 201, "pod create failed: {body}");

        let worker_log = dir.path().join("worker.log");
        let sidecar_log = dir.path().join("sidecar.log");
        std::fs::write(&worker_log, "line1\nline2\nline3\n").unwrap();
        std::fs::write(&sidecar_log, "sidecar-ok\n").unwrap();

        let statuses = serde_json::json!([
            {
                "name": "worker",
                "image": "busybox",
                "state": "terminated",
                "ready": false,
                "started": false,
                "restart_count": 0,
                "exit_code": 0,
                "reason": "Completed",
                "log_path": worker_log.to_string_lossy()
            },
            {
                "name": "sidecar",
                "image": "busybox",
                "state": "terminated",
                "ready": false,
                "started": false,
                "restart_count": 0,
                "exit_code": 2,
                "reason": "Error",
                "message": "sidecar exited 2",
                "log_path": sidecar_log.to_string_lossy()
            }
        ]);
        store
            .put(
                b"pod_containers/default/multi-pod".to_vec(),
                serde_json::to_vec(&statuses).unwrap(),
            )
            .unwrap();

        // Tail 2 lines from worker container
        let (st_w, body_w) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/multi-pod/log?container=worker&tailLines=2",
            None,
        )
        .await;
        assert_eq!(st_w, 200);
        assert_eq!(body_w, "line2\nline3\n");

        // Follow on terminated sidecar returns content and closes cleanly
        let (st_s, body_s) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/multi-pod/log?container=sidecar&follow=true",
            None,
        )
        .await;
        assert_eq!(st_s, 200);
        assert_eq!(body_s, "sidecar-ok\n");

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn k8s_http_shim_dual_http_and_https_with_cluster_ca() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. Plain HTTP GET /version succeeds on the listener.
        let (st_http, body_http) = http_req(addr, "GET", "/version", None).await;
        assert_eq!(st_http, 200, "plain HTTP /version failed: {body_http}");
        let v_http: Value = serde_json::from_str(&body_http).unwrap();
        assert_eq!(v_http["major"], "1");

        // 2. Fetch the cluster Root CA from kube-root-ca.crt ConfigMap.
        let (st_cm, cm_body) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/configmaps/kube-root-ca.crt",
            None,
        )
        .await;
        assert_eq!(st_cm, 200, "kube-root-ca.crt lookup failed: {cm_body}");
        let cm: Value = serde_json::from_str(&cm_body).unwrap();
        let ca_pem = cm["data"]["ca.crt"]
            .as_str()
            .expect("kube-root-ca.crt missing data.ca.crt");

        // 3. Connect via HTTPS to the SAME listener, verifying the server cert strictly
        //    against kube-root-ca.crt for both IP (127.0.0.1) and DNS (kubernetes.default.svc).
        let client_cfg = tachyk_security::build_ca_client_tls_config(ca_pem)
            .expect("failed to build client TLS config from kube-root-ca.crt");
        let connector = tokio_rustls::TlsConnector::from(client_cfg);

        for server_name in ["127.0.0.1", "kubernetes.default.svc"] {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let sni = rustls::pki_types::ServerName::try_from(server_name.to_string()).unwrap();
            let mut tls = connector
                .connect(sni, tcp)
                .await
                .unwrap_or_else(|e| panic!("TLS handshake failed for {server_name}: {e}"));
            let req = format!(
                "GET /version HTTP/1.1\r\nHost: {server_name}\r\nConnection: close\r\n\r\n"
            );
            tls.write_all(req.as_bytes()).await.unwrap();
            tls.flush().await.unwrap();
            let mut resp = Vec::new();
            tls.read_to_end(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 200 OK"),
                "HTTPS /version failed for {server_name}: {text}"
            );
            let body_start = text.find("\r\n\r\n").unwrap() + 4;
            let v_https: Value = serde_json::from_str(&text[body_start..]).unwrap();
            assert_eq!(v_https["major"], "1");
        }

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn k8s_http_shim_mutating_admission_policy_and_binding_v1_discovery_crud_and_watch() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. Legacy discovery for admissionregistration.k8s.io/v1 lists both resources.
        let (st_disc, disc_body) =
            http_req(addr, "GET", "/apis/admissionregistration.k8s.io/v1", None).await;
        assert_eq!(st_disc, 200, "legacy discovery failed: {disc_body}");
        let disc: Value = serde_json::from_str(&disc_body).unwrap();
        let names: Vec<&str> = disc["resources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["name"].as_str())
            .collect();
        assert!(
            names.contains(&"mutatingadmissionpolicies"),
            "missing mutatingadmissionpolicies in v1 discovery: {names:?}"
        );
        assert!(
            names.contains(&"mutatingadmissionpolicybindings"),
            "missing mutatingadmissionpolicybindings in v1 discovery: {names:?}"
        );

        // 2. Aggregated discovery (/apis) also includes both under admissionregistration.k8s.io/v1.
        let (st_agg, agg_body) = http_req_with_headers(
            addr,
            "GET",
            "/apis",
            &[(
                "Accept",
                "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList",
            )],
            None,
        )
        .await;
        assert_eq!(st_agg, 200, "aggregated discovery failed: {agg_body}");
        let agg: Value = serde_json::from_str(&agg_body).unwrap();
        let adm_group = agg["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["metadata"]["name"] == "admissionregistration.k8s.io")
            .expect("missing admissionregistration.k8s.io in aggregated discovery");
        let v1_ver = adm_group["versions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["version"] == "v1")
            .expect("missing v1 version");
        let agg_names: Vec<&str> = v1_ver["resources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["resource"].as_str())
            .collect();
        assert!(agg_names.contains(&"mutatingadmissionpolicies"));
        assert!(agg_names.contains(&"mutatingadmissionpolicybindings"));

        // 3. CRUD on MutatingAdmissionPolicy (v1).
        let policy_body = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingAdmissionPolicy",
            "metadata": { "name": "add-env-label" },
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "resourceRules": [{
                        "apiGroups": ["apps"],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["deployments"]
                    }]
                },
                "mutations": [{
                    "patchType": "ApplyConfiguration",
                    "applyConfiguration": {
                        "object": {
                            "metadata": {
                                "labels": { "mutated-by": "v1-policy" }
                            }
                        }
                    }
                }]
            }
        })
        .to_string();
        let (st_pol, pol_resp) = http_req(
            addr,
            "POST",
            "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicies",
            Some(&policy_body),
        )
        .await;
        assert_eq!(st_pol, 201, "policy create failed: {pol_resp}");
        // 4. CRUD on MutatingAdmissionPolicyBinding (v1).
        let binding_body = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingAdmissionPolicyBinding",
            "metadata": { "name": "bind-add-env-label" },
            "spec": {
                "policyName": "add-env-label"
            }
        })
        .to_string();
        let (st_bind, bind_resp) = http_req(
            addr,
            "POST",
            "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicybindings",
            Some(&binding_body),
        )
        .await;
        assert_eq!(st_bind, 201, "binding create failed: {bind_resp}");

        // 5. Watch on mutatingadmissionpolicybindings returns existing/added binding cleanly.
        let (st_watch, watch_resp) = http_req(
            addr,
            "GET",
            "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicybindings?watch=true&resourceVersion=0&timeoutSeconds=1",
            None,
        )
        .await;
        assert_eq!(st_watch, 200, "watch failed: {watch_resp}");
        assert!(watch_resp.contains("bind-add-env-label"));

        // 6. Verify policy + binding actively mutates a newly created Deployment.
        let dep_body = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "mutated-dep", "namespace": "default" },
            "spec": {
                "replicas": 1,
                "selector": { "matchLabels": { "app": "demo" } },
                "template": {
                    "metadata": { "labels": { "app": "demo" } },
                    "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
                }
            }
        })
        .to_string();
        let (st_dep, dep_resp) = http_req(
            addr,
            "POST",
            "/apis/apps/v1/namespaces/default/deployments",
            Some(&dep_body),
        )
        .await;
        assert_eq!(st_dep, 201, "deployment create failed: {dep_resp}");
        let dep: Value = serde_json::from_str(&dep_resp).unwrap();
        assert_eq!(dep["metadata"]["labels"]["mutated-by"], "v1-policy");

        // 7. Delete binding and policy cleanly.
        let (st_db, _) = http_req(
            addr,
            "DELETE",
            "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicybindings/bind-add-env-label",
            None,
        )
        .await;
        assert_eq!(st_db, 200);
        let (st_dp, _) = http_req(
            addr,
            "DELETE",
            "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicies/add-env-label",
            None,
        )
        .await;
        assert_eq!(st_dp, 200);

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn k8s_http_shim_generate_name_and_delete_collection_with_label_selector() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let mapb_url = "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicybindings";

        // 1. Create two MutatingAdmissionPolicyBindings using metadata.generateName only.
        let body_match = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingAdmissionPolicyBinding",
            "metadata": {
                "generateName": "e2e-example-mapb-",
                "labels": { "suite": "mapb-e2e" }
            },
            "spec": { "policyName": "pol-a" }
        })
        .to_string();
        let (st1, resp1) = http_req(addr, "POST", mapb_url, Some(&body_match)).await;
        assert_eq!(st1, 201, "generateName create 1 failed: {resp1}");
        let obj1: Value = serde_json::from_str(&resp1).unwrap();
        let name1 = obj1["metadata"]["name"].as_str().unwrap();
        assert!(
            name1.starts_with("e2e-example-mapb-") && name1.len() == "e2e-example-mapb-".len() + 5,
            "unexpected generated name1: {name1}"
        );
        assert_eq!(obj1["metadata"]["generateName"], "e2e-example-mapb-");

        let body_keep = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingAdmissionPolicyBinding",
            "metadata": {
                "generateName": "e2e-example-mapb-",
                "labels": { "suite": "keep-me" }
            },
            "spec": { "policyName": "pol-b" }
        })
        .to_string();
        let (st2, resp2) = http_req(addr, "POST", mapb_url, Some(&body_keep)).await;
        assert_eq!(st2, 201, "generateName create 2 failed: {resp2}");
        let obj2: Value = serde_json::from_str(&resp2).unwrap();
        let name2 = obj2["metadata"]["name"].as_str().unwrap();
        assert_ne!(
            name1, name2,
            "consecutive generateName creates must produce unique names"
        );

        // 2. DeleteCollection with labelSelector=suite=mapb-e2e deletes only matching binding.
        let (st_del, resp_del) = http_req(
            addr,
            "DELETE",
            "/apis/admissionregistration.k8s.io/v1/mutatingadmissionpolicybindings?labelSelector=suite%3Dmapb-e2e",
            None,
        )
        .await;
        assert_eq!(st_del, 200, "DeleteCollection failed: {resp_del}");
        let del_list: Value = serde_json::from_str(&resp_del).unwrap();
        assert_eq!(del_list["kind"], "MutatingAdmissionPolicyBindingList");
        let deleted_items = del_list["items"].as_array().unwrap();
        assert_eq!(deleted_items.len(), 1);
        assert_eq!(deleted_items[0]["metadata"]["name"], name1);

        // 3. Verify deleted binding is 404 and non-matching binding survived.
        let (st_gone, _) = http_req(addr, "GET", &format!("{mapb_url}/{name1}"), None).await;
        assert_eq!(st_gone, 404);
        let (st_keep, _) = http_req(addr, "GET", &format!("{mapb_url}/{name2}"), None).await;
        assert_eq!(st_keep, 200);

        // 4. Namespaced DeleteCollection on ConfigMaps with labelSelector.
        for (cm_name, tier) in [("cm-del-1", "ephemeral"), ("cm-keep-1", "durable")] {
            let cm = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": cm_name, "labels": { "tier": tier } },
                "data": { "k": "v" }
            })
            .to_string();
            let (st, b) = http_req(
                addr,
                "POST",
                "/api/v1/namespaces/default/configmaps",
                Some(&cm),
            )
            .await;
            assert_eq!(st, 201, "cm create failed: {b}");
        }
        let (st_cm_del, cm_del_body) = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/configmaps?labelSelector=tier%3Dephemeral",
            None,
        )
        .await;
        assert_eq!(
            st_cm_del, 200,
            "namespaced DeleteCollection failed: {cm_del_body}"
        );
        let cm_list: Value = serde_json::from_str(&cm_del_body).unwrap();
        assert_eq!(cm_list["items"].as_array().unwrap().len(), 1);
        assert_eq!(cm_list["items"][0]["metadata"]["name"], "cm-del-1");
        let (st_cm_gone, _) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/configmaps/cm-del-1",
            None,
        )
        .await;
        assert_eq!(st_cm_gone, 404);
        let (st_cm_keep, _) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/configmaps/cm-keep-1",
            None,
        )
        .await;
        assert_eq!(st_cm_keep, 200);

        let _ = tx.send(());
        let _ = srv.await;
    }
    #[tokio::test]
    async fn watch_without_resource_version_emits_initial_added_snapshot_with_field_selector() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        // Create two pods before opening the watch: one target pod with Running phase and a
        // terminated container (matching hydrophone FetchExitCode), plus a distractor pod.
        let target_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": "e2e-conformance-pod",
                "namespace": "default",
                "labels": { "app": "hydrophone" }
            },
            "spec": {
                "containers": [{ "name": "conformance-container", "image": "registry.k8s.io/conformance:v1.38.0" }]
            }
        });
        let (st1, b1) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&target_pod.to_string()),
        )
        .await;
        assert_eq!(st1, 201, "create target pod failed: {b1}");

        // Update target pod status to Running with a terminated container.
        let pod_status = json!({
            "status": {
                "phase": "Running",
                "containerStatuses": [{
                    "name": "conformance-container",
                    "ready": false,
                    "state": {
                        "terminated": {
                            "exitCode": 0,
                            "reason": "Completed"
                        }
                    }
                }]
            }
        });
        let (st_sub, b_sub) = http_req(
            addr,
            "PATCH",
            "/api/v1/namespaces/default/pods/e2e-conformance-pod/status",
            Some(&pod_status.to_string()),
        )
        .await;
        assert_eq!(st_sub, 200, "patch pod status failed: {b_sub}");

        let other_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "other-pod", "namespace": "default" },
            "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
        });
        let (st2, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&other_pod.to_string()),
        )
        .await;
        assert_eq!(st2, 201);

        // Open a watch WITHOUT resourceVersion and with fieldSelector=metadata.name=e2e-conformance-pod.
        let mut ws = TcpStream::connect(addr).await.unwrap();
        ws.write_all(
            b"GET /api/v1/namespaces/default/pods?watch=1&fieldSelector=metadata.name%3De2e-conformance-pod&timeoutSeconds=1 HTTP/1.1\r\nHost: localhost\r\nAccept: application/vnd.kubernetes.protobuf,application/json\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();

        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), ws.read_to_end(&mut raw))
            .await
            .expect("watch timed out")
            .unwrap();
        let text = String::from_utf8_lossy(&raw);
        let events: Vec<Value> = text
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line.trim()).ok())
            .filter(|v| v.get("type").is_some())
            .collect();

        assert_eq!(
            events.len(),
            1,
            "expected exactly 1 initial ADDED event for matching pod, got: {events:?}"
        );
        assert_eq!(events[0]["type"], "ADDED");
        assert_eq!(
            events[0]["object"]["metadata"]["name"],
            "e2e-conformance-pod"
        );
        assert_eq!(events[0]["object"]["status"]["phase"], "Running");
        assert_eq!(
            events[0]["object"]["status"]["containerStatuses"][0]["state"]["terminated"]["exitCode"],
            0
        );
        assert!(
            events[0]["object"]["metadata"]["resourceVersion"]
                .as_str()
                .is_some_and(|rv| !rv.is_empty()),
            "initial ADDED event must carry non-empty resourceVersion"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn trailing_slash_discovery_and_k8s_138_builtin_resources() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        for path in [
            "/api/",
            "/apis/",
            "/api/v1/",
            "/apis/storage.k8s.io/v1/",
            "/apis/resource.k8s.io/v1/",
            "/apis/certificates.k8s.io/v1/",
            "/apis/node.k8s.io/v1/",
            "/apis/events.k8s.io/v1/",
            "/apis/networking.k8s.io/v1/",
        ] {
            let (st, body) = http_req(addr, "GET", path, None).await;
            assert_eq!(
                st, 200,
                "trailing-slash discovery failed for {path}: {body}"
            );
        }

        let (st, cert_list) = http_req(addr, "GET", "/apis/certificates.k8s.io/v1", None).await;
        assert_eq!(st, 200);
        assert!(cert_list.contains("clustertrustbundles"));
        assert!(cert_list.contains("podcertificaterequests"));

        let (st, res_list) = http_req(addr, "GET", "/apis/resource.k8s.io/v1", None).await;
        assert_eq!(st, 200);
        assert!(res_list.contains("deviceclasses"));
        assert!(res_list.contains("devicetaintrules"));

        let (st, storage_list) = http_req(addr, "GET", "/apis/storage.k8s.io/v1", None).await;
        assert_eq!(st, 200);
        assert!(storage_list.contains("csidrivers"));
        assert!(storage_list.contains("csistoragecapacities"));

        let ctb_body = r#"{"apiVersion":"certificates.k8s.io/v1","kind":"ClusterTrustBundle","metadata":{"name":"test-ctb"},"spec":{"signerName":"example.com/signer","trustBundle":"---"}}"#;
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/certificates.k8s.io/v1/clustertrustbundles",
            Some(ctb_body),
        )
        .await;
        assert_eq!(st, 201);

        let rc_body = r#"{"apiVersion":"node.k8s.io/v1","kind":"RuntimeClass","metadata":{"name":"crun-fast"},"handler":"crun"}"#;
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/node.k8s.io/v1/runtimeclasses",
            Some(rc_body),
        )
        .await;
        assert_eq!(st, 201);

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn configmap_empty_key_and_immutable_validation() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let bad_cm = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"bad-cm"},"data":{"":"oops"}}"#;
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(bad_cm),
        )
        .await;
        assert_eq!(
            st, 422,
            "expected 422 for empty ConfigMap key, got {st}: {body}"
        );
        assert!(body.contains("Invalid"));

        let imm_cm = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"imm-cm"},"immutable":true,"data":{"k":"v1"}}"#;
        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(imm_cm),
        )
        .await;
        assert_eq!(st, 201);

        let mut_cm = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"imm-cm"},"immutable":true,"data":{"k":"v2"}}"#;
        let (st, body) = http_req(
            addr,
            "PUT",
            "/api/v1/namespaces/default/configmaps/imm-cm",
            Some(mut_cm),
        )
        .await;
        assert_eq!(
            st, 422,
            "expected 422 for immutable ConfigMap update, got {st}: {body}"
        );
        assert!(body.contains("Invalid"));

        let unimm_cm = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"imm-cm"},"immutable":false,"data":{"k":"v1"}}"#;
        let (st, _) = http_req(
            addr,
            "PUT",
            "/api/v1/namespaces/default/configmaps/imm-cm",
            Some(unimm_cm),
        )
        .await;
        assert_eq!(st, 422);

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn service_account_token_automount_opt_in_and_opt_out() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });
        let pod_default = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-auto"},"spec":{"containers":[{"name":"c","image":"busybox"}]}}"#;
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(pod_default),
        )
        .await;
        assert_eq!(st, 201, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert!(
            v["spec"]["volumes"].as_array().unwrap().iter().any(|vol| {
                vol["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("kube-api-access"))
            }),
            "expected automounted kube-api-access volume: {body}"
        );
        assert!(
            v["spec"]["containers"][0]["volumeMounts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["mountPath"] == "/var/run/secrets/kubernetes.io/serviceaccount")
        );

        let pod_optout = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-optout"},"spec":{"automountServiceAccountToken":false,"containers":[{"name":"c","image":"busybox"}]}}"#;
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(pod_optout),
        )
        .await;
        assert_eq!(st, 201);
        let v2: Value = serde_json::from_str(&body).unwrap();
        assert!(v2["spec"]["volumes"].is_null());

        let sa_optout = r#"{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"no-auto"},"automountServiceAccountToken":false}"#;
        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/serviceaccounts",
            Some(sa_optout),
        )
        .await;
        assert_eq!(st, 201);

        let pod_sa_optout = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-sa-optout"},"spec":{"serviceAccountName":"no-auto","containers":[{"name":"c","image":"busybox"}]}}"#;
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(pod_sa_optout),
        )
        .await;
        assert_eq!(st, 201);
        let v3: Value = serde_json::from_str(&body).unwrap();
        assert!(v3["spec"]["volumes"].is_null());

        let ssrr = r#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectRulesReview","spec":{"namespace":"default"}}"#;
        let (st, body) = http_req(
            addr,
            "POST",
            "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews",
            Some(ssrr),
        )
        .await;
        assert_eq!(st, 201, "{body}");
        let rr: Value = serde_json::from_str(&body).unwrap();
        assert!(rr["status"]["resourceRules"].is_array());

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn pod_log_falls_back_to_store_synced_remote_worker_logs() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        let pod = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"remote-pod"},"spec":{"containers":[{"name":"app","image":"busybox"}]}}"#;
        let (st, _) = http_req(addr, "POST", "/api/v1/namespaces/default/pods", Some(pod)).await;
        assert_eq!(st, 201);

        let statuses = json!([{
            "name": "app",
            "image": "busybox",
            "state": "terminated",
            "ready": false,
            "started": false,
            "restart_count": 0,
            "exit_code": 0,
            "log_path": "/nonexistent/remote-worker/output.log"
        }]);
        store
            .put(
                b"pod_containers/default/remote-pod".to_vec(),
                serde_json::to_vec(&statuses).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"pod_logs/default/remote-pod/app".to_vec(),
                br#"content of file "/etc/secret-volume/data-1": value-1"#.to_vec(),
            )
            .unwrap();

        let (st, body) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/remote-pod/log?container=app",
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert!(
            body.contains("value-1"),
            "expected remote synced log content, got: {body}"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn watch_selector_emits_synthetic_deleted_and_full_object_on_delete_and_discovers_new_groups()
     {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. Verify apiregistration.k8s.io/v1 and flowcontrol.apiserver.k8s.io/v1 in aggregated discovery
        let (st, agg_body) = http_req_with_headers(
            addr,
            "GET",
            "/apis",
            &[(
                "Accept",
                "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList",
            )],
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert!(agg_body.contains("apiregistration.k8s.io"));
        assert!(agg_body.contains("apiservices"));
        assert!(agg_body.contains("flowcontrol.apiserver.k8s.io"));
        assert!(agg_body.contains("flowschemas"));

        // 2. Create a ConfigMap matching labelSelector watch-me=yes
        let cm_body = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"cm-sel","labels":{"watch-me":"yes"}},"data":{"k":"v"}}"#;
        let (st, created_body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(cm_body),
        )
        .await;
        assert_eq!(st, 201);
        let created: Value = serde_json::from_str(&created_body).unwrap();
        let uid = created["metadata"]["uid"].as_str().unwrap().to_string();

        // 3. Open watch with labelSelector=watch-me=yes&timeoutSeconds=2
        let watch_task = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let req = "GET /api/v1/namespaces/default/configmaps?watch=true&labelSelector=watch-me%3Dyes&timeoutSeconds=2 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
            stream.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(4),
                stream.read_to_end(&mut buf),
            )
            .await;
            String::from_utf8_lossy(&buf).into_owned()
        });

        tokio::time::sleep(std::time::Duration::from_millis(120)).await;

        // 4. Patch ConfigMap so it NO LONGER matches labelSelector=watch-me=yes -> must emit synthetic DELETED
        let patch_body = r#"{"metadata":{"labels":{"watch-me":"no"}}}"#;
        let (st_p, _) = http_req_with_headers(
            addr,
            "PATCH",
            "/api/v1/namespaces/default/configmaps/cm-sel",
            &[("Content-Type", "application/merge-patch+json")],
            Some(patch_body),
        )
        .await;
        assert_eq!(st_p, 200);

        let watch_out = watch_task.await.unwrap();
        assert!(
            watch_out.contains(r#""type":"ADDED""#),
            "watch output: {watch_out}"
        );
        assert!(
            watch_out.contains(r#""type":"DELETED""#),
            "expected synthetic DELETED on selector mismatch: {watch_out}"
        );
        assert!(
            watch_out.contains(&uid),
            "expected full object UID in watch events: {watch_out}"
        );

        // 5. Verify CRD POST emits Established MODIFIED event after returned resourceVersion
        let crd_body = r#"{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"gadgets.example.com"},"spec":{"group":"example.com","names":{"plural":"gadgets","singular":"gadget","kind":"Gadget"},"scope":"Namespaced","versions":[{"name":"v1","served":true,"storage":true,"schema":{"openAPIV3Schema":{"type":"object"}}}]}}"#;
        let (st_c, crd_resp) = http_req(
            addr,
            "POST",
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            Some(crd_body),
        )
        .await;
        assert_eq!(st_c, 201);
        let crd_val: Value = serde_json::from_str(&crd_resp).unwrap();
        let crd_rv = crd_val["metadata"]["resourceVersion"].as_str().unwrap();

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /apis/apiextensions.k8s.io/v1/customresourcedefinitions?watch=true&resourceVersion={crd_rv}&fieldSelector=metadata.name%3Dgadgets.example.com&timeoutSeconds=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            stream.read_to_end(&mut buf),
        )
        .await;
        let crd_watch = String::from_utf8_lossy(&buf);
        assert!(
            (crd_watch.contains(r#""type":"MODIFIED""#) || crd_watch.contains(r#""type":"ADDED""#))
                && crd_watch.contains("Established"),
            "expected Established MODIFIED watch event after CRD POST: {crd_watch}"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn status_patch_applies_metadata_annotations_and_pod_gets_container_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        let job = r#"{"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"j1"},"spec":{"template":{"spec":{"restartPolicy":"Never","containers":[{"name":"c","image":"busybox"}]}}}}"#;
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/batch/v1/namespaces/default/jobs",
            Some(job),
        )
        .await;
        assert_eq!(st, 201);

        let status_patch =
            r#"{"metadata":{"annotations":{"patchedstatus":"true"}},"status":{"active":1}}"#;
        let (st, body) = http_req_with_headers(
            addr,
            "PATCH",
            "/apis/batch/v1/namespaces/default/jobs/j1/status",
            &[("Content-Type", "application/strategic-merge-patch+json")],
            Some(status_patch),
        )
        .await;
        assert_eq!(st, 200, "{body}");
        let v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["metadata"]["annotations"]["patchedstatus"], "true");
        assert_eq!(v["status"]["active"], 1);

        let pod = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"def-pod"},"spec":{"initContainers":[{"name":"init","image":"busybox:1.36"}],"containers":[{"name":"app","image":"busybox:latest"}]}}"#;
        let (st_p, pod_body) =
            http_req(addr, "POST", "/api/v1/namespaces/default/pods", Some(pod)).await;
        assert_eq!(st_p, 201);
        let pv: Value = serde_json::from_str(&pod_body).unwrap();
        assert_eq!(
            pv["spec"]["initContainers"][0]["terminationMessagePolicy"],
            "File"
        );
        assert_eq!(
            pv["spec"]["initContainers"][0]["imagePullPolicy"],
            "IfNotPresent"
        );
        assert_eq!(
            pv["spec"]["containers"][0]["terminationMessagePolicy"],
            "File"
        );
        assert_eq!(pv["spec"]["containers"][0]["imagePullPolicy"], "Always");

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn pod_generation_resets_on_create_ignores_empty_update_and_sets_deletion_timestamp() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. Custom-set generation=100 on create must be reset to 1.
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "gen-pod", "generation": 100 },
            "spec": {
                "containers": [{ "name": "app", "image": "busybox:1.36" }]
            }
        });
        let pod_s = pod.to_string();
        let (st_c, body_c) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&pod_s),
        )
        .await;
        assert_eq!(st_c, 201, "{body_c}");
        let mut created: Value = serde_json::from_str(&body_c).unwrap();
        assert_eq!(created["metadata"]["generation"], 1);

        // 2. Empty update adding Go struct zero-values (empty resources/securityContext) must keep generation=1.
        created["spec"]["securityContext"] = json!({});
        created["spec"]["containers"][0]["resources"] = json!({});
        let upd_s = created.to_string();
        let (st_u, body_u) = http_req(
            addr,
            "PUT",
            "/api/v1/namespaces/default/pods/gen-pod",
            Some(&upd_s),
        )
        .await;
        assert_eq!(st_u, 200, "{body_u}");
        let updated: Value = serde_json::from_str(&body_u).unwrap();
        assert_eq!(updated["metadata"]["generation"], 1);

        // 3. Finalizer-backed graceful delete sets deletionTimestamp, deletionGracePeriodSeconds, and bumps generation.
        let mut with_fin = updated.clone();
        with_fin["metadata"]["finalizers"] = json!(["example.com/hold"]);
        let fin_s = with_fin.to_string();
        let (st_f, body_f) = http_req(
            addr,
            "PUT",
            "/api/v1/namespaces/default/pods/gen-pod",
            Some(&fin_s),
        )
        .await;
        assert_eq!(st_f, 200, "{body_f}");
        let fin_pod: Value = serde_json::from_str(&body_f).unwrap();
        assert_eq!(fin_pod["metadata"]["generation"], 1);

        let (st_d, body_d) = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/pods/gen-pod?gracePeriodSeconds=15",
            None,
        )
        .await;
        assert_eq!(st_d, 200, "{body_d}");
        let del_pod: Value = serde_json::from_str(&body_d).unwrap();
        assert!(del_pod["metadata"]["deletionTimestamp"].is_string());
        assert_eq!(del_pod["metadata"]["deletionGracePeriodSeconds"], 15);
        assert_eq!(del_pod["metadata"]["generation"], 2);

        // 4. Scheduled Running pod without finalizers stays queryable during graceful delete
        //    with deletionTimestamp and bumped generation, then disappears after grace/termination.
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "grace-node-1" },
            "status": {
                "allocatable": { "cpu": "4", "memory": "8Gi", "pods": "110" },
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        });
        store
            .put(
                b"k8s/v1/nodes/_cluster/grace-node-1".to_vec(),
                serde_json::to_vec(&node).unwrap(),
            )
            .unwrap();
        let pod2 = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "grace-pod", "generation": 50 },
            "spec": {
                "terminationGracePeriodSeconds": 30,
                "containers": [{ "name": "app", "image": "busybox:1.36" }]
            }
        });
        let (st_c2, body_c2) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&pod2.to_string()),
        )
        .await;
        assert_eq!(st_c2, 201, "{body_c2}");
        let (st_d2, body_d2) = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/pods/grace-pod",
            None,
        )
        .await;
        assert_eq!(st_d2, 200, "{body_d2}");
        let del_grace: Value = serde_json::from_str(&body_d2).unwrap();
        assert!(del_grace["metadata"]["deletionTimestamp"].is_string());
        assert_eq!(del_grace["metadata"]["generation"], 2);

        let (st_g2, body_g2) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/grace-pod",
            None,
        )
        .await;
        assert_eq!(
            st_g2, 200,
            "gracefully deleted pod should remain queryable: {body_g2}"
        );
        let got_grace: Value = serde_json::from_str(&body_g2).unwrap();
        assert!(got_grace["metadata"]["deletionTimestamp"].is_string());
        assert_eq!(got_grace["metadata"]["generation"], 2);

        // Simulate agent completing preStop/stop and writing pod_terminated marker.
        store
            .put(b"pod_terminated/default/grace-pod".to_vec(), b"1".to_vec())
            .unwrap();
        let mut gone = false;
        for _ in 0..30 {
            let (st_check, _) = http_req(
                addr,
                "GET",
                "/api/v1/namespaces/default/pods/grace-pod",
                None,
            )
            .await;
            if st_check == 404 {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            gone,
            "gracefully deleted pod should be finalized once agent finishes"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[test]
    fn validate_pod_sysctls_collects_all_invalid_names_and_allows_valid_ones() {
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "sysctl-pod" },
            "spec": {
                "securityContext": {
                    "sysctls": [
                        { "name": "safe-and-unsafe", "value": "1" },
                        { "name": "kernel.shmmax", "value": "65536" },
                        { "name": "foo-", "value": "1" },
                        { "name": "bar..", "value": "1" }
                    ]
                },
                "containers": [{ "name": "c", "image": "busybox" }]
            }
        });
        let err = validate_pod_sysctls(&pod).expect_err("invalid sysctls must be rejected");
        assert!(err.contains(r#"Invalid value: "foo-""#), "got: {err}");
        assert!(err.contains(r#"Invalid value: "bar..""#), "got: {err}");
        assert!(!err.contains("safe-and-unsafe"), "got: {err}");
        assert!(!err.contains("kernel.shmmax"), "got: {err}");
    }

    #[tokio::test]
    async fn pod_generation_stays_on_metadata_update_and_bumps_on_spec_change() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        let pod = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"gen-pod","labels":{"a":"1"}},"spec":{"containers":[{"name":"c","image":"busybox:1.36"}]}}"#;
        let (st, body) = http_req(addr, "POST", "/api/v1/namespaces/default/pods", Some(pod)).await;
        assert_eq!(st, 201, "{body}");
        let created: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(created["metadata"]["generation"], 1);

        // Metadata-only label patch must not increment generation.
        let (st2, body2) = http_req_with_headers(
            addr,
            "PATCH",
            "/api/v1/namespaces/default/pods/gen-pod",
            &[("Content-Type", "application/merge-patch+json")],
            Some(r#"{"metadata":{"labels":{"a":"2"}}}"#),
        )
        .await;
        assert_eq!(st2, 200, "{body2}");
        let patched_meta: Value = serde_json::from_str(&body2).unwrap();
        assert_eq!(patched_meta["metadata"]["generation"], 1);

        // Spec update must increment generation.
        let (st3, body3) = http_req_with_headers(
            addr,
            "PATCH",
            "/api/v1/namespaces/default/pods/gen-pod",
            &[("Content-Type", "application/merge-patch+json")],
            Some(r#"{"spec":{"activeDeadlineSeconds":60}}"#),
        )
        .await;
        assert_eq!(st3, 200, "{body3}");
        let patched_spec: Value = serde_json::from_str(&body3).unwrap();
        assert_eq!(patched_spec["metadata"]["generation"], 2);

        // Subsequent spec updates must keep incrementing generation (2 -> 3).
        let (st4, body4) = http_req_with_headers(
            addr,
            "PATCH",
            "/api/v1/namespaces/default/pods/gen-pod",
            &[("Content-Type", "application/merge-patch+json")],
            Some(r#"{"spec":{"activeDeadlineSeconds":120}}"#),
        )
        .await;
        assert_eq!(st4, 200, "{body4}");
        let patched_spec2: Value = serde_json::from_str(&body4).unwrap();
        assert_eq!(patched_spec2["metadata"]["generation"], 3);

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn api_machinery_table_406_crd_defaults_enum_and_delayed_watch() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener_with_config(
                listener,
                store,
                HttpShimConfig {
                    auth: None,
                    ..HttpShimConfig::default()
                },
                async move {
                    let _ = rx.await;
                },
            )
            .await;
        });

        // 1. Table Accept without JSON fallback on SelfSubjectAccessReview returns 406 NotAcceptable.
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let ssar_body = r#"{"apiVersion":"authorization.k8s.io/v1","kind":"SelfSubjectAccessReview","spec":{"nonResourceAttributes":{"path":"/","verb":"get"}}}"#;
        let raw_req = format!(
            "POST /apis/authorization.k8s.io/v1/selfsubjectaccessreviews HTTP/1.1
Host: localhost
Content-Type: application/json
Accept: application/json;as=Table;v=v1;g=meta.k8s.io
Content-Length: {}
Connection: close

{}",
            ssar_body.len(),
            ssar_body
        );
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp_buf = Vec::new();
        s.read_to_end(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf);
        assert!(
            resp_str.starts_with("HTTP/1.1 406"),
            "expected 406 Not Acceptable for Table on SSAR: {resp_str}"
        );

        // 2. CRD POST emits delayed MODIFIED watch event even when client watches WITHOUT resourceVersion.
        let crd_body = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "widgets.demo.example.com" },
            "spec": {
                "group": "demo.example.com",
                "names": { "plural": "widgets", "singular": "widget", "kind": "Widget" },
                "scope": "Namespaced",
                "versions": [{
                    "name": "v1",
                    "served": true,
                    "storage": true,
                    "schema": {
                        "openAPIV3Schema": {
                            "type": "object",
                            "properties": {
                                "spec": {
                                    "type": "object",
                                    "properties": {
                                        "tier": { "type": "string", "enum": ["free", "pro"] },
                                        "replicas": { "type": "integer", "default": 3 }
                                    }
                                }
                            }
                        }
                    }
                }]
            }
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            Some(&crd_body.to_string()),
        )
        .await;
        assert_eq!(st, 201);

        let mut ws = tokio::net::TcpStream::connect(addr).await.unwrap();
        let wreq = "GET /apis/apiextensions.k8s.io/v1/customresourcedefinitions?watch=true&fieldSelector=metadata.name%3Dwidgets.demo.example.com&timeoutSeconds=1 HTTP/1.1
Host: localhost
Connection: close

";
        ws.write_all(wreq.as_bytes()).await.unwrap();
        let mut wbuf = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), ws.read_to_end(&mut wbuf))
            .await;
        let wout = String::from_utf8_lossy(&wbuf);
        assert!(
            wout.contains(r#""type":"MODIFIED""#) && wout.contains("Established"),
            "expected delayed MODIFIED Established event on no-RV CRD watch: {wout}"
        );

        // 3. Invalid enum value on CR is rejected with 422 Invalid.
        let bad_cr = json!({
            "apiVersion": "demo.example.com/v1",
            "kind": "Widget",
            "metadata": { "name": "bad-enum" },
            "spec": { "tier": "enterprise" }
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/demo.example.com/v1/namespaces/default/widgets",
            Some(&bad_cr.to_string()),
        )
        .await;
        assert_eq!(st, 422);

        // 4. Valid CR receives schema defaults on write and on read from storage.
        let good_cr = json!({
            "apiVersion": "demo.example.com/v1",
            "kind": "Widget",
            "metadata": { "name": "ok-widget" },
            "spec": { "tier": "pro" }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/apis/demo.example.com/v1/namespaces/default/widgets",
            Some(&good_cr.to_string()),
        )
        .await;
        assert_eq!(st, 201, "create CR failed: {body}");
        let created: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(created["spec"]["replicas"], json!(3));

        // Update CRD schema to add a new default and verify read-from-storage applies it.
        let mut crd_v2 = crd_body.clone();
        crd_v2["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
            ["region"] = json!({ "type": "string", "default": "eu-central" });
        let (st, _) = http_req(
            addr,
            "PUT",
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.demo.example.com",
            Some(&crd_v2.to_string()),
        )
        .await;
        assert_eq!(st, 200);
        let (st, got_body) = http_req(
            addr,
            "GET",
            "/apis/demo.example.com/v1/namespaces/default/widgets/ok-widget",
            None,
        )
        .await;
        assert_eq!(st, 200);
        let got: Value = serde_json::from_str(&got_body).unwrap();
        assert_eq!(got["spec"]["region"], json!("eu-central"));

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn apps_pdb_eviction_cause_orphan_adoption_rc_failure_clear_and_deployment_revision() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener_with_config(
                listener,
                store,
                HttpShimConfig {
                    auth: None,
                    ..HttpShimConfig::default()
                },
                async move {
                    let _ = rx.await;
                },
            )
            .await;
        });

        // 1. Eviction blocked by PDB returns 429 with DisruptionBudget cause.
        let pdb = json!({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": { "name": "strict-pdb", "namespace": "default" },
            "spec": {
                "minAvailable": 1,
                "selector": { "matchLabels": { "app": "guarded" } }
            }
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/policy/v1/namespaces/default/poddisruptionbudgets",
            Some(&pdb.to_string()),
        )
        .await;
        assert_eq!(st, 201);

        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "guarded-0", "namespace": "default", "labels": { "app": "guarded" } },
            "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&pod.to_string()),
        )
        .await;
        assert_eq!(st, 201);

        let evict = json!({
            "apiVersion": "policy/v1",
            "kind": "Eviction",
            "metadata": { "name": "guarded-0", "namespace": "default" }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods/guarded-0/eviction",
            Some(&evict.to_string()),
        )
        .await;
        assert_eq!(st, 429, "expected 429 eviction blocked: {body}");
        let err_val: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            err_val["details"]["causes"][0]["reason"],
            json!("DisruptionBudget"),
            "missing DisruptionBudget cause: {body}"
        );

        // 2. ReplicaSet adopts matching orphan pod created AFTER the ReplicaSet.
        let rs = json!({
            "apiVersion": "apps/v1",
            "kind": "ReplicaSet",
            "metadata": { "name": "adopt-rs", "namespace": "default" },
            "spec": {
                "replicas": 1,
                "selector": { "matchLabels": { "adopt": "yes" } },
                "template": {
                    "metadata": { "labels": { "adopt": "yes" } },
                    "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
                }
            }
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/apps/v1/namespaces/default/replicasets",
            Some(&rs.to_string()),
        )
        .await;
        assert_eq!(st, 201);

        let orphan = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "late-orphan", "namespace": "default", "labels": { "adopt": "yes" } },
            "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&orphan.to_string()),
        )
        .await;
        assert_eq!(st, 201);

        // 3. Deployment preserves/increments pre-set deployment.kubernetes.io/revision annotation.
        let dep = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": "rev-dep",
                "namespace": "default",
                "annotations": { "deployment.kubernetes.io/revision": "1000" }
            },
            "spec": {
                "replicas": 1,
                "selector": { "matchLabels": { "app": "rev" } },
                "template": {
                    "metadata": { "labels": { "app": "rev" } },
                    "spec": { "containers": [{ "name": "c", "image": "busybox" }] }
                }
            }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/apis/apps/v1/namespaces/default/deployments",
            Some(&dep.to_string()),
        )
        .await;
        assert_eq!(st, 201, "create dep failed: {body}");
        let (st, got_dep) = http_req(
            addr,
            "GET",
            "/apis/apps/v1/namespaces/default/deployments/rev-dep",
            None,
        )
        .await;
        assert_eq!(st, 200);
        let dep_val: Value = serde_json::from_str(&got_dep).unwrap();
        assert_eq!(
            dep_val["metadata"]["annotations"]["deployment.kubernetes.io/revision"],
            json!("1001")
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn auth_csr_approval_patch_annotations_and_sar_impersonation_rbac() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener_with_config(
                listener,
                store,
                HttpShimConfig {
                    auth: None,
                    ..HttpShimConfig::default()
                },
                async move {
                    let _ = rx.await;
                },
            )
            .await;
        });

        // 1. Create CSR and PATCH /approval with metadata.annotations + status.conditions.
        let csr = json!({
            "apiVersion": "certificates.k8s.io/v1",
            "kind": "CertificateSigningRequest",
            "metadata": { "name": "test-csr", "annotations": { "updated": "true" } },
            "spec": { "request": "LS0t", "signerName": "example.com/signer", "usages": ["client auth"] }
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/certificates.k8s.io/v1/certificatesigningrequests",
            Some(&csr.to_string()),
        )
        .await;
        assert_eq!(st, 201);

        let patch_body = json!({
            "metadata": { "annotations": { "patchedapproval": "true" } },
            "status": {
                "conditions": [{
                    "type": "Approved",
                    "status": "True",
                    "reason": "E2EApprove"
                }]
            }
        })
        .to_string();
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let raw_patch = format!(
            "PATCH /apis/certificates.k8s.io/v1/certificatesigningrequests/test-csr/approval HTTP/1.1
Host: localhost
Content-Type: application/merge-patch+json
Content-Length: {}
Connection: close

{}",
            patch_body.len(),
            patch_body
        );
        s.write_all(raw_patch.as_bytes()).await.unwrap();
        let mut pbuf = Vec::new();
        s.read_to_end(&mut pbuf).await.unwrap();
        let pstr = String::from_utf8_lossy(&pbuf);
        assert!(
            pstr.starts_with("HTTP/1.1 200"),
            "approval patch failed: {pstr}"
        );
        assert!(
            pstr.contains(r#""patchedapproval":"true""#) && pstr.contains(r#""updated":"true""#),
            "approval patch lost annotations: {pstr}"
        );

        // 2. SubjectAccessReview & Impersonate-User agree: denied before RoleBinding, allowed after.
        let sar = json!({
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SubjectAccessReview",
            "spec": {
                "user": "system:serviceaccount:default:e2e",
                "resourceAttributes": {
                    "namespace": "default",
                    "verb": "list",
                    "resource": "pods"
                }
            }
        });
        let (st, sar_body) = http_req(
            addr,
            "POST",
            "/apis/authorization.k8s.io/v1/subjectaccessreviews",
            Some(&sar.to_string()),
        )
        .await;
        assert_eq!(st, 201);
        let sar_val: Value = serde_json::from_str(&sar_body).unwrap();
        assert_eq!(sar_val["status"]["allowed"], json!(false));

        let mut imp_s = tokio::net::TcpStream::connect(addr).await.unwrap();
        imp_s
            .write_all(
                b"GET /api/v1/namespaces/default/pods HTTP/1.1
Host: localhost
Impersonate-User: system:serviceaccount:default:e2e
Connection: close

",
            )
            .await
            .unwrap();
        let mut imp_buf = Vec::new();
        imp_s.read_to_end(&mut imp_buf).await.unwrap();
        let imp_str = String::from_utf8_lossy(&imp_buf);
        assert!(
            imp_str.starts_with("HTTP/1.1 403"),
            "expected 403 for unprivileged impersonated SA: {imp_str}"
        );

        // Create Role + RoleBinding granting list pods in default namespace.
        let role = json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": { "name": "pod-lister", "namespace": "default" },
            "rules": [{ "apiGroups": [""], "resources": ["pods"], "verbs": ["list"] }]
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles",
            Some(&role.to_string()),
        )
        .await;
        assert_eq!(st, 201);

        let rb = json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": { "name": "pod-lister-binding", "namespace": "default" },
            "subjects": [{ "kind": "ServiceAccount", "name": "e2e", "namespace": "default" }],
            "roleRef": { "apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "pod-lister" }
        });
        let (st, _) = http_req(
            addr,
            "POST",
            "/apis/rbac.authorization.k8s.io/v1/namespaces/default/rolebindings",
            Some(&rb.to_string()),
        )
        .await;
        assert_eq!(st, 201);

        let (st, sar_body2) = http_req(
            addr,
            "POST",
            "/apis/authorization.k8s.io/v1/subjectaccessreviews",
            Some(&sar.to_string()),
        )
        .await;
        assert_eq!(st, 201);
        let sar_val2: Value = serde_json::from_str(&sar_body2).unwrap();
        assert_eq!(sar_val2["status"]["allowed"], json!(true));

        let mut imp_s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        imp_s2
            .write_all(
                b"GET /api/v1/namespaces/default/pods HTTP/1.1
Host: localhost
Impersonate-User: system:serviceaccount:default:e2e
Connection: close

",
            )
            .await
            .unwrap();
        let mut imp_buf2 = Vec::new();
        imp_s2.read_to_end(&mut imp_buf2).await.unwrap();
        let imp_str2 = String::from_utf8_lossy(&imp_buf2);
        assert!(
            imp_str2.starts_with("HTTP/1.1 200"),
            "expected 200 for authorized impersonated SA: {imp_str2}"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn pvc_and_pv_creation_initializes_status_phase() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        let pv = r#"{"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":"pv-status-init"},"spec":{"capacity":{"storage":"1Gi"},"accessModes":["ReadWriteOnce"],"hostPath":{"path":"/tmp/pv"}}}"#;
        let (st_pv, body_pv) = http_req(addr, "POST", "/api/v1/persistentvolumes", Some(pv)).await;
        assert_eq!(st_pv, 201, "{body_pv}");
        let created_pv: Value = serde_json::from_str(&body_pv).unwrap();
        assert_eq!(created_pv["status"]["phase"], "Available");

        let pvc = r#"{"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":"pvc-status-init"},"spec":{"accessModes":["ReadWriteOnce"],"resources":{"requests":{"storage":"1Gi"}}}}"#;
        let (st_pvc, body_pvc) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/persistentvolumeclaims",
            Some(pvc),
        )
        .await;
        assert_eq!(st_pvc, 201, "{body_pvc}");
        let created_pvc: Value = serde_json::from_str(&body_pvc).unwrap();
        assert_eq!(created_pvc["status"]["phase"], "Pending");

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn event_field_selector_matches_source_component_and_log_enforces_limit_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        // Creating an Event via events.k8s.io/v1 must also be visible via core/v1 with fieldSelector=source=...
        let ev_v1 = r#"{"apiVersion":"events.k8s.io/v1","kind":"Event","metadata":{"name":"event-test"},"eventTime":"2026-12-24T12:00:00.000000Z","reportingController":"test-controller","reportingInstance":"test-instance","action":"Action","reason":"Test","note":"hello","type":"Normal","regarding":{"kind":"Pod","name":"p","namespace":"default"}}"#;
        let (st_e1, body_e1) = http_req(
            addr,
            "POST",
            "/apis/events.k8s.io/v1/namespaces/default/events",
            Some(ev_v1),
        )
        .await;
        assert_eq!(st_e1, 201, "{body_e1}");
        let (st_ec, body_ec) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/events?fieldSelector=source%3Dtest-controller",
            None,
        )
        .await;
        assert_eq!(st_ec, 200, "{body_ec}");
        let core_ev_list: Value = serde_json::from_str(&body_ec).unwrap();
        assert_eq!(core_ev_list["items"].as_array().unwrap().len(), 1);
        assert_eq!(core_ev_list["items"][0]["metadata"]["name"], "event-test");
        let (st_ed, _) = http_req(
            addr,
            "DELETE",
            "/apis/events.k8s.io/v1/namespaces/default/events/event-test",
            None,
        )
        .await;
        assert_eq!(st_ed, 200);
        let (st_ec2, body_ec2) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/events?fieldSelector=source%3Dtest-controller",
            None,
        )
        .await;
        assert_eq!(st_ec2, 200, "{body_ec2}");
        let core_ev_list2: Value = serde_json::from_str(&body_ec2).unwrap();
        assert_eq!(core_ev_list2["items"].as_array().unwrap().len(), 0);

        let ev = r#"{"apiVersion":"v1","kind":"Event","metadata":{"name":"ev-1"},"involvedObject":{"kind":"Pod","name":"target-pod","namespace":"default","uid":"uid-1"},"reason":"Started","message":"started","source":{"component":"eventTest"},"type":"Normal"}"#;
        let (st, body) =
            http_req(addr, "POST", "/api/v1/namespaces/default/events", Some(ev)).await;
        assert_eq!(st, 201, "{body}");

        let (st_list, body_list) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/events?fieldSelector=involvedObject.name%3Dtarget-pod%2Csource%3DeventTest%2Ctype%3DNormal",
            None,
        )
        .await;
        assert_eq!(st_list, 200, "{body_list}");
        let list: Value = serde_json::from_str(&body_list).unwrap();
        assert_eq!(list["items"].as_array().unwrap().len(), 1);

        // Pod log with limitBytes=1 must truncate to 1 byte.
        let pod = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"log-limit-pod"},"spec":{"containers":[{"name":"app","image":"busybox:1.36"}]}}"#;
        let (st_p, body_p) =
            http_req(addr, "POST", "/api/v1/namespaces/default/pods", Some(pod)).await;
        assert_eq!(st_p, 201, "{body_p}");
        let _ = store.put(
            b"pod_logs/default/log-limit-pod/app".to_vec(),
            b"line-0\nline-1\nline-2\n".to_vec(),
        );
        let (st_l, body_l) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/log-limit-pod/log?container=app&limitBytes=1",
            None,
        )
        .await;
        assert_eq!(st_l, 200, "{body_l}");
        assert_eq!(body_l, "l");

        let (st_l2, body_l2) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/log-limit-pod/log?container=app&tailLines=2&limitBytes=8",
            None,
        )
        .await;
        assert_eq!(st_l2, 200, "{body_l2}");
        assert_eq!(body_l2, "line-1\nl");

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn limit_range_defaults_requests_from_explicit_limits_and_scheduler_enforces_predicates_and_preemption()
     {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. Register a single Ready node with 1000m CPU, 1Gi memory, label zone=a
        let node = r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"sched-node-1","labels":{"zone":"a"}},"status":{"conditions":[{"type":"Ready","status":"True"}],"allocatable":{"cpu":"1000m","memory":"1Gi","pods":"10"}}}"#;
        let (st_n, body_n) = http_req(addr, "POST", "/api/v1/nodes", Some(node)).await;
        assert_eq!(st_n, 201, "{body_n}");

        // 2. LimitRange with default=500m and defaultRequest=100m
        let lr = r#"{"apiVersion":"v1","kind":"LimitRange","metadata":{"name":"lr-defaults"},"spec":{"limits":[{"type":"Container","default":{"cpu":"500m","memory":"500Mi","ephemeral-storage":"500Gi"},"defaultRequest":{"cpu":"100m","memory":"200Mi","ephemeral-storage":"200Gi"}}]}}"#;
        let (st_lr, body_lr) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/limitranges",
            Some(lr),
        )
        .await;
        assert_eq!(st_lr, 201, "{body_lr}");

        // Pod with explicit limits (300m) and no requests must inherit requests=300m (not 100m)
        let partial_pod = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-partial"},"spec":{"containers":[{"name":"pause","image":"busybox:1.36","resources":{"limits":{"cpu":"300m","memory":"150Mi","ephemeral-storage":"150Gi"}}}]}}"#;
        let (st_pp, body_pp) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(partial_pod),
        )
        .await;
        assert_eq!(st_pp, 201, "{body_pp}");
        let pp: Value = serde_json::from_str(&body_pp).unwrap();
        assert_eq!(
            pp["spec"]["containers"][0]["resources"]["requests"]["cpu"],
            "300m"
        );
        assert_eq!(
            pp["spec"]["containers"][0]["resources"]["requests"]["memory"],
            "150Mi"
        );
        assert_eq!(
            pp["spec"]["containers"][0]["resources"]["requests"]["ephemeral-storage"],
            "150Gi"
        );

        // 3. NodeSelector non-matching pod must stay Pending with PodScheduled=False / Unschedulable
        let unsel_pod = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-bad-sel"},"spec":{"nodeSelector":{"zone":"nope"},"containers":[{"name":"c","image":"busybox:1.36"}]}}"#;
        let (st_u, body_u) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(unsel_pod),
        )
        .await;
        assert_eq!(st_u, 201, "{body_u}");
        let (_, get_u) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/pod-bad-sel",
            None,
        )
        .await;
        let u_val: Value = serde_json::from_str(&get_u).unwrap();
        assert!(u_val["spec"]["nodeName"].is_null());
        assert!(
            u_val["status"]["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| {
                    c["type"] == "PodScheduled"
                        && c["status"] == "False"
                        && c["reason"] == "Unschedulable"
                })
        );

        // 4. HostPort conflict: 127.0.0.1:8080 TCP conflicts with 0.0.0.0:8080 TCP
        let hp1 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-hp-1"},"spec":{"containers":[{"name":"c","image":"busybox:1.36","ports":[{"containerPort":8080,"hostPort":8080,"hostIP":"127.0.0.1","protocol":"TCP"}]}]}}"#;
        let (st_hp1, _) =
            http_req(addr, "POST", "/api/v1/namespaces/default/pods", Some(hp1)).await;
        assert_eq!(st_hp1, 201);
        let (_, get_hp1) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/pod-hp-1",
            None,
        )
        .await;
        let hp1_val: Value = serde_json::from_str(&get_hp1).unwrap();
        assert_eq!(hp1_val["spec"]["nodeName"], "sched-node-1");

        let hp2 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-hp-2"},"spec":{"containers":[{"name":"c","image":"busybox:1.36","ports":[{"containerPort":8080,"hostPort":8080,"hostIP":"0.0.0.0","protocol":"TCP"}]}]}}"#;
        let (st_hp2, _) =
            http_req(addr, "POST", "/api/v1/namespaces/default/pods", Some(hp2)).await;
        assert_eq!(st_hp2, 201);
        let (_, get_hp2) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/pod-hp-2",
            None,
        )
        .await;
        let hp2_val: Value = serde_json::from_str(&get_hp2).unwrap();
        assert!(hp2_val["spec"]["nodeName"].is_null());

        // 5. PriorityClass + Preemption with DisruptionTarget condition (finalizer keeps victim visible)
        let pc_low = r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"low-prio"},"value":100}"#;
        let pc_high = r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"high-prio"},"value":1000}"#;
        let (st_pl, _) = http_req(
            addr,
            "POST",
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            Some(pc_low),
        )
        .await;
        let (st_ph, _) = http_req(
            addr,
            "POST",
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            Some(pc_high),
        )
        .await;
        assert_eq!(st_pl, 201);
        assert_eq!(st_ph, 201);

        // Clean up earlier bound pods so node has full 1000m CPU free
        let _ = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/pods/pod-partial",
            None,
        )
        .await;
        let _ = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/pods/pod-hp-1",
            None,
        )
        .await;
        let _ = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/pods/pod-hp-2",
            None,
        )
        .await;

        let victim = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"victim-pod","finalizers":["example.com/hold"]},"spec":{"priorityClassName":"low-prio","containers":[{"name":"c","image":"busybox:1.36","resources":{"requests":{"cpu":"700m","memory":"100Mi"},"limits":{"cpu":"700m","memory":"100Mi"}}}]}}"#;
        let (st_v, body_v) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(victim),
        )
        .await;
        assert_eq!(st_v, 201, "{body_v}");
        let (_, get_v1) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/victim-pod",
            None,
        )
        .await;
        assert_eq!(
            serde_json::from_str::<Value>(&get_v1).unwrap()["spec"]["nodeName"],
            "sched-node-1"
        );

        // High-priority pod needs 700m -> preempts victim-pod and sets DisruptionTarget condition
        let preemptor = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"preemptor-pod"},"spec":{"priorityClassName":"high-prio","containers":[{"name":"c","image":"busybox:1.36","resources":{"requests":{"cpu":"700m","memory":"100Mi"},"limits":{"cpu":"700m","memory":"100Mi"}}}]}}"#;
        let (st_pr, body_pr) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(preemptor),
        )
        .await;
        assert_eq!(st_pr, 201, "{body_pr}");

        let (_, get_v2) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/victim-pod",
            None,
        )
        .await;
        let v2: Value = serde_json::from_str(&get_v2).unwrap();
        assert!(
            v2["status"]["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| {
                    c["type"] == "DisruptionTarget"
                        && c["status"] == "True"
                        && c["reason"] == "PreemptionByScheduler"
                }),
            "expected DisruptionTarget condition on victim: {v2}"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn preemption_reprieves_lower_priority_pod_that_does_not_free_extended_resource() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        let node = r#"{"apiVersion":"v1","kind":"Node","metadata":{"name":"preempt-node-1"},"status":{"conditions":[{"type":"Ready","status":"True"}],"allocatable":{"cpu":"4","memory":"8Gi","pods":"110","scheduling.k8s.io/foo":"1"},"capacity":{"cpu":"4","memory":"8Gi","pods":"110","scheduling.k8s.io/foo":"1"}}}"#;
        let (st_n, body_n) = http_req(addr, "POST", "/api/v1/nodes", Some(node)).await;
        assert_eq!(st_n, 201, "{body_n}");

        let pc_low = r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"reprieve-low"},"value":1}"#;
        let pc_high = r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"reprieve-high"},"value":1000}"#;
        let (st_pl, body_pl) = http_req(
            addr,
            "POST",
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            Some(pc_low),
        )
        .await;
        let (st_ph, body_ph) = http_req(
            addr,
            "POST",
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            Some(pc_high),
        )
        .await;
        assert_eq!(st_pl, 201, "{body_pl}");
        assert_eq!(st_ph, 201, "{body_ph}");

        let (st_ns, body_ns) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces",
            Some(r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"outside-preemption"}}"#),
        )
        .await;
        assert_eq!(st_ns, 201, "{body_ns}");

        // Default priority 0, no extended resource. Lower than the victim (priority 1).
        let bystander = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"bystander-pod"},"spec":{"containers":[{"name":"c","image":"busybox:1.36"}]}}"#;
        let (st_b, body_b) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/outside-preemption/pods",
            Some(bystander),
        )
        .await;
        assert_eq!(st_b, 201, "{body_b}");
        let (_, get_b) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/outside-preemption/pods/bystander-pod",
            None,
        )
        .await;
        let b_val: Value = serde_json::from_str(&get_b).unwrap();
        assert_eq!(b_val["spec"]["nodeName"], "preempt-node-1", "{get_b}");

        let victim = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"victim-pod","finalizers":["example.com/hold"]},"spec":{"priorityClassName":"reprieve-low","containers":[{"name":"c","image":"busybox:1.36","resources":{"requests":{"scheduling.k8s.io/foo":"1"},"limits":{"scheduling.k8s.io/foo":"1"}}}]}}"#;
        let (st_v, body_v) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(victim),
        )
        .await;
        assert_eq!(st_v, 201, "{body_v}");
        let (_, get_v) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/victim-pod",
            None,
        )
        .await;
        assert_eq!(
            serde_json::from_str::<Value>(&get_v).unwrap()["spec"]["nodeName"],
            "preempt-node-1",
            "{get_v}"
        );

        let preemptor = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"preemptor-pod"},"spec":{"priorityClassName":"reprieve-high","containers":[{"name":"c","image":"busybox:1.36","resources":{"requests":{"scheduling.k8s.io/foo":"1"},"limits":{"scheduling.k8s.io/foo":"1"}}}]}}"#;
        let (st_pr, body_pr) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(preemptor),
        )
        .await;
        assert_eq!(st_pr, 201, "{body_pr}");

        let (st_b2, get_b2) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/outside-preemption/pods/bystander-pod",
            None,
        )
        .await;
        assert_eq!(
            st_b2, 200,
            "bystander outside the test namespace was deleted: {get_b2}"
        );
        let b2: Value = serde_json::from_str(&get_b2).unwrap();
        let disrupted = b2["status"]["conditions"]
            .as_array()
            .map(|conds| {
                conds.iter().any(|c| {
                    c["type"] == "DisruptionTarget" && c["reason"] == "PreemptionByScheduler"
                })
            })
            .unwrap_or(false);
        assert!(
            !disrupted,
            "bystander that does not hold the extended resource was preempted: {get_b2}"
        );

        let (_, get_v2) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/victim-pod",
            None,
        )
        .await;
        let v2: Value = serde_json::from_str(&get_v2).unwrap();
        assert!(
            v2["status"]["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| {
                    c["type"] == "DisruptionTarget"
                        && c["status"] == "True"
                        && c["reason"] == "PreemptionByScheduler"
                }),
            "expected the extended-resource victim to be preempted: {v2}"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn multi_version_crd_shares_storage_and_cross_version_watch() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        let crd = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "widgets.multi.example.com" },
            "spec": {
                "group": "multi.example.com",
                "scope": "Cluster",
                "names": {
                    "plural": "widgets",
                    "singular": "widget",
                    "kind": "Widget"
                },
                "versions": [
                    {
                        "name": "v1beta1",
                        "served": true,
                        "storage": false,
                        "schema": {
                            "openAPIV3Schema": {
                                "type": "object",
                                "x-kubernetes-preserve-unknown-fields": true
                            }
                        }
                    },
                    {
                        "name": "v1",
                        "served": true,
                        "storage": true,
                        "schema": {
                            "openAPIV3Schema": {
                                "type": "object",
                                "x-kubernetes-preserve-unknown-fields": true
                            }
                        }
                    }
                ]
            }
        });
        let (st_crd, body_crd) = http_req(
            addr,
            "POST",
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            Some(&crd.to_string()),
        )
        .await;
        assert_eq!(st_crd, 201, "{body_crd}");

        // Create and immediately delete a probe CR via v1beta1 (matches fixtures.CreateNewV1CustomResourceDefinition).
        let probe = json!({
            "apiVersion": "multi.example.com/v1beta1",
            "kind": "Widget",
            "metadata": { "name": "setup-instance" },
            "spec": { "foo": "bar" }
        });
        let (st_c, body_c) = http_req(
            addr,
            "POST",
            "/apis/multi.example.com/v1beta1/widgets",
            Some(&probe.to_string()),
        )
        .await;
        assert_eq!(st_c, 201, "{body_c}");
        let created: Value = serde_json::from_str(&body_c).unwrap();
        let created_rv = created["metadata"]["resourceVersion"].as_str().unwrap();

        // Cross-version GET on v1 must find the CR created via v1beta1 and report v1 apiVersion.
        let (st_g, body_g) = http_req(
            addr,
            "GET",
            "/apis/multi.example.com/v1/widgets/setup-instance",
            None,
        )
        .await;
        assert_eq!(st_g, 200, "{body_g}");
        let got_v1: Value = serde_json::from_str(&body_g).unwrap();
        assert_eq!(got_v1["apiVersion"], "multi.example.com/v1");

        let (st_d, body_d) = http_req(
            addr,
            "DELETE",
            "/apis/multi.example.com/v1beta1/widgets/setup-instance",
            None,
        )
        .await;
        assert_eq!(st_d, 200, "{body_d}");

        // Watch on BOTH v1beta1 and v1 from created_rv must observe the DELETED event.
        for ver in ["v1beta1", "v1"] {
            let mut w = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET /apis/multi.example.com/{ver}/widgets?watch=true&resourceVersion={created_rv} HTTP/1.1\r\nHost: localhost\r\n\r\n"
            );
            w.write_all(req.as_bytes()).await.unwrap();
            let mut buf = [0u8; 4096];
            let mut acc = String::new();
            for _ in 0..10 {
                let n = tokio::time::timeout(Duration::from_millis(500), w.read(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("watch on {ver} timed out waiting for DELETED"))
                    .unwrap();
                if n == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acc.contains("\"type\":\"DELETED\"") {
                    break;
                }
            }
            assert!(
                acc.contains("\"type\":\"DELETED\"")
                    && acc.contains(&format!("\"apiVersion\":\"multi.example.com/{ver}\"")),
                "expected DELETED event for {ver}, got: {acc}"
            );
        }

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn watch_resume_from_specific_rv_preserves_modified_before_delete() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        for iter in 0..8 {
            let cm_name = format!("e2e-watch-rv-{iter}");
            let path_item = format!("/api/v1/namespaces/default/configmaps/{cm_name}");

            let cm0 = json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": cm_name,
                    "labels": { "watch-this-configmap": "from-resource-version" }
                },
                "data": { "mutation": "0" }
            });
            let (st0, b0) = http_req(
                addr,
                "POST",
                "/api/v1/namespaces/default/configmaps",
                Some(&cm0.to_string()),
            )
            .await;
            assert_eq!(st0, 201, "{b0}");

            let mut cm1: Value = serde_json::from_str(&b0).unwrap();
            cm1["data"]["mutation"] = json!("1");
            let (st1, b1) = http_req(addr, "PUT", &path_item, Some(&cm1.to_string())).await;
            assert_eq!(st1, 200, "{b1}");
            let v1: Value = serde_json::from_str(&b1).unwrap();
            let rv1 = v1["metadata"]["resourceVersion"].as_str().unwrap();

            let mut cm2 = v1.clone();
            cm2["data"]["mutation"] = json!("2");
            let (st2, b2) = http_req(addr, "PUT", &path_item, Some(&cm2.to_string())).await;
            assert_eq!(st2, 200, "{b2}");

            let (std, bd) = http_req(addr, "DELETE", &path_item, None).await;
            assert_eq!(std, 200, "{bd}");

            // Immediately start watching from rv1 with labelSelector (no sleep, exercising both
            // history replay and live pump delivery).
            let mut w = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET /api/v1/namespaces/default/configmaps?watch=true&resourceVersion={rv1}&labelSelector=watch-this-configmap%3Dfrom-resource-version HTTP/1.1\r\nHost: localhost\r\n\r\n"
            );
            w.write_all(req.as_bytes()).await.unwrap();
            let mut buf = [0u8; 4096];
            let mut acc = String::new();
            for _ in 0..12 {
                let n = tokio::time::timeout(Duration::from_millis(500), w.read(&mut buf))
                    .await
                    .unwrap_or_else(|_| panic!("iter {iter}: watch timed out; got: {acc}"))
                    .unwrap();
                if n == 0 {
                    break;
                }
                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                if acc.contains("\"type\":\"DELETED\"") {
                    break;
                }
            }
            assert!(
                !acc.contains("\"type\":\"ADDED\""),
                "iter {iter}: must not rewrite MODIFIED to ADDED: {acc}"
            );
            assert!(
                acc.contains("\"type\":\"MODIFIED\"") && acc.contains("\"mutation\":\"2\""),
                "iter {iter}: missing MODIFIED mutation=2: {acc}"
            );
            assert!(
                acc.contains("\"type\":\"DELETED\""),
                "iter {iter}: missing DELETED: {acc}"
            );
        }

        let _ = tx.send(());
        let _ = srv.await;
    }

    async fn spawn_mock_deny_webhook_server() -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    Ok((mut sock, _)) = listener.accept() => {
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 16384];
                            let n = sock.read(&mut buf).await.unwrap_or(0);
                            let raw = String::from_utf8_lossy(&buf[..n]);
                            let body_str = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("{}");
                            let uid = serde_json::from_str::<Value>(body_str)
                                .ok()
                                .and_then(|v| v["request"]["uid"].as_str().map(str::to_string))
                                .unwrap_or_else(|| "uid".to_string());
                            let resp_json = json!({
                                "apiVersion": "admission.k8s.io/v1",
                                "kind": "AdmissionReview",
                                "response": {
                                    "uid": uid,
                                    "allowed": false,
                                    "status": {
                                        "message": "denied by mock webhook"
                                    }
                                }
                            })
                            .to_string();
                            let http = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                resp_json.len(),
                                resp_json
                            );
                            let _ = sock.write_all(http.as_bytes()).await;
                        });
                    }
                }
            }
        });
        (addr, stop_tx)
    }

    #[tokio::test]
    async fn listing_validating_webhooks_and_delete_collection_and_fail_closed_500() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        let (wh_addr, wh_stop) = spawn_mock_deny_webhook_server().await;
        let wh_url = format!("http://{wh_addr}/always-deny");

        // Create 10 validating webhook configurations with a shared label (matches e2e listing validating webhooks).
        for i in 0..10 {
            let cfg = json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingWebhookConfiguration",
                "metadata": {
                    "name": format!("list-val-wh-{i}"),
                    "labels": { "e2e-list-test-uuid": "uuid-42" }
                },
                "webhooks": [{
                    "name": "deny-cm.k8s.io",
                    "admissionReviewVersions": ["v1"],
                    "sideEffects": "None",
                    "failurePolicy": "Fail",
                    "clientConfig": { "url": wh_url },
                    "rules": [{
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["configmaps"]
                    }],
                    "objectSelector": {
                        "matchLabels": { "deny-me": "true" }
                    }
                }]
            });
            let (st, b) = http_req(
                addr,
                "POST",
                "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
                Some(&cfg.to_string()),
            )
            .await;
            assert_eq!(st, 201, "{b}");
        }

        // Listing with labelSelector must return all 10.
        let (st_l, b_l) = http_req(
            addr,
            "GET",
            "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations?labelSelector=e2e-list-test-uuid%3Duuid-42",
            None,
        )
        .await;
        assert_eq!(st_l, 200, "{b_l}");
        let list_v: Value = serde_json::from_str(&b_l).unwrap();
        assert_eq!(list_v["items"].as_array().unwrap().len(), 10);

        // Creating a matching ConfigMap must be denied (403).
        let bad_cm = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "blocked-cm", "labels": { "deny-me": "true" } }
        });
        let (st_deny, b_deny) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(&bad_cm.to_string()),
        )
        .await;
        assert_eq!(st_deny, 403, "{b_deny}");
        assert!(b_deny.contains("denied"), "{b_deny}");

        // DeleteCollection with labelSelector must remove all 10 from both store and AdmissionRegistry.
        let (st_dc, b_dc) = http_req(
            addr,
            "DELETE",
            "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations?labelSelector=e2e-list-test-uuid%3Duuid-42",
            None,
        )
        .await;
        assert_eq!(st_dc, 200, "{b_dc}");

        // Now creating the ConfigMap must succeed.
        let (st_ok, b_ok) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(&bad_cm.to_string()),
        )
        .await;
        assert_eq!(st_ok, 201, "{b_ok}");

        // Fail-closed unreachable webhook must return 500 InternalError (not 403 Forbidden).
        let fc = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "fail-closed-wh" },
            "webhooks": [{
                "name": "fail-closed.k8s.io",
                "admissionReviewVersions": ["v1"],
                "sideEffects": "None",
                "failurePolicy": "Fail",
                "clientConfig": { "url": "http://127.0.0.1:1/unreachable" },
                "rules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["configmaps"]
                }],
                "objectSelector": {
                    "matchLabels": { "trigger-fail-closed": "true" }
                }
            }]
        });
        let (st_fc_cfg, b_fc_cfg) = http_req(
            addr,
            "POST",
            "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
            Some(&fc.to_string()),
        )
        .await;
        assert_eq!(st_fc_cfg, 201, "{b_fc_cfg}");

        let fc_cm = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": "fc-cm", "labels": { "trigger-fail-closed": "true" } }
        });
        let (st_fc, b_fc) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            Some(&fc_cm.to_string()),
        )
        .await;
        assert_eq!(
            st_fc, 500,
            "fail-closed webhook must return 500 InternalError: {b_fc}"
        );
        let fc_err: Value = serde_json::from_str(&b_fc).unwrap();
        assert_eq!(fc_err["reason"], "InternalError");

        // DELETE admission + pods/attach CONNECT admission + cluster-scoped CRD namespaceSelector.
        let del_attach_wh = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "del-attach-crd-wh" },
            "webhooks": [{
                "name": "deny-del-attach-crd.k8s.io",
                "admissionReviewVersions": ["v1"],
                "sideEffects": "None",
                "failurePolicy": "Fail",
                "clientConfig": { "url": wh_url },
                "namespaceSelector": { "matchLabels": { "nonexistent-ns-label": "true" } },
                "rules": [
                    {
                        "apiGroups": ["apiextensions.k8s.io"],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["customresourcedefinitions"]
                    }
                ]
            }, {
                "name": "deny-del-and-attach.k8s.io",
                "admissionReviewVersions": ["v1"],
                "sideEffects": "None",
                "failurePolicy": "Fail",
                "clientConfig": { "url": wh_url },
                "rules": [
                    {
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["DELETE"],
                        "resources": ["configmaps"]
                    },
                    {
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CONNECT"],
                        "resources": ["pods/attach"]
                    }
                ]
            }]
        });
        let (st_da, b_da) = http_req(
            addr,
            "POST",
            "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
            Some(&del_attach_wh.to_string()),
        )
        .await;
        assert_eq!(st_da, 201, "{b_da}");

        // DELETE on configmap must be denied by webhook.
        let (st_del, b_del) = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/configmaps/blocked-cm",
            None,
        )
        .await;
        assert_eq!(st_del, 403, "DELETE must be admitted by webhook: {b_del}");

        // CONNECT on pods/attach must be denied by webhook.
        let (st_att, b_att) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods/demo-pod/attach?container=c",
            None,
        )
        .await;
        assert_eq!(
            st_att, 403,
            "pods/attach must be admitted by webhook: {b_att}"
        );

        // Cluster-scoped CRD creation must NOT be excluded by namespaceSelector.
        let denied_crd = json!({
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": { "name": "blocked.deny.example.com" },
            "spec": {
                "group": "deny.example.com",
                "scope": "Namespaced",
                "names": { "plural": "blocked", "kind": "Blocked" },
                "versions": [{ "name": "v1", "served": true, "storage": true }]
            }
        });
        let (st_crd, b_crd) = http_req(
            addr,
            "POST",
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            Some(&denied_crd.to_string()),
        )
        .await;
        assert_eq!(
            st_crd, 403,
            "cluster-scoped CRD must be admitted despite namespaceSelector: {b_crd}"
        );

        let _ = wh_stop.send(());
        let _ = tx.send(());
        let _ = srv.await;
    }
    #[tokio::test]
    async fn expired_continue_token_returns_410_with_resume_token_from_last_key() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });
        for i in 0..5 {
            let name = format!("item-{i:02}");
            let body = serde_json::json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": name, "namespace": "default" },                "data": { "k": i.to_string() }
            })
            .to_string();
            let (code, _) = http_req(
                addr,
                "POST",
                "/api/v1/namespaces/default/configmaps",
                Some(&body),
            )
            .await;
            assert_eq!(code, 201);
        }

        // First page: limit=2 -> item-00, item-01
        let (code1, body1) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/configmaps?limit=2",
            None,
        )
        .await;
        assert_eq!(code1, 200);
        let j1: Value = serde_json::from_str(&body1).unwrap();
        assert_eq!(j1["items"].as_array().unwrap().len(), 2);
        let cont1 = j1["metadata"]["continue"].as_str().unwrap();

        // Simulate compaction by crafting an expired token with the same last_key.
        let decoded = decode_continue_token_full(cont1).unwrap();
        assert_eq!(decoded.last_key.as_deref(), Some("default/item-01"));
        let expired_tok =
            encode_continue_token_with_key(decoded.rv, decoded.offset, decoded.last_key.clone(), 1);

        // Delete an earlier item (item-00) while waiting for compaction.
        let (del_code, _) = http_req(
            addr,
            "DELETE",
            "/api/v1/namespaces/default/configmaps/item-00",
            None,
        )
        .await;
        assert_eq!(del_code, 200);

        // Expired continue token must return 410 Expired with metadata.continue set.
        let (exp_code, exp_body) = http_req(
            addr,
            "GET",
            &format!("/api/v1/namespaces/default/configmaps?limit=2&continue={expired_tok}"),
            None,
        )
        .await;
        assert_eq!(exp_code, 410);
        let j_exp: Value = serde_json::from_str(&exp_body).unwrap();
        assert_eq!(j_exp["reason"], "Expired");
        let resume_tok = j_exp["metadata"]["continue"].as_str().unwrap();
        assert!(!resume_tok.is_empty());

        // Resuming with the inconsistent continue token must yield item-02, item-03.
        let (code2, body2) = http_req(
            addr,
            "GET",
            &format!("/api/v1/namespaces/default/configmaps?limit=2&continue={resume_tok}"),
            None,
        )
        .await;
        assert_eq!(code2, 200);
        let j2: Value = serde_json::from_str(&body2).unwrap();
        let names2: Vec<&str> = j2["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["metadata"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names2, vec!["item-02", "item-03"]);
        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn proxy_subresource_get_without_trailing_slash_returns_301() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let (code, _) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/demo/proxy?method=GET",
            None,
        )
        .await;
        assert_eq!(code, 301);

        let (svc_code, _) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/services/demo/proxy",
            None,
        )
        .await;
        assert_eq!(svc_code, 301);

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn pod_create_defaults_termination_grace_and_empty_put_preserves_generation_one() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let create_body = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "gen-check", "namespace": "default" },
            "spec": {
                "containers": [{ "name": "app", "image": "busybox:1.36" }]
            }
        })
        .to_string();
        let (code, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&create_body),
        )
        .await;
        assert_eq!(code, 201);
        let mut pod: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(pod["metadata"]["generation"], 1);
        assert_eq!(pod["spec"]["terminationGracePeriodSeconds"], 30);

        // Simulate a client PUT that omits deprecated spec.serviceAccount.
        if let Some(spec) = pod.get_mut("spec").and_then(Value::as_object_mut) {
            spec.remove("serviceAccount");
        }
        let put_body = pod.to_string();
        let (put_code, put_resp) = http_req(
            addr,
            "PUT",
            "/api/v1/namespaces/default/pods/gen-check",
            Some(&put_body),
        )
        .await;
        assert_eq!(put_code, 200);
        let updated: Value = serde_json::from_str(&put_resp).unwrap();
        assert_eq!(
            updated["metadata"]["generation"], 1,
            "empty Pod PUT must keep generation at 1"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn namespace_finalize_subresource_manages_spec_finalizers_and_deletion() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let (code, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces",
            Some(r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"fin-ns"}}"#),
        )
        .await;
        assert_eq!(code, 201, "create ns: {body}");

        let (code, body) = http_req(
            addr,
            "PUT",
            "/api/v1/namespaces/fin-ns/finalize",
            Some(r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"fin-ns"},"spec":{"finalizers":["kubernetes","e2e.example.com/fakeFinalizer"]}}"#),
        )
        .await;
        assert_eq!(code, 200, "add spec finalizer: {body}");
        let ns: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            ns["spec"]["finalizers"],
            json!(["kubernetes", "e2e.example.com/fakeFinalizer"])
        );

        let (code, body) = http_req(addr, "DELETE", "/api/v1/namespaces/fin-ns", None).await;
        assert_eq!(code, 200, "delete ns with spec finalizer: {body}");
        let ns: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(ns["status"]["phase"], "Terminating");
        assert!(ns["metadata"]["deletionTimestamp"].is_string());
        assert_eq!(
            ns["spec"]["finalizers"],
            json!(["e2e.example.com/fakeFinalizer"])
        );

        let (code, _) = http_req(addr, "GET", "/api/v1/namespaces/fin-ns", None).await;
        assert_eq!(
            code, 200,
            "terminating ns must remain while spec finalizer exists"
        );

        let (code, body) = http_req(
            addr,
            "PUT",
            "/api/v1/namespaces/fin-ns/finalize",
            Some(r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"fin-ns"},"spec":{"finalizers":[]}}"#),
        )
        .await;
        assert_eq!(code, 200, "clear spec finalizer: {body}");

        let (code, _) = http_req(addr, "GET", "/api/v1/namespaces/fin-ns", None).await;
        assert_eq!(code, 404, "ns must be removed once spec finalizers clear");

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn aggregated_discovery_includes_apiservice_backend_resources() {
        use base64::Engine as _;
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let bundle = tachyk_security::generate_cluster_tls_bundle(&[]).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(bundle.server_config);
        let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = backend.local_addr().unwrap().port();
        let backend_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = backend.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut request = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => request.extend_from_slice(&buf[..n]),
                        }
                    }
                    let text = String::from_utf8_lossy(&request);
                    assert!(text.starts_with("GET /apis/wardle.example.com/v1alpha1 HTTP/1.1"));
                    assert!(text.contains("Accept: application/json"));
                    let body = json!({
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "wardle.example.com/v1alpha1",
                        "resources": [
                            {"name":"flunders","singularName":"flunder","namespaced":true,
                             "kind":"Flunder","verbs":["get","list","create"],"shortNames":["fl"]},
                            {"name":"flunders/status","namespaced":true,
                             "kind":"Flunder","verbs":["get","update"]}
                        ]
                    })
                    .to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls.write_all(response.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let server_store = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, server_store, async {
                let _ = rx.await;
            })
            .await;
        });
        http_req(addr, "GET", "/version", None).await;
        let ca = base64::engine::general_purpose::STANDARD.encode(bundle.ca_cert_pem.as_bytes());
        let put = |key: &str, value: Value| {
            store
                .put(key.as_bytes().to_vec(), serde_json::to_vec(&value).unwrap())
                .unwrap();
        };
        put(
            "k8s/v1/services/default/kubernetes",
            json!({
                "apiVersion":"v1","kind":"Service",
                "metadata":{"name":"kubernetes","namespace":"default"},
                "spec":{"ports":[{"port":443,"targetPort":backend_port}]}
            }),
        );
        put(
            "k8s/v1/endpoints/default/kubernetes",
            json!({
                "apiVersion":"v1","kind":"Endpoints",
                "metadata":{"name":"kubernetes","namespace":"default"},
                "subsets":[{"addresses":[{"ip":"127.0.0.1"}],"ports":[{"port":backend_port}]}]
            }),
        );
        put(
            "k8s/apiregistration.k8s.io/v1/apiservices/_cluster/v1alpha1.wardle.example.com",
            json!({
                "apiVersion":"apiregistration.k8s.io/v1","kind":"APIService",
                "metadata":{"name":"v1alpha1.wardle.example.com"},
                "spec":{
                    "group":"wardle.example.com","version":"v1alpha1","versionPriority":15,
                    "service":{"namespace":"default","name":"kubernetes","port":443},
                    "caBundle":ca
                }
            }),
        );
        put(
            "k8s/apiregistration.k8s.io/v1/apiservices/_cluster/v1.unavailable.example.com",
            json!({
                "apiVersion":"apiregistration.k8s.io/v1","kind":"APIService",
                "metadata":{"name":"v1.unavailable.example.com"},
                "spec":{
                    "group":"unavailable.example.com","version":"v1",
                    "service":{"namespace":"default","name":"missing","port":443}
                }
            }),
        );

        for version in ["v2", "v2beta1"] {
            let accept = format!(
                "application/json;g=apidiscovery.k8s.io;v={version};as=APIGroupDiscoveryList"
            );
            let (code, body) =
                http_req_with_headers(addr, "GET", "/apis", &[("Accept", &accept)], None).await;
            assert_eq!(code, 200, "{body}");
            let doc: Value = serde_json::from_str(&body).unwrap();
            let items = doc["items"].as_array().unwrap();
            let group = items
                .iter()
                .find(|g| g["metadata"]["name"] == "wardle.example.com")
                .expect("aggregated APIService group must appear in discovery");
            let v = &group["versions"][0];
            assert_eq!(v["version"], "v1alpha1");
            assert_eq!(v["freshness"], "Current");
            let flunders = &v["resources"][0];
            assert_eq!(flunders["resource"], "flunders");
            assert_eq!(flunders["scope"], "Namespaced");
            assert_eq!(flunders["responseKind"]["kind"], "Flunder");
            assert_eq!(flunders["verbs"], json!(["get", "list", "create"]));
            assert_eq!(flunders["subresources"][0]["subresource"], "status");
            let unavailable = items
                .iter()
                .find(|g| g["metadata"]["name"] == "unavailable.example.com")
                .unwrap();
            assert_eq!(unavailable["versions"][0]["freshness"], "Stale");
            assert!(items.iter().any(|g| g["metadata"]["name"] == "apps"));
        }
        store
            .delete(
                b"k8s/apiregistration.k8s.io/v1/apiservices/_cluster/v1alpha1.wardle.example.com",
            )
            .ok();
        let accept = "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList";
        let (_, body) =
            http_req_with_headers(addr, "GET", "/apis", &[("Accept", accept)], None).await;
        assert!(!body.contains("wardle.example.com"));

        let _ = tx.send(());
        let _ = srv.await;
        backend_task.abort();
    }

    #[tokio::test]
    async fn apiservice_advertises_discovery_sets_available_and_proxies_group() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let (code, body) = http_req(
            addr,
            "POST",
            "/apis/apiregistration.k8s.io/v1/apiservices",
            Some(r#"{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIService","metadata":{"name":"v1alpha1.wardle.example.com"},"spec":{"group":"wardle.example.com","version":"v1alpha1","groupPriorityMinimum":1000,"versionPriority":15,"service":{"namespace":"default","name":"sample-api","port":443}}}"#),
        )
        .await;
        assert_eq!(code, 201, "create apiservice: {body}");
        let created: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(created["status"]["conditions"][0]["type"], "Available");
        assert_eq!(created["status"]["conditions"][0]["status"], "True");

        let (code, apis_body) = http_req(addr, "GET", "/apis", None).await;
        assert_eq!(code, 200);
        assert!(
            apis_body.contains("wardle.example.com"),
            "missing group in /apis: {apis_body}"
        );

        let (code, grp_body) = http_req(addr, "GET", "/apis/wardle.example.com", None).await;
        assert_eq!(code, 200, "GET /apis/wardle.example.com: {grp_body}");

        // Without endpoints yet, aggregated group requests return 503 ServiceUnavailable.
        let (code, proxy_body) = http_req(
            addr,
            "GET",
            "/apis/wardle.example.com/v1alpha1/namespaces/default/flunders",
            None,
        )
        .await;
        assert_eq!(
            code, 503,
            "expected 503 without backing endpoints: {proxy_body}"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn priority_class_rejects_immutable_value_and_preemption_policy_changes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).expect("store"));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let pc = r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"imm-pc"},"value":1000,"preemptionPolicy":"PreemptLowerPriority","description":"initial"}"#;
        let (st, body) = http_req(
            addr,
            "POST",
            "/apis/scheduling.k8s.io/v1/priorityclasses",
            Some(pc),
        )
        .await;
        assert_eq!(st, 201, "create PriorityClass: {body}");

        let (st, body) = http_req_with_headers(
            addr,
            "PATCH",
            "/apis/scheduling.k8s.io/v1/priorityclasses/imm-pc",
            &[("Content-Type", "application/merge-patch+json")],
            Some(r#"{"value":2000}"#),
        )
        .await;
        assert_eq!(st, 422, "patch immutable value must fail: {body}");

        let pc_bad = r#"{"apiVersion":"scheduling.k8s.io/v1","kind":"PriorityClass","metadata":{"name":"imm-pc"},"value":2000,"preemptionPolicy":"PreemptLowerPriority","description":"initial"}"#;
        let (st, body) = http_req(
            addr,
            "PUT",
            "/apis/scheduling.k8s.io/v1/priorityclasses/imm-pc",
            Some(pc_bad),
        )
        .await;
        assert_eq!(st, 422, "put immutable value must fail: {body}");

        let (st, body) = http_req_with_headers(
            addr,
            "PATCH",
            "/apis/scheduling.k8s.io/v1/priorityclasses/imm-pc",
            &[("Content-Type", "application/merge-patch+json")],
            Some(r#"{"description":"updated"}"#),
        )
        .await;
        assert_eq!(st, 200, "patch mutable description must succeed: {body}");
        assert!(body.contains(r#""description":"updated""#));

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn flowschema_crud_status_delete_and_delete_collection_lifecycle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).expect("store"));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let tmpl = r#"{"apiVersion":"flowcontrol.apiserver.k8s.io/v1","kind":"FlowSchema","metadata":{"generateName":"e2e-fs-","labels":{"e2e-fs":"lbl1"}},"spec":{"matchingPrecedence":10000,"priorityLevelConfiguration":{"name":"global-default"}}}"#;
        let mut names = Vec::new();
        for _ in 0..3 {
            let (st, body) = http_req(
                addr,
                "POST",
                "/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas",
                Some(tmpl),
            )
            .await;
            assert_eq!(st, 201, "create FlowSchema: {body}");
            let v: Value = serde_json::from_str(&body).expect("json");
            names.push(v["metadata"]["name"].as_str().expect("name").to_string());
        }
        let target = &names[2];

        // Patch /status and PUT /status
        let (st, body) = http_req_with_headers(
            addr,
            "PATCH",
            &format!("/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas/{target}/status"),
            &[("Content-Type", "application/merge-patch+json")],
            Some(r#"{"status":{"conditions":[{"type":"PatchStatusFailed","status":"False","reason":"e2e"}]}}"#),
        )
        .await;
        assert_eq!(st, 200, "patch flowschema status: {body}");

        let (st, body) = http_req(
            addr,
            "DELETE",
            &format!("/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas/{target}"),
            None,
        )
        .await;
        assert_eq!(st, 200, "delete flowschema: {body}");

        let (st, body) = http_req(
            addr,
            "GET",
            &format!("/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas/{target}"),
            None,
        )
        .await;
        assert_eq!(st, 404, "deleted flowschema must return 404: {body}");

        let (st, body) = http_req(
            addr,
            "DELETE",
            "/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas?labelSelector=e2e-fs%3Dlbl1",
            None,
        )
        .await;
        assert_eq!(st, 200, "deleteCollection flowschemas: {body}");

        let (st, body) = http_req(
            addr,
            "GET",
            "/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas?labelSelector=e2e-fs%3Dlbl1",
            None,
        )
        .await;
        assert_eq!(st, 200, "list after deleteCollection: {body}");
        let list: Value = serde_json::from_str(&body).expect("list json");
        assert!(list["items"].as_array().expect("items").is_empty());

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn namespace_status_patch_and_put_preserve_conditions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).expect("store"));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store, async {
                let _ = rx.await;
            })
            .await;
        });

        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces",
            Some(r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"ns-cond-e2e"}}"#),
        )
        .await;
        assert_eq!(st, 201, "create ns: {body}");

        let (st, body) = http_req_with_headers(
            addr,
            "PATCH",
            "/api/v1/namespaces/ns-cond-e2e/status",
            &[("Content-Type", "application/merge-patch+json")],
            Some(r#"{"status":{"conditions":[{"type":"StatusPatch","status":"True","reason":"E2E","message":"Patched"}]}}"#),
        )
        .await;
        assert_eq!(st, 200, "patch ns status: {body}");
        let patched: Value = serde_json::from_str(&body).expect("patched json");
        assert_eq!(patched["status"]["conditions"][0]["type"], "StatusPatch");

        let (st, body) = http_req(
            addr,
            "PUT",
            "/api/v1/namespaces/ns-cond-e2e/status",
            Some(r#"{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"ns-cond-e2e"},"status":{"phase":"Active","conditions":[{"type":"StatusPatch","status":"True","reason":"E2E","message":"Patched"},{"type":"StatusUpdate","status":"True","reason":"E2E","message":"Updated"}]}}"#),
        )
        .await;
        assert_eq!(st, 200, "put ns status: {body}");
        let updated: Value = serde_json::from_str(&body).expect("updated json");
        let conds = updated["status"]["conditions"]
            .as_array()
            .expect("conditions");
        assert_eq!(conds.len(), 2);
        assert_eq!(conds[1]["type"], "StatusUpdate");

        let _ = tx.send(());
        let _ = srv.await;
    }
    #[tokio::test]
    async fn protobuf_pod_with_restricted_security_context_passes_psa() {
        fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
            loop {
                let mut b = (v & 0x7f) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if v == 0 {
                    break;
                }
            }
        }
        fn pb_tag(out: &mut Vec<u8>, field: u32, wt: u8) {
            pb_varint(out, ((field as u64) << 3) | (wt as u64));
        }
        fn pb_bytes(out: &mut Vec<u8>, field: u32, data: &[u8]) {
            pb_tag(out, field, 2);
            pb_varint(out, data.len() as u64);
            out.extend_from_slice(data);
        }
        fn pb_u64(out: &mut Vec<u8>, field: u32, val: u64) {
            pb_tag(out, field, 0);
            pb_varint(out, val);
        }

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        // Create a namespace with pod-security.kubernetes.io/enforce=restricted.
        let ns_body = serde_json::to_string(&json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": "psa-pb-restricted",
                "labels": {
                    "pod-security.kubernetes.io/enforce": "restricted"
                }
            }
        }))
        .unwrap();
        let (st, _) = http_req(addr, "POST", "/api/v1/namespaces", Some(&ns_body)).await;
        assert_eq!(st, 201);

        // Encode a restricted-compliant Pod in Kubernetes protobuf wire format.
        let mut caps = Vec::new();
        pb_bytes(&mut caps, 2, b"ALL"); // drop: ["ALL"]
        let mut seccomp = Vec::new();
        pb_bytes(&mut seccomp, 1, b"RuntimeDefault");
        let mut csc = Vec::new();
        pb_bytes(&mut csc, 1, &caps);
        pb_u64(&mut csc, 5, 1); // runAsNonRoot = true
        pb_u64(&mut csc, 7, 0); // allowPrivilegeEscalation = false
        pb_bytes(&mut csc, 11, &seccomp);

        let mut container = Vec::new();
        pb_bytes(&mut container, 1, b"pause");
        pb_bytes(&mut container, 2, b"registry.k8s.io/pause:3.10");
        pb_bytes(&mut container, 15, &csc);

        let mut psc = Vec::new();
        pb_u64(&mut psc, 3, 1); // runAsNonRoot = true
        pb_bytes(&mut psc, 10, &seccomp);

        let mut spec = Vec::new();
        pb_bytes(&mut spec, 2, &container);
        pb_bytes(&mut spec, 14, &psc);

        let mut meta = Vec::new();
        pb_bytes(&mut meta, 1, b"pod-pb-restricted");
        pb_bytes(&mut meta, 3, b"psa-pb-restricted");

        let mut pod_raw = Vec::new();
        pb_bytes(&mut pod_raw, 1, &meta);
        pb_bytes(&mut pod_raw, 2, &spec);

        let mut tm = Vec::new();
        pb_bytes(&mut tm, 1, b"v1");
        pb_bytes(&mut tm, 2, b"Pod");

        let mut wire = b"k8s\0".to_vec();
        pb_bytes(&mut wire, 1, &tm);
        pb_bytes(&mut wire, 2, &pod_raw);

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req_head = format!(
            "POST /api/v1/namespaces/psa-pb-restricted/pods HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/vnd.kubernetes.protobuf\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            wire.len()
        );
        stream.write_all(req_head.as_bytes()).await.unwrap();
        stream.write_all(&wire).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        let status_line = resp_str.lines().next().unwrap_or("");
        assert!(
            status_line.contains("201"),
            "protobuf Pod with capabilities.drop=[ALL] must pass restricted PSA: {resp_str}"
        );
        let body_str = resp_str.split("\r\n\r\n").nth(1).unwrap_or("");
        let created: Value = serde_json::from_str(body_str).unwrap();
        assert_eq!(
            created["spec"]["containers"][0]["securityContext"]["capabilities"]["drop"],
            json!(["ALL"])
        );
        assert_eq!(
            created["spec"]["containers"][0]["securityContext"]["seccompProfile"]["type"],
            "RuntimeDefault"
        );
        assert_eq!(
            created["spec"]["securityContext"]["seccompProfile"]["type"],
            "RuntimeDefault"
        );

        let _ = shutdown.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn patch_node_status_json_patch_syncs_extended_resources_and_schedules_pending_pod() {
        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, rx) = oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        let patch_json = |path: String, payload: String| async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "PATCH {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json-patch+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            let (head, b) = resp.split_once("\r\n\r\n").unwrap();
            let code: u16 = head
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            (code, b.to_string())
        };

        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {
                "name": "node-ext-1",
                "labels": { "kubernetes.io/hostname": "node-ext-1" },
                "annotations": { "tachyk.io/heartbeat-ms": now_ms.to_string() }
            },
            "status": {
                "capacity": { "cpu": "4", "memory": "8Gi", "pods": "110" },
                "allocatable": { "cpu": "4", "memory": "8Gi", "pods": "110" },
                "conditions": [{ "type": "Ready", "status": "True" }]
            }
        });
        let (code, _) = http_req(addr, "POST", "/api/v1/nodes", Some(&node.to_string())).await;
        assert_eq!(code, 201);

        // Create a Pod requesting example.com/fakecpu before the node advertises it -> stays Pending.
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "rs-pod1-ext", "namespace": "default" },
            "spec": {
                "nodeSelector": { "kubernetes.io/hostname": "node-ext-1" },
                "containers": [{
                    "name": "pause",
                    "image": "registry.k8s.io/pause:3.10",
                    "resources": {
                        "requests": { "example.com/fakecpu": "200" },
                        "limits": { "example.com/fakecpu": "200" }
                    }
                }]
            }
        });
        let (code, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&pod.to_string()),
        )
        .await;
        assert_eq!(code, 201);
        let created_pod: Value = serde_json::from_str(&body).unwrap();
        assert!(created_pod["spec"]["nodeName"].is_null());

        // PATCH /api/v1/nodes/node-ext-1/status with JSON Patch adding example.com/fakecpu to capacity.
        let add_patch = serde_json::to_string(&json!([
            { "op": "add", "path": "/status/capacity/example.com~1fakecpu", "value": "1000" }
        ]))
        .unwrap();
        let (code, body) =
            patch_json("/api/v1/nodes/node-ext-1/status".to_string(), add_patch).await;
        assert_eq!(code, 200, "node status PATCH failed: {body}");
        let patched_node: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            patched_node["status"]["capacity"]["example.com/fakecpu"],
            "1000"
        );
        assert_eq!(
            patched_node["status"]["allocatable"]["example.com/fakecpu"],
            "1000"
        );

        // Pending pod must now be scheduled onto node-ext-1.
        let (code, body) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/rs-pod1-ext",
            None,
        )
        .await;
        assert_eq!(code, 200);
        let sched_pod: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(sched_pod["spec"]["nodeName"], "node-ext-1");

        // Removing the extended resource from capacity must also remove it from allocatable.
        let rm_patch = serde_json::to_string(&json!([
            { "op": "remove", "path": "/status/capacity/example.com~1fakecpu" }
        ]))
        .unwrap();
        let (code, body) =
            patch_json("/api/v1/nodes/node-ext-1/status".to_string(), rm_patch).await;
        assert_eq!(code, 200);
        let cleaned_node: Value = serde_json::from_str(&body).unwrap();
        assert!(cleaned_node["status"]["capacity"]["example.com/fakecpu"].is_null());
        assert!(cleaned_node["status"]["allocatable"]["example.com/fakecpu"].is_null());

        let _ = shutdown.send(());
        let _ = srv.await;
    }
    #[tokio::test]
    async fn conformance_statefulset_recreates_prebound_hostport_conflict_pod() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        store
            .put(b"nodes/hp-node-1".to_vec(), b"native-node".to_vec())
            .unwrap();
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "hp-node-1" },
            "status": {
                "conditions": [{ "type": "Ready", "status": "True" }],
                "allocatable": { "cpu": "4", "memory": "4Gi", "pods": "20" },
                "addresses": [{ "type": "InternalIP", "address": "10.0.0.11" }]
            }
        });
        let (st, body) = http_req(addr, "POST", "/api/v1/nodes", Some(&node.to_string())).await;
        assert_eq!(st, 201, "{body}");

        let blocker = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "test-pod" },
            "spec": {
                "nodeName": "hp-node-1",
                "containers": [{
                    "name": "c",
                    "image": "busybox:1.36",
                    "ports": [{ "containerPort": 21017, "hostPort": 21017, "protocol": "TCP" }]
                }]
            }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&blocker.to_string()),
        )
        .await;
        assert_eq!(st, 201, "{body}");
        let (st, body) = http_req(
            addr,
            "PATCH",
            "/api/v1/namespaces/default/pods/test-pod/status",
            Some(r#"{"status":{"phase":"Running"}}"#),
        )
        .await;
        assert_eq!(st, 200, "{body}");

        let sts = json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": { "name": "ss" },
            "spec": {
                "serviceName": "test",
                "replicas": 1,
                "selector": { "matchLabels": { "app": "ss" } },
                "template": {
                    "metadata": { "labels": { "app": "ss" } },
                    "spec": {
                        "nodeName": "hp-node-1",
                        "containers": [{
                            "name": "webserver",
                            "image": "busybox:1.36",
                            "ports": [{ "containerPort": 21017, "hostPort": 21017, "protocol": "TCP" }]
                        }]
                    }
                }
            }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/apis/apps/v1/namespaces/default/statefulsets",
            Some(&sts.to_string()),
        )
        .await;
        assert_eq!(st, 201, "{body}");

        let (st, body) = http_req(addr, "GET", "/api/v1/namespaces/default/pods/ss-0", None).await;
        assert_eq!(st, 200, "{body}");
        let p0: Value = serde_json::from_str(&body).unwrap();
        let uid0 = p0["metadata"]["uid"].as_str().unwrap().to_string();
        assert_eq!(
            p0["status"]["phase"], "Failed",
            "pre-bound conflicting hostPort must fail: {p0}"
        );
        assert_eq!(p0["status"]["reason"], "HostPortConflict");

        // Blocker pod must remain Running.
        let (_, b_body) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/test-pod",
            None,
        )
        .await;
        let b_pod: Value = serde_json::from_str(&b_body).unwrap();
        assert_eq!(b_pod["status"]["phase"], "Running");

        // Background reconciler recreates ss-0 with a new UID within a few seconds.
        let mut recreated = false;
        for _ in 0..30 {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let (st, body) =
                http_req(addr, "GET", "/api/v1/namespaces/default/pods/ss-0", None).await;
            if st == 200 {
                let p: Value = serde_json::from_str(&body).unwrap();
                if p["metadata"]["uid"].as_str() != Some(uid0.as_str()) {
                    recreated = true;
                    break;
                }
            }
        }
        assert!(
            recreated,
            "expected ss-0 to be deleted and recreated with a new UID"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn conformance_job_eviction_recreates_distinct_names_and_sets_disruption_target() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        let job = json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": { "name": "evict-job" },
            "spec": {
                "completionMode": "Indexed",
                "completions": 3,
                "parallelism": 3,
                "backoffLimit": 2,
                "podFailurePolicy": {
                    "rules": [{
                        "action": "Ignore",
                        "onPodConditions": [{ "type": "DisruptionTarget", "status": "True" }]
                    }]
                },
                "template": {
                    "spec": {
                        "restartPolicy": "Never",
                        "containers": [{ "name": "c", "image": "busybox:1.36" }]
                    }
                }
            }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/apis/batch/v1/namespaces/default/jobs",
            Some(&job.to_string()),
        )
        .await;
        assert_eq!(st, 201, "{body}");

        let (_, list_body) = http_req(addr, "GET", "/api/v1/namespaces/default/pods", None).await;
        let pod_list: Value = serde_json::from_str(&list_body).unwrap();
        let orig_names: Vec<String> = pod_list["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["metadata"]["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            orig_names.len(),
            3,
            "expected 3 indexed job pods: {orig_names:?}"
        );

        for pname in &orig_names {
            let evict = json!({
                "apiVersion": "policy/v1",
                "kind": "Eviction",
                "metadata": { "name": pname, "namespace": "default" }
            });
            let (st, body) = http_req(
                addr,
                "POST",
                &format!("/api/v1/namespaces/default/pods/{pname}/eviction"),
                Some(&evict.to_string()),
            )
            .await;
            assert_eq!(st, 201, "{body}");
            let (get_st, get_body) = http_req(
                addr,
                "GET",
                &format!("/api/v1/namespaces/default/pods/{pname}"),
                None,
            )
            .await;
            assert_eq!(
                get_st, 404,
                "evicted job pod name {pname} must not be reused: {get_body}"
            );
        }

        // Finalized pod eviction must record DisruptionTarget condition.
        let fin_pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "fin-evict", "finalizers": ["example.com/hold"] },
            "spec": { "containers": [{ "name": "c", "image": "busybox:1.36" }] }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&fin_pod.to_string()),
        )
        .await;
        assert_eq!(st, 201, "{body}");
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods/fin-evict/eviction",
            Some(r#"{"apiVersion":"policy/v1","kind":"Eviction","metadata":{"name":"fin-evict"}}"#),
        )
        .await;
        assert_eq!(st, 201, "{body}");
        let (_, fp_body) = http_req(
            addr,
            "GET",
            "/api/v1/namespaces/default/pods/fin-evict",
            None,
        )
        .await;
        let fp: Value = serde_json::from_str(&fp_body).unwrap();
        assert!(fp["metadata"]["deletionTimestamp"].as_str().is_some());
        assert!(
            fp["status"]["conditions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["type"] == "DisruptionTarget"
                    && c["status"] == "True"
                    && c["reason"] == "EvictionByEvictionAPI"),
            "expected DisruptionTarget condition on evicted pod: {fp}"
        );

        let _ = tx.send(());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn conformance_scheduler_predicates_emit_events_and_endpointslice_recreates_on_delete() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let store_srv = Arc::clone(&store);
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener(listener, store_srv, async {
                let _ = rx.await;
            })
            .await;
        });

        // 1. SchedulerPredicates events: Scheduled + FailedScheduling (CPU & NodeSelector).
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "pred-node-1" },
            "status": {
                "conditions": [{ "type": "Ready", "status": "True" }],
                "allocatable": { "cpu": "4000m", "memory": "4Gi", "pods": "20" },
                "addresses": [{ "type": "InternalIP", "address": "10.0.0.21" }]
            }
        });
        let (st, body) = http_req(addr, "POST", "/api/v1/nodes", Some(&node.to_string())).await;
        assert_eq!(st, 201, "{body}");

        let filler = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "filler-pod", "labels": { "app": "web" } },
            "spec": {
                "containers": [{
                    "name": "c",
                    "image": "busybox:1.36",
                    "ports": [{ "name": "http", "containerPort": 8080, "protocol": "TCP" }],
                    "resources": { "requests": { "cpu": "2800m" }, "limits": { "cpu": "2800m" } }
                }]
            }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&filler.to_string()),
        )
        .await;
        assert_eq!(st, 201, "{body}");

        let additional = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "additional-pod" },
            "spec": {
                "containers": [{
                    "name": "c",
                    "image": "busybox:1.36",
                    "resources": { "requests": { "cpu": "2000m" }, "limits": { "cpu": "2000m" } }
                }]
            }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&additional.to_string()),
        )
        .await;
        assert_eq!(st, 201, "{body}");

        let restricted = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "restricted-pod" },
            "spec": {
                "nodeSelector": { "label": "nonempty" },
                "containers": [{ "name": "c", "image": "busybox:1.36" }]
            }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/pods",
            Some(&restricted.to_string()),
        )
        .await;
        assert_eq!(st, 201, "{body}");

        let (st, ev_body) = http_req(addr, "GET", "/api/v1/namespaces/default/events", None).await;
        assert_eq!(st, 200, "{ev_body}");
        let events: Value = serde_json::from_str(&ev_body).unwrap();
        let items = events["items"].as_array().unwrap();
        assert!(
            items.iter().any(|e| {
                e["metadata"]["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("filler-pod"))
                    && e["type"] == "Normal"
                    && e["reason"] == "Scheduled"
                    && e["message"].as_str().is_some_and(|m| {
                        m.contains("Successfully assigned default/filler-pod to pred-node-1")
                    })
            }),
            "expected Scheduled event for filler-pod: {ev_body}"
        );
        assert!(
            items.iter().any(|e| {
                e["metadata"]["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("additional-pod"))
                    && e["type"] == "Warning"
                    && e["reason"] == "FailedScheduling"
            }),
            "expected FailedScheduling event for additional-pod: {ev_body}"
        );
        assert!(
            items.iter().any(|e| {
                e["metadata"]["name"]
                    .as_str()
                    .is_some_and(|n| n.starts_with("restricted-pod"))
                    && e["type"] == "Warning"
                    && e["reason"] == "FailedScheduling"
            }),
            "expected FailedScheduling event for restricted-pod: {ev_body}"
        );

        // 2. EndpointSlice recreation after DELETE.
        let (st, body) = http_req(
            addr,
            "PATCH",
            "/api/v1/namespaces/default/pods/filler-pod/status",
            Some(r#"{"status":{"phase":"Running","podIP":"10.244.0.10","conditions":[{"type":"Ready","status":"True"}]}}"#),
        )
        .await;
        assert_eq!(st, 200, "{body}");

        let svc = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "example-named-port" },
            "spec": {
                "selector": { "app": "web" },
                "ports": [{ "name": "http", "port": 80, "targetPort": "http", "protocol": "TCP" }]
            }
        });
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/namespaces/default/services",
            Some(&svc.to_string()),
        )
        .await;
        assert_eq!(st, 201, "{body}");

        let (_, eps_body) = http_req(
            addr,
            "GET",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Dexample-named-port",
            None,
        )
        .await;
        let eps_list: Value = serde_json::from_str(&eps_body).unwrap();
        let slice_name = eps_list["items"][0]["metadata"]["name"]
            .as_str()
            .expect("expected initial EndpointSlice")
            .to_string();

        let (st, body) = http_req(
            addr,
            "DELETE",
            &format!("/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/{slice_name}"),
            None,
        )
        .await;
        assert_eq!(st, 200, "{body}");

        let (_, eps_after_body) = http_req(
            addr,
            "GET",
            "/apis/discovery.k8s.io/v1/namespaces/default/endpointslices?labelSelector=kubernetes.io%2Fservice-name%3Dexample-named-port",
            None,
        )
        .await;
        let eps_after: Value = serde_json::from_str(&eps_after_body).unwrap();
        assert!(
            !eps_after["items"].as_array().unwrap().is_empty(),
            "EndpointSlice must be recreated after deletion: {eps_after_body}"
        );
        assert_eq!(
            eps_after["items"][0]["endpoints"][0]["addresses"][0],
            "10.244.0.10"
        );
        assert_eq!(eps_after["items"][0]["ports"][0]["port"], 8080);

        let _ = tx.send(());
        let _ = srv.await;
    }

    async fn capture_admission_reviews() -> (
        SocketAddr,
        Arc<parking_lot::Mutex<Vec<Value>>>,
        tokio::sync::oneshot::Sender<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(parking_lot::Mutex::new(Vec::<Value>::new()));
        let seen_srv = Arc::clone(&seen);
        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    Ok((mut sock, _)) = listener.accept() => {
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 8192];
                        loop {
                            let n = sock.read(&mut tmp).await.unwrap_or(0);
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                                let len = head
                                    .lines()
                                    .find_map(|l| l.strip_prefix("content-length:"))
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                if buf.len() >= pos + 4 + len {
                                    break;
                                }
                            }
                        }
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                            && let Ok(v) = serde_json::from_slice::<Value>(&buf[pos + 4..])
                        {
                            seen_srv.lock().push(v);
                        }
                        let body = br#"{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","response":{"uid":"u","allowed":true}}"#;
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(http.as_bytes()).await;
                        let _ = sock.write_all(body).await;
                    }
                }
            }
        });
        (addr, seen, stop_tx)
    }

    #[tokio::test]
    async fn admission_webhook_receives_authenticated_caller_and_impersonation_requires_permission()
    {
        use tachyk_security::{PolicyRule, Role, RoleBinding};

        let tmp = TempDir::new().unwrap();
        let store = Arc::new(Store::open(tmp.path(), StoreConfig::default()).unwrap());
        let rbac = RbacEngine::with_default_roles();
        rbac.upsert_role(Role {
            name: "cm-writer".to_string(),
            rules: vec![PolicyRule {
                verbs: vec![Verb::Get, Verb::List, Verb::Put],
                resource_prefixes: vec![
                    "configmaps/".to_string(),
                    "validatingwebhookconfigurations/".to_string(),
                ],
                namespaces: vec!["*".to_string()],
            }],
        });
        rbac.bind(RoleBinding {
            subject: "alice".to_string(),
            role: "cm-writer".to_string(),
        });
        let mut tokens = HashMap::new();
        tokens.insert("tok-admin".to_string(), "admin".to_string());
        tokens.insert("tok-alice".to_string(), "alice".to_string());
        let cfg = HttpShimConfig {
            auth: Some(HttpAuthConfig {
                rbac,
                bearer_tokens: tokens,
                trust_remote_user: false,
                oidc: None,
            }),
            ..HttpShimConfig::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = serve_k8s_http_on_listener_with_config(listener, store, cfg, async {
                let _ = rx.await;
            })
            .await;
        });

        let (wh_addr, seen, wh_stop) = capture_admission_reviews().await;
        let wh = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "capture-caller" },
            "webhooks": [{
                "name": "capture.example.com",
                "admissionReviewVersions": ["v1"],
                "sideEffects": "None",
                "failurePolicy": "Fail",
                "clientConfig": { "url": format!("http://{wh_addr}/validate") },
                "rules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["configmaps"]
                }]
            }]
        });
        let (c, b) = http_req_with_headers(
            addr,
            "POST",
            "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
            &[("Authorization", "Bearer tok-admin")],
            Some(&wh.to_string()),
        )
        .await;
        assert_eq!(c, 201, "{b}");

        let cm = |name: &str| {
            json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": { "name": name }
            })
            .to_string()
        };

        // Authenticated caller is reported as-is.
        let (c, b) = http_req_with_headers(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            &[("Authorization", "Bearer tok-alice")],
            Some(&cm("by-alice")),
        )
        .await;
        assert_eq!(c, 201, "{b}");

        // Impersonation without credentials is rejected.
        let (c, _) = http_req_with_headers(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            &[("Impersonate-User", "admin")],
            Some(&cm("anon-impersonation")),
        )
        .await;
        assert_eq!(c, 401);

        // An authenticated caller without impersonate permission is rejected.
        let (c, _) = http_req_with_headers(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            &[
                ("Authorization", "Bearer tok-alice"),
                ("Impersonate-User", "admin"),
            ],
            Some(&cm("alice-impersonation")),
        )
        .await;
        assert_eq!(c, 403);

        // An administrator may impersonate; the webhook sees the impersonated identity.
        let (c, b) = http_req_with_headers(
            addr,
            "POST",
            "/api/v1/namespaces/default/configmaps",
            &[
                ("Authorization", "Bearer tok-admin"),
                ("Impersonate-User", "alice"),
                ("Impersonate-Uid", "alice-uid"),
            ],
            Some(&cm("admin-as-alice")),
        )
        .await;
        assert_eq!(c, 201, "{b}");

        let reviews = seen.lock().clone();
        let names: Vec<(String, String)> = reviews
            .iter()
            .map(|r| {
                (
                    r["request"]["name"].as_str().unwrap_or("").to_string(),
                    r["request"]["userInfo"]["username"]
                        .as_str()
                        .unwrap_or("")
                        .to_string(),
                )
            })
            .collect();
        assert!(
            names.contains(&("by-alice".to_string(), "alice".to_string())),
            "{names:?}"
        );
        assert!(
            names.contains(&("admin-as-alice".to_string(), "alice".to_string())),
            "{names:?}"
        );
        assert!(
            !names
                .iter()
                .any(|(n, _)| n == "anon-impersonation" || n == "alice-impersonation"),
            "{names:?}"
        );
        for r in &reviews {
            let ui = r["request"]["userInfo"].to_string();
            assert!(!ui.contains("system:admin"), "{ui}");
            assert!(!ui.contains("system:masters"), "{ui}");
        }
        let impersonated = reviews
            .iter()
            .find(|r| r["request"]["name"] == "admin-as-alice")
            .unwrap();
        assert_eq!(impersonated["request"]["userInfo"]["uid"], "alice-uid");

        let _ = wh_stop.send(());
        let _ = tx.send(());
        let _ = srv.await;
    }

    #[test]
    fn jwt_claims_supply_admission_uid_and_extra() {
        let claims = json!({
            "sub": "system:serviceaccount:prod:builder",
            "jti": "jti-1",
            "kubernetes.io": {
                "namespace": "prod",
                "serviceaccount": { "name": "builder", "uid": "sa-uid-9" },
                "pod": { "name": "web-0", "uid": "pod-uid-9" },
                "node": { "name": "node-a", "uid": "node-uid-9" }
            }
        });
        let (uid, extra) = jwt_user_uid_and_extra(&claims);
        assert_eq!(uid, "sa-uid-9");
        assert_eq!(
            extra["authentication.kubernetes.io/pod-name"],
            vec!["web-0".to_string()]
        );
        assert_eq!(
            extra["authentication.kubernetes.io/pod-uid"],
            vec!["pod-uid-9".to_string()]
        );
        assert_eq!(
            extra["authentication.kubernetes.io/node-name"],
            vec!["node-a".to_string()]
        );
        assert_eq!(
            extra["authentication.kubernetes.io/credential-id"],
            vec!["JTI=jti-1".to_string()]
        );
    }
}

#[cfg(test)]
mod impersonation_attribute_tests {
    use super::*;

    #[test]
    fn impersonated_uid_and_extra_require_separate_permissions() {
        let mut headers = hyper::HeaderMap::new();
        headers.insert("impersonate-user", "alice".parse().unwrap());
        assert_eq!(denied_impersonation_attribute(&headers, |_, _| false), None);

        headers.insert("impersonate-uid", "alice-uid".parse().unwrap());
        assert_eq!(
            denied_impersonation_attribute(&headers, |_, _| false).as_deref(),
            Some("uids")
        );
        assert_eq!(
            denied_impersonation_attribute(&headers, |resource, name| {
                resource == "uids" && name == "alice-uid"
            }),
            None
        );

        headers.insert("impersonate-extra-team", "builders".parse().unwrap());
        assert_eq!(
            denied_impersonation_attribute(&headers, |resource, _| resource == "uids").as_deref(),
            Some("userextras/team")
        );
        assert_eq!(
            denied_impersonation_attribute(&headers, |resource, name| {
                (resource == "uids" && name == "alice-uid")
                    || (resource == "userextras/team" && name == "builders")
            }),
            None
        );
    }
}
