//! Kubernetes `audit.k8s.io/v1` SIEM audit log streaming pipeline.
//!
//! Provides:
//! - Structured `audit.k8s.io/v1` `Event` and `EventList` types.
//! - Configurable `AuditPolicy` engine (`None`, `Metadata`, `Request`, `RequestResponse`)
//!   loadable from Kubernetes AuditPolicy YAML/JSON files.
//! - Automatic redaction of Kubernetes `Secret` payloads, `TokenRequest`/`TokenReview`
//!   tokens, `Authorization`/`Bearer` credentials, and sensitive query parameters.
//! - Non-blocking bounded async ring buffer and batch dispatcher with exponential backoff
//!   retries and drop counters so slow or unreachable SIEM sinks never block API requests.
//! - Three pure-Rust built-in SIEM sinks:
//!   1. Webhook (`audit.k8s.io/v1` `EventList` JSON POST with optional HMAC-SHA256 / Bearer auth)
//!   2. OpenTelemetry OTLP/HTTP JSON (`/v1/logs` `ExportLogsServiceRequest`)
//!   3. S3 JSONL (pure-Rust AWS SigV4 gzipped/plain partitioned `.jsonl.gz` uploads)

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{digest, hmac};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

const DEFAULT_CHANNEL_CAPACITY: usize = 8_192;
const DEFAULT_BATCH_SIZE: usize = 100;
const DEFAULT_FLUSH_INTERVAL_MS: u64 = 1_000;
const DEFAULT_MAX_RETRIES: u32 = 3;
const DEFAULT_RETRY_BASE_MS: u64 = 100;
const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 5;

static AUDIT_UID_SEQ: AtomicU64 = AtomicU64::new(1);
static S3_OBJECT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Kubernetes `audit.k8s.io/v1` audit verbosity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AuditLevel {
    None,
    Metadata,
    Request,
    RequestResponse,
}

impl AuditLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Metadata => "Metadata",
            Self::Request => "Request",
            Self::RequestResponse => "RequestResponse",
        }
    }
}

/// Authenticated user info recorded in an `audit.k8s.io/v1` Event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditUserInfo {
    pub username: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

/// Target Kubernetes object reference in an `audit.k8s.io/v1` Event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditObjectReference {
    pub resource: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_group: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subresource: Option<String>,
}

/// HTTP response status summary recorded in an `audit.k8s.io/v1` Event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditResponseStatus {
    pub code: u16,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Structured Kubernetes `audit.k8s.io/v1` `Event`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub kind: String,
    pub api_version: String,
    pub level: AuditLevel,
    #[serde(rename = "auditID")]
    pub audit_id: String,
    pub stage: String,
    #[serde(rename = "requestURI")]
    pub request_uri: String,
    pub verb: String,
    pub user: AuditUserInfo,
    #[serde(rename = "sourceIPs", default, skip_serializing_if = "Vec::is_empty")]
    pub source_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_ref: Option<AuditObjectReference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_status: Option<AuditResponseStatus>,
    pub request_received_timestamp: String,
    pub stage_timestamp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_object: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_object: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<BTreeMap<String, String>>,
}

/// Batched Kubernetes `audit.k8s.io/v1` `EventList`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEventList {
    pub kind: String,
    pub api_version: String,
    pub items: Vec<AuditEvent>,
}

impl AuditEventList {
    pub fn new(items: Vec<AuditEvent>) -> Self {
        Self {
            kind: "EventList".to_string(),
            api_version: "audit.k8s.io/v1".to_string(),
            items,
        }
    }
}

/// Group + resource matcher inside an `AuditPolicyRule`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupResources {
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub resources: Vec<String>,
    #[serde(default)]
    pub resource_names: Vec<String>,
}

/// Single rule inside a Kubernetes `audit.k8s.io/v1` `Policy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPolicyRule {
    pub level: AuditLevel,
    #[serde(default)]
    pub verbs: Vec<String>,
    #[serde(default)]
    pub resources: Vec<GroupResources>,
    #[serde(default)]
    pub namespaces: Vec<String>,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub user_groups: Vec<String>,
    #[serde(rename = "nonResourceURLs", default)]
    pub non_resource_urls: Vec<String>,
}

/// Kubernetes `audit.k8s.io/v1` `Policy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPolicy {
    #[serde(default = "default_policy_api_version")]
    pub api_version: String,
    #[serde(default = "default_policy_kind")]
    pub kind: String,
    #[serde(default)]
    pub omit_stages: Vec<String>,
    #[serde(default)]
    pub rules: Vec<AuditPolicyRule>,
}

fn default_policy_api_version() -> String {
    "audit.k8s.io/v1".to_string()
}

fn default_policy_kind() -> String {
    "Policy".to_string()
}

impl Default for AuditPolicy {
    fn default() -> Self {
        Self::default_policy()
    }
}

impl AuditPolicy {
    /// Balanced production default policy:
    /// - Omits high-volume health/metrics probes (`/healthz*`, `/livez*`, `/readyz*`, `/metrics`)
    /// - Logs `secrets`, `tokenreviews`, and `subjectaccessreviews` at `Metadata` only
    /// - Logs mutating verbs (`create`, `update`, `patch`, `delete`, `deletecollection`) at `Request`
    /// - Logs all other API calls at `Metadata`
    pub fn default_policy() -> Self {
        Self {
            api_version: default_policy_api_version(),
            kind: default_policy_kind(),
            omit_stages: vec!["RequestReceived".to_string()],
            rules: vec![
                AuditPolicyRule {
                    level: AuditLevel::None,
                    verbs: Vec::new(),
                    resources: Vec::new(),
                    namespaces: Vec::new(),
                    users: Vec::new(),
                    user_groups: Vec::new(),
                    non_resource_urls: vec![
                        "/healthz*".to_string(),
                        "/livez*".to_string(),
                        "/readyz*".to_string(),
                        "/metrics".to_string(),
                    ],
                },
                AuditPolicyRule {
                    level: AuditLevel::Metadata,
                    verbs: Vec::new(),
                    resources: vec![
                        GroupResources {
                            group: String::new(),
                            resources: vec!["secrets".to_string()],
                            resource_names: Vec::new(),
                        },
                        GroupResources {
                            group: "authentication.k8s.io".to_string(),
                            resources: vec!["tokenreviews".to_string()],
                            resource_names: Vec::new(),
                        },
                        GroupResources {
                            group: "authorization.k8s.io".to_string(),
                            resources: vec!["subjectaccessreviews".to_string()],
                            resource_names: Vec::new(),
                        },
                    ],
                    namespaces: Vec::new(),
                    users: Vec::new(),
                    user_groups: Vec::new(),
                    non_resource_urls: Vec::new(),
                },
                AuditPolicyRule {
                    level: AuditLevel::Request,
                    verbs: vec![
                        "create".to_string(),
                        "update".to_string(),
                        "patch".to_string(),
                        "delete".to_string(),
                        "deletecollection".to_string(),
                    ],
                    resources: Vec::new(),
                    namespaces: Vec::new(),
                    users: Vec::new(),
                    user_groups: Vec::new(),
                    non_resource_urls: Vec::new(),
                },
                AuditPolicyRule {
                    level: AuditLevel::Metadata,
                    verbs: Vec::new(),
                    resources: Vec::new(),
                    namespaces: Vec::new(),
                    users: Vec::new(),
                    user_groups: Vec::new(),
                    non_resource_urls: Vec::new(),
                },
            ],
        }
    }

    /// Parse an `AuditPolicy` from YAML or JSON text.
    pub fn parse_yaml_or_json(text: &str) -> Result<Self, String> {
        let policy: Self =
            serde_saphyr::from_str(text).map_err(|e| format!("invalid audit policy: {e}"))?;
        if !policy.kind.is_empty() && policy.kind != "Policy" {
            return Err(format!(
                "unexpected audit policy kind '{}', expected 'Policy'",
                policy.kind
            ));
        }
        Ok(policy)
    }

    /// Load an `AuditPolicy` from a YAML or JSON file on disk.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read audit policy file {}: {e}", path.display()))?;
        Self::parse_yaml_or_json(&text)
    }

    /// Evaluate the first matching rule for a request, returning `AuditLevel::None` if no rule matches.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate(
        &self,
        verb: &str,
        object_ref: Option<&AuditObjectReference>,
        username: &str,
        groups: &[String],
        path: &str,
    ) -> AuditLevel {
        for rule in &self.rules {
            if rule_matches(rule, verb, object_ref, username, groups, path) {
                return rule.level;
            }
        }
        AuditLevel::None
    }
}

fn rule_matches(
    rule: &AuditPolicyRule,
    verb: &str,
    object_ref: Option<&AuditObjectReference>,
    username: &str,
    groups: &[String],
    path: &str,
) -> bool {
    if !rule.verbs.is_empty() && !rule.verbs.iter().any(|v| v == "*" || v == verb) {
        return false;
    }
    if !rule.users.is_empty() && !rule.users.iter().any(|u| u == "*" || u == username) {
        return false;
    }
    if !rule.user_groups.is_empty()
        && !rule
            .user_groups
            .iter()
            .any(|rg| rg == "*" || groups.iter().any(|g| g == rg))
    {
        return false;
    }
    if !rule.non_resource_urls.is_empty() {
        if object_ref.is_some() {
            return false;
        }
        let matched = rule.non_resource_urls.iter().any(|pat| {
            if let Some(prefix) = pat.strip_suffix('*') {
                path.starts_with(prefix)
            } else {
                path == pat
            }
        });
        if !matched {
            return false;
        }
    }
    if !rule.namespaces.is_empty() {
        let Some(ns) = object_ref.and_then(|r| r.namespace.as_deref()) else {
            return false;
        };
        if !rule.namespaces.iter().any(|n| n == "*" || n == ns) {
            return false;
        }
    }
    if !rule.resources.is_empty() {
        let Some(obj) = object_ref else {
            return false;
        };
        let matched = rule.resources.iter().any(|gr| {
            let group_ok = gr.group == "*" || gr.group == obj.api_group;
            let full_res = match obj.subresource.as_deref() {
                Some(sub) => format!("{}/{sub}", obj.resource),
                None => obj.resource.clone(),
            };
            let res_ok = gr.resources.is_empty()
                || gr.resources.iter().any(|r| {
                    r == "*"
                        || r == &obj.resource
                        || r == &full_res
                        || (r.ends_with("/*") && obj.resource == r.trim_end_matches("/*"))
                });
            let name_ok = gr.resource_names.is_empty()
                || obj
                    .name
                    .as_deref()
                    .is_some_and(|n| gr.resource_names.iter().any(|rn| rn == "*" || rn == n));
            group_ok && res_ok && name_ok
        });
        if !matched {
            return false;
        }
    }
    true
}

/// Redact sensitive query parameters from a request URI before recording it in an audit event.
pub fn redact_uri(uri: &str) -> String {
    let Some((path, query)) = uri.split_once('?') else {
        return uri.to_string();
    };
    let mut out = String::with_capacity(uri.len());
    out.push_str(path);
    out.push('?');
    for (idx, pair) in query.split('&').enumerate() {
        if idx > 0 {
            out.push('&');
        }
        if let Some((k, v)) = pair.split_once('=') {
            if is_sensitive_query_param(k) {
                out.push_str(k);
                out.push_str("=[REDACTED]");
            } else {
                out.push_str(k);
                out.push('=');
                out.push_str(v);
            }
        } else {
            out.push_str(pair);
        }
    }
    out
}

fn is_sensitive_query_param(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "token"
            | "access_token"
            | "id_token"
            | "refresh_token"
            | "secret"
            | "password"
            | "passwd"
            | "key"
            | "api_key"
            | "apikey"
            | "sig"
            | "signature"
            | "x-amz-signature"
            | "x-amz-credential"
            | "x-amz-security-token"
    )
}

/// Redact sensitive payloads (Kubernetes `Secret` data/stringData, `TokenReview`/`TokenRequest`
/// tokens, `last-applied-configuration` on Secrets, and inline Bearer/Basic credentials)
/// before emitting an audit event.
pub fn redact_k8s_object(mut value: Value, resource_hint: Option<&str>) -> Value {
    let is_secret = resource_hint == Some("secrets")
        || value
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|k| k == "Secret");
    let is_secret_list = value
        .get("kind")
        .and_then(Value::as_str)
        .is_some_and(|k| k == "SecretList");
    let is_token_obj = value
        .get("kind")
        .and_then(Value::as_str)
        .is_some_and(|k| k == "TokenRequest" || k == "TokenReview");

    if is_secret {
        redact_secret_fields(&mut value);
    }
    if is_secret_list && let Some(items) = value.get_mut("items").and_then(Value::as_array_mut) {
        for item in items {
            redact_secret_fields(item);
        }
    }
    if is_token_obj {
        for section in ["spec", "status"] {
            if let Some(obj) = value.get_mut(section).and_then(Value::as_object_mut)
                && obj.contains_key("token")
            {
                obj.insert("token".to_string(), Value::String("[REDACTED]".to_string()));
            }
        }
    }
    redact_inline_auth_strings(&mut value);
    value
}

fn redact_secret_fields(value: &mut Value) {
    let Some(map) = value.as_object_mut() else {
        return;
    };
    for field in ["data", "stringData"] {
        if let Some(data_map) = map.get_mut(field).and_then(Value::as_object_mut) {
            for val in data_map.values_mut() {
                *val = Value::String("[REDACTED]".to_string());
            }
        }
    }
    if let Some(ann) = map
        .get_mut("metadata")
        .and_then(Value::as_object_mut)
        .and_then(|m| m.get_mut("annotations"))
        .and_then(Value::as_object_mut)
        && ann.contains_key("kubectl.kubernetes.io/last-applied-configuration")
    {
        ann.insert(
            "kubectl.kubernetes.io/last-applied-configuration".to_string(),
            Value::String("[REDACTED]".to_string()),
        );
    }
}

fn redact_inline_auth_strings(value: &mut Value) {
    match value {
        Value::String(s) => {
            let trimmed = s.trim_start();
            if trimmed.starts_with("Bearer ")
                || trimmed.starts_with("bearer ")
                || trimmed.starts_with("Basic ")
                || trimmed.starts_with("basic ")
            {
                *s = "[REDACTED]".to_string();
            }
        }
        Value::Array(arr) => {
            for item in arr {
                redact_inline_auth_strings(item);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                redact_inline_auth_strings(val);
            }
        }
        _ => {}
    }
}

/// Configuration for the Webhook SIEM sink (`audit.k8s.io/v1` `EventList` JSON POST).
#[derive(Clone)]
pub struct WebhookSinkConfig {
    pub endpoint: String,
    /// Optional HMAC-SHA256 signing key (sets `X-Tachyk-Signature-256: sha256=<hex>`).
    pub hmac_signing_key: Option<String>,
    /// Optional Bearer authorization credential.
    pub bearer_credential: Option<String>,
}

/// Configuration for the OpenTelemetry OTLP/HTTP JSON sink (`/v1/logs`).
#[derive(Clone)]
pub struct OtlpSinkConfig {
    pub endpoint: String,
    /// Optional Bearer authorization credential.
    pub bearer_credential: Option<String>,
}

/// Configuration for the S3 JSONL sink (AWS S3, Cloudflare R2, Hetzner/Scaleway S3, MinIO).
#[derive(Clone)]
pub struct S3SinkConfig {
    pub bucket: String,
    /// Optional custom S3-compatible endpoint (e.g. `http://127.0.0.1:9000` or R2/Scaleway URL).
    pub endpoint: Option<String>,
    pub region: String,
    pub prefix: String,
    /// Compress uploaded `.jsonl` batches with gzip (`.jsonl.gz`). Defaults to `true`.
    pub gzip: bool,
    /// AWS access key ID (falls back to `AWS_ACCESS_KEY_ID` env var).
    pub access_key_id: Option<String>,
    /// AWS secret access key (falls back to `AWS_SECRET_ACCESS_KEY` env var).
    pub secret_access_key: Option<String>,
    /// Optional AWS session token (falls back to `AWS_SESSION_TOKEN` env var).
    pub session_token: Option<String>,
}

/// Top-level SIEM audit streaming configuration.
#[derive(Clone)]
pub struct AuditStreamConfig {
    pub policy: AuditPolicy,
    pub webhook: Option<WebhookSinkConfig>,
    pub otlp: Option<OtlpSinkConfig>,
    pub s3: Option<S3SinkConfig>,
    pub channel_capacity: usize,
    pub batch_size: usize,
    pub flush_interval: Duration,
    pub max_retries: u32,
    pub retry_base_delay: Duration,
    pub http_timeout: Duration,
}

impl Default for AuditStreamConfig {
    fn default() -> Self {
        Self {
            policy: AuditPolicy::default_policy(),
            webhook: None,
            otlp: None,
            s3: None,
            channel_capacity: DEFAULT_CHANNEL_CAPACITY,
            batch_size: DEFAULT_BATCH_SIZE,
            flush_interval: Duration::from_millis(DEFAULT_FLUSH_INTERVAL_MS),
            max_retries: DEFAULT_MAX_RETRIES,
            retry_base_delay: Duration::from_millis(DEFAULT_RETRY_BASE_MS),
            http_timeout: Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS),
        }
    }
}

impl AuditStreamConfig {
    pub fn has_any_sink(&self) -> bool {
        self.webhook.is_some() || self.otlp.is_some() || self.s3.is_some()
    }
}

/// Atomic Prometheus counters for SIEM audit streaming.
#[derive(Default)]
pub struct AuditStreamMetrics {
    pub events_metadata: AtomicU64,
    pub events_request: AtomicU64,
    pub events_request_response: AtomicU64,
    pub dropped_events: AtomicU64,
    pub webhook_batches: AtomicU64,
    pub webhook_errors: AtomicU64,
    pub otlp_batches: AtomicU64,
    pub otlp_errors: AtomicU64,
    pub s3_batches: AtomicU64,
    pub s3_errors: AtomicU64,
}

impl AuditStreamMetrics {
    fn record_event(&self, level: AuditLevel) {
        match level {
            AuditLevel::None => {}
            AuditLevel::Metadata => {
                self.events_metadata.fetch_add(1, Ordering::Relaxed);
            }
            AuditLevel::Request => {
                self.events_request.fetch_add(1, Ordering::Relaxed);
            }
            AuditLevel::RequestResponse => {
                self.events_request_response.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Render Prometheus text exposition for all SIEM audit streaming metrics.
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(768);
        out.push_str("# HELP tachyk_audit_events_total Total Kubernetes audit.k8s.io/v1 events emitted by policy level.\n");
        out.push_str("# TYPE tachyk_audit_events_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_audit_events_total{{level=\"Metadata\"}} {}",
            self.events_metadata.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "tachyk_audit_events_total{{level=\"Request\"}} {}",
            self.events_request.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "tachyk_audit_events_total{{level=\"RequestResponse\"}} {}",
            self.events_request_response.load(Ordering::Relaxed)
        );
        out.push_str("# HELP tachyk_audit_sink_batches_total Total audit event batches successfully delivered by SIEM sink.\n");
        out.push_str("# TYPE tachyk_audit_sink_batches_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_audit_sink_batches_total{{sink=\"webhook\"}} {}",
            self.webhook_batches.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "tachyk_audit_sink_batches_total{{sink=\"otlp\"}} {}",
            self.otlp_batches.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "tachyk_audit_sink_batches_total{{sink=\"s3\"}} {}",
            self.s3_batches.load(Ordering::Relaxed)
        );
        out.push_str("# HELP tachyk_audit_sink_errors_total Total failed audit batch delivery attempts by SIEM sink.\n");
        out.push_str("# TYPE tachyk_audit_sink_errors_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_audit_sink_errors_total{{sink=\"webhook\"}} {}",
            self.webhook_errors.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "tachyk_audit_sink_errors_total{{sink=\"otlp\"}} {}",
            self.otlp_errors.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "tachyk_audit_sink_errors_total{{sink=\"s3\"}} {}",
            self.s3_errors.load(Ordering::Relaxed)
        );
        out.push_str("# HELP tachyk_audit_dropped_events_total Total audit events dropped because the bounded async buffer was full.\n");
        out.push_str("# TYPE tachyk_audit_dropped_events_total counter\n");
        let _ = writeln!(
            out,
            "tachyk_audit_dropped_events_total {}",
            self.dropped_events.load(Ordering::Relaxed)
        );
        out
    }
}

/// Render zeroed Prometheus audit metrics when no SIEM audit sink is enabled.
pub fn render_empty_prometheus_metrics() -> String {
    AuditStreamMetrics::default().render_prometheus()
}

enum DispatchMsg {
    Event(Box<AuditEvent>),
    Flush(oneshot::Sender<()>),
}

/// Non-blocking bounded async SIEM audit stream dispatcher.
pub struct AuditStreamDispatcher {
    policy: AuditPolicy,
    tx: mpsc::Sender<DispatchMsg>,
    metrics: Arc<AuditStreamMetrics>,
}

impl AuditStreamDispatcher {
    /// Spawn the background batch dispatcher task and return a shareable handle.
    pub fn spawn(config: AuditStreamConfig) -> Result<Arc<Self>, String> {
        if let Some(ref wh) = config.webhook {
            crate::node_remediation::validate_outbound_endpoint_url(
                &wh.endpoint,
                "audit webhook sink",
            )?;
        }
        if let Some(ref otlp) = config.otlp {
            crate::node_remediation::validate_outbound_endpoint_url(
                &otlp.endpoint,
                "audit OTLP sink",
            )?;
        }
        if let Some(ref s3) = config.s3
            && let Some(ref ep) = s3.endpoint
            && !ep.trim().is_empty()
        {
            crate::node_remediation::validate_outbound_endpoint_url(ep, "audit S3 sink")?;
        }
        let cap = config.channel_capacity.max(1);
        let (tx, rx) = mpsc::channel::<DispatchMsg>(cap);
        let metrics = Arc::new(AuditStreamMetrics::default());
        let client = reqwest::Client::builder()
            .timeout(config.http_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("failed to build audit HTTP client: {e}"))?;

        let policy = config.policy.clone();
        let worker_metrics = Arc::clone(&metrics);
        tokio::spawn(async move {
            run_dispatcher_loop(rx, client, config, worker_metrics).await;
        });

        Ok(Arc::new(Self {
            policy,
            tx,
            metrics,
        }))
    }

    pub fn policy(&self) -> &AuditPolicy {
        &self.policy
    }

    pub fn metrics(&self) -> &Arc<AuditStreamMetrics> {
        &self.metrics
    }

    /// Non-blocking enqueue. Drops the event and increments `tachyk_audit_dropped_events_total`
    /// if the bounded ring buffer is full so API requests are never blocked.
    pub fn record(&self, event: AuditEvent) {
        if event.level == AuditLevel::None {
            return;
        }
        let level = event.level;
        match self.tx.try_send(DispatchMsg::Event(Box::new(event))) {
            Ok(()) => {
                self.metrics.record_event(level);
            }
            Err(_) => {
                self.metrics.dropped_events.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Flush all currently buffered events through all configured sinks.
    pub async fn flush(&self) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.tx.send(DispatchMsg::Flush(ack_tx)).await.is_ok() {
            let _ = ack_rx.await;
        }
    }
}

async fn run_dispatcher_loop(
    mut rx: mpsc::Receiver<DispatchMsg>,
    client: reqwest::Client,
    config: AuditStreamConfig,
    metrics: Arc<AuditStreamMetrics>,
) {
    let batch_size = config.batch_size.max(1);
    let mut batch: Vec<AuditEvent> = Vec::with_capacity(batch_size);
    let mut ticker = tokio::time::interval(config.flush_interval.max(Duration::from_millis(10)));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;

    loop {
        tokio::select! {
            biased;
            maybe_msg = rx.recv() => {
                match maybe_msg {
                    Some(DispatchMsg::Event(ev)) => {
                        batch.push(*ev);
                        if batch.len() >= batch_size {
                            let to_send = std::mem::take(&mut batch);
                            dispatch_batch(&client, &config, &metrics, to_send).await;
                        }
                    }
                    Some(DispatchMsg::Flush(ack)) => {
                        while let Ok(msg) = rx.try_recv() {
                            match msg {
                                DispatchMsg::Event(ev) => batch.push(*ev),
                                DispatchMsg::Flush(other_ack) => {
                                    let _ = other_ack.send(());
                                }
                            }
                        }
                        if !batch.is_empty() {
                            let to_send = std::mem::take(&mut batch);
                            dispatch_batch(&client, &config, &metrics, to_send).await;
                        }
                        let _ = ack.send(());
                    }
                    None => {
                        if !batch.is_empty() {
                            let to_send = std::mem::take(&mut batch);
                            dispatch_batch(&client, &config, &metrics, to_send).await;
                        }
                        break;
                    }
                }
            }
            _ = ticker.tick() => {
                if !batch.is_empty() {
                    let to_send = std::mem::take(&mut batch);
                    dispatch_batch(&client, &config, &metrics, to_send).await;
                }
            }
        }
    }
}

async fn dispatch_batch(
    client: &reqwest::Client,
    config: &AuditStreamConfig,
    metrics: &AuditStreamMetrics,
    batch: Vec<AuditEvent>,
) {
    if batch.is_empty() {
        return;
    }
    let batch = Arc::new(batch);

    let webhook_fut = async {
        if let Some(wh) = &config.webhook {
            send_with_retry(
                config.max_retries,
                config.retry_base_delay,
                &metrics.webhook_batches,
                &metrics.webhook_errors,
                || send_webhook_batch(client, wh, &batch),
            )
            .await;
        }
    };

    let otlp_fut = async {
        if let Some(otlp) = &config.otlp {
            send_with_retry(
                config.max_retries,
                config.retry_base_delay,
                &metrics.otlp_batches,
                &metrics.otlp_errors,
                || send_otlp_batch(client, otlp, &batch),
            )
            .await;
        }
    };

    let s3_fut = async {
        if let Some(s3) = &config.s3 {
            send_with_retry(
                config.max_retries,
                config.retry_base_delay,
                &metrics.s3_batches,
                &metrics.s3_errors,
                || send_s3_batch(client, s3, &batch),
            )
            .await;
        }
    };

    tokio::join!(webhook_fut, otlp_fut, s3_fut);
}

async fn send_with_retry<F, Fut>(
    max_retries: u32,
    base_delay: Duration,
    batches_counter: &AtomicU64,
    errors_counter: &AtomicU64,
    mut op: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let mut attempt: u32 = 0;
    loop {
        match op().await {
            Ok(()) => {
                batches_counter.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Err(_) => {
                errors_counter.fetch_add(1, Ordering::Relaxed);
                if attempt >= max_retries {
                    return;
                }
                let shift = attempt.min(5);
                let delay = base_delay
                    .saturating_mul(1u32 << shift)
                    .min(Duration::from_secs(2));
                tokio::time::sleep(delay).await;
                attempt += 1;
            }
        }
    }
}

/// Compute lowercase hex HMAC-SHA256 signature for webhook payload verification.
pub fn compute_hmac_sha256_hex(signing_key: &[u8], payload: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, signing_key);
    let tag = hmac::sign(&key, payload);
    hex_lower(tag.as_ref())
}

async fn send_webhook_batch(
    client: &reqwest::Client,
    cfg: &WebhookSinkConfig,
    batch: &[AuditEvent],
) -> Result<(), String> {
    let list = AuditEventList::new(batch.to_vec());
    let payload = serde_json::to_vec(&list).map_err(|e| format!("webhook serialize error: {e}"))?;
    let mut req = client
        .post(&cfg.endpoint)
        .header("content-type", "application/json")
        .body(payload.clone());
    if let Some(hmac_key) = cfg.hmac_signing_key.as_deref().filter(|s| !s.is_empty()) {
        let sig = compute_hmac_sha256_hex(hmac_key.as_bytes(), &payload);
        req = req.header("x-tachyk-signature-256", format!("sha256={sig}"));
    }
    if let Some(cred) = cfg.bearer_credential.as_deref().filter(|s| !s.is_empty()) {
        req = req.bearer_auth(cred);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("webhook transport error: {e}"))?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("webhook HTTP {}", resp.status().as_u16()))
    }
}

/// Build an OpenTelemetry OTLP/HTTP JSON `ExportLogsServiceRequest` payload for a batch of events.
pub fn build_otlp_logs_payload(batch: &[AuditEvent]) -> Value {
    let now_ns = unix_nanos_now().to_string();
    let mut log_records = Vec::with_capacity(batch.len());
    for ev in batch {
        let body_json = serde_json::to_string(ev).unwrap_or_else(|_| "{}".to_string());
        let status_code = ev.response_status.as_ref().map_or(0, |s| s.code);
        let (sev_num, sev_text) = if status_code >= 500 {
            (17, "ERROR")
        } else if status_code == 401 || status_code == 403 {
            (13, "WARN")
        } else {
            (9, "INFO")
        };
        let mut attrs = vec![
            json!({"key": "k8s.audit.id", "value": {"stringValue": ev.audit_id}}),
            json!({"key": "k8s.audit.verb", "value": {"stringValue": ev.verb}}),
            json!({"key": "k8s.audit.level", "value": {"stringValue": ev.level.as_str()}}),
            json!({"key": "k8s.audit.stage", "value": {"stringValue": ev.stage}}),
            json!({"key": "k8s.audit.user", "value": {"stringValue": ev.user.username}}),
            json!({"key": "k8s.audit.uri", "value": {"stringValue": ev.request_uri}}),
            json!({"key": "http.response.status_code", "value": {"intValue": status_code.to_string()}}),
        ];
        if let Some(obj) = &ev.object_ref {
            attrs
                .push(json!({"key": "k8s.audit.resource", "value": {"stringValue": obj.resource}}));
            if let Some(ns) = &obj.namespace {
                attrs.push(json!({"key": "k8s.namespace.name", "value": {"stringValue": ns}}));
            }
            if let Some(name) = &obj.name {
                attrs.push(json!({"key": "k8s.audit.object.name", "value": {"stringValue": name}}));
            }
        }
        log_records.push(json!({
            "timeUnixNano": now_ns,
            "observedTimeUnixNano": now_ns,
            "severityNumber": sev_num,
            "severityText": sev_text,
            "body": {"stringValue": body_json},
            "attributes": attrs,
        }));
    }

    json!({
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    {"key": "service.name", "value": {"stringValue": "tachyk-apiserver"}},
                    {"key": "service.version", "value": {"stringValue": env!("CARGO_PKG_VERSION")}},
                ]
            },
            "scopeLogs": [{
                "scope": {
                    "name": "tachyk.audit",
                    "version": "1.0.0"
                },
                "logRecords": log_records
            }]
        }]
    })
}

async fn send_otlp_batch(
    client: &reqwest::Client,
    cfg: &OtlpSinkConfig,
    batch: &[AuditEvent],
) -> Result<(), String> {
    let trimmed = cfg.endpoint.trim_end_matches('/');
    let url = if trimmed.ends_with("/v1/logs") {
        trimmed.to_string()
    } else {
        format!("{trimmed}/v1/logs")
    };
    let payload = build_otlp_logs_payload(batch);
    let mut req = client
        .post(&url)
        .header("content-type", "application/json")
        .json(&payload);
    if let Some(cred) = cfg.bearer_credential.as_deref().filter(|s| !s.is_empty()) {
        req = req.bearer_auth(cred);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("otlp transport error: {e}"))?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("otlp HTTP {}", resp.status().as_u16()))
    }
}

/// Encode a batch of `AuditEvent`s as newline-delimited JSON (optionally gzip-compressed).
pub fn encode_jsonl_batch(batch: &[AuditEvent], gzip: bool) -> Result<Vec<u8>, String> {
    let mut raw = Vec::with_capacity(batch.len() * 256);
    for ev in batch {
        serde_json::to_writer(&mut raw, ev).map_err(|e| format!("jsonl serialize error: {e}"))?;
        raw.push(b'\n');
    }
    if !gzip {
        return Ok(raw);
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&raw)
        .map_err(|e| format!("gzip write error: {e}"))?;
    encoder
        .finish()
        .map_err(|e| format!("gzip finish error: {e}"))
}

async fn send_s3_batch(
    client: &reqwest::Client,
    cfg: &S3SinkConfig,
    batch: &[AuditEvent],
) -> Result<(), String> {
    let access_key = cfg
        .access_key_id
        .clone()
        .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "S3 audit sink missing AWS_ACCESS_KEY_ID".to_string())?;
    let secret_key = cfg
        .secret_access_key
        .clone()
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "S3 audit sink missing AWS_SECRET_ACCESS_KEY".to_string())?;
    let session_token = cfg
        .session_token
        .clone()
        .or_else(|| std::env::var("AWS_SESSION_TOKEN").ok())
        .filter(|s| !s.is_empty());

    let body = encode_jsonl_batch(batch, cfg.gzip)?;
    let (year, month, day, hour, minute, second, unix_ms) = utc_now_parts();
    let seq = S3_OBJECT_SEQ.fetch_add(1, Ordering::Relaxed);
    let ext = if cfg.gzip { "jsonl.gz" } else { "jsonl" };
    let prefix = cfg.prefix.trim_matches('/');
    let key = if prefix.is_empty() {
        format!("{year:04}/{month:02}/{day:02}/{hour:02}/audit-{unix_ms}-{seq}.{ext}")
    } else {
        format!("{prefix}/{year:04}/{month:02}/{day:02}/{hour:02}/audit-{unix_ms}-{seq}.{ext}")
    };

    let (url, host, canonical_uri) = build_s3_target(cfg, &key)?;
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    let payload_hash = sha256_hex(&body);

    let auth_header = sign_s3_put_sigv4(
        &access_key,
        &secret_key,
        session_token.as_deref(),
        &cfg.region,
        &host,
        &canonical_uri,
        &amz_date,
        &date_stamp,
        &payload_hash,
    );

    let mut req = client
        .put(&url)
        .header("host", &host)
        .header("x-amz-content-sha256", &payload_hash)
        .header("x-amz-date", &amz_date)
        .header("authorization", auth_header)
        .header("content-type", "application/x-ndjson")
        .body(body);
    if cfg.gzip {
        req = req.header("content-encoding", "gzip");
    }
    if let Some(st) = session_token.as_deref() {
        req = req.header("x-amz-security-token", st);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("s3 transport error: {e}"))?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("s3 HTTP {}", resp.status().as_u16()))
    }
}

fn build_s3_target(cfg: &S3SinkConfig, key: &str) -> Result<(String, String, String), String> {
    let encoded_key = encode_s3_path(key);
    if let Some(ep) = cfg.endpoint.as_deref().filter(|s| !s.is_empty()) {
        let trimmed = ep.trim_end_matches('/');
        let (scheme, rest) = trimmed
            .split_once("://")
            .ok_or_else(|| "S3 endpoint must include http:// or https://".to_string())?;
        let (host, base_path) = match rest.split_once('/') {
            Some((h, p)) => (h, format!("/{}", p.trim_matches('/'))),
            None => (rest, String::new()),
        };
        let encoded_bucket = encode_s3_path(&cfg.bucket);
        let canonical_uri = if base_path.is_empty() {
            format!("/{encoded_bucket}/{encoded_key}")
        } else {
            format!("{base_path}/{encoded_bucket}/{encoded_key}")
        };
        let url = format!("{scheme}://{host}{canonical_uri}");
        Ok((url, host.to_string(), canonical_uri))
    } else {
        let host = format!("{}.s3.{}.amazonaws.com", cfg.bucket, cfg.region);
        let canonical_uri = format!("/{encoded_key}");
        let url = format!("https://{host}{canonical_uri}");
        Ok((url, host, canonical_uri))
    }
}

/// Pure-Rust AWS Signature Version 4 (`AWS4-HMAC-SHA256`) signer for S3 `PUT` requests.
#[allow(clippy::too_many_arguments)]
pub fn sign_s3_put_sigv4(
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region: &str,
    host: &str,
    canonical_uri: &str,
    amz_date: &str,
    date_stamp: &str,
    payload_hash: &str,
) -> String {
    let (canonical_headers, signed_headers) = if let Some(st) = session_token {
        (
            format!(
                "host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\nx-amz-security-token:{st}\n"
            ),
            "host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
        )
    } else {
        (
            format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"),
            "host;x-amz-content-sha256;x-amz-date",
        )
    };
    let canonical_request =
        format!("PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let mut k_secret = Vec::with_capacity(4 + secret_key.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_key.as_bytes());
    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    )
}

fn hmac_sha256(key_bytes: &[u8], data: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key_bytes);
    hmac::sign(&key, data).as_ref().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, data);
    hex_lower(d.as_ref())
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn encode_s3_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/');
        if unreserved {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Generate a unique UUIDv4-formatted `auditID`.
pub fn next_audit_id() -> String {
    let seq = AUDIT_UID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ns = unix_nanos_now();
    let hi = (ns as u64) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let lo = ((ns >> 64) as u64) ^ seq.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let a = (hi >> 32) as u32;
    let b = ((hi >> 16) & 0xffff) as u16;
    let c = ((hi & 0x0fff) as u16) | 0x4000;
    let d = (((lo >> 48) & 0x3fff) as u16) | 0x8000;
    let e = lo & 0x0000_ffff_ffff_ffff;
    format!("{a:08x}-{b:04x}-{c:04x}-{d:04x}-{e:012x}")
}

/// Current UTC timestamp formatted as RFC3339 with microsecond precision (Kubernetes audit format).
pub fn rfc3339_micros_now() -> String {
    let (year, month, day, hour, minute, second, unix_ms) = utc_now_parts();
    let micros = (unix_ms % 1000) * 1000;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
}

fn unix_nanos_now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

fn utc_now_parts() -> (i32, u32, u32, u32, u32, u32, u64) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs() as i64;
    let unix_ms = dur.as_millis() as u64;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400) as u32;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let (year, month, day) = civil_from_days(days);
    (year, month, day, hour, minute, second, unix_ms)
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01 -> UTC YYYY-MM-DD).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u32, d as u32)
}

/// Map an HTTP method + route shape to a standard Kubernetes audit verb.
pub fn map_k8s_audit_verb(
    method: &http::Method,
    has_name: bool,
    is_watch: bool,
    subresource: Option<&str>,
) -> &'static str {
    if subresource == Some("proxy") {
        return "proxy";
    }
    if *method == http::Method::GET && is_watch {
        return "watch";
    }
    match *method {
        http::Method::GET => {
            if has_name {
                "get"
            } else {
                "list"
            }
        }
        http::Method::POST => "create",
        http::Method::PUT => "update",
        http::Method::PATCH => "patch",
        http::Method::DELETE => {
            if has_name {
                "delete"
            } else {
                "deletecollection"
            }
        }
        http::Method::HEAD => "get",
        _ => "other",
    }
}

/// Read an optional credential value from either a direct environment variable or a file path env var.
pub fn read_env_or_file(val_env: &str, file_env: &str) -> Option<String> {
    if let Ok(v) = std::env::var(val_env)
        && !v.trim().is_empty()
    {
        return Some(v.trim().to_string());
    }
    if let Ok(path) = std::env::var(file_env)
        && !path.trim().is_empty()
        && let Ok(contents) = std::fs::read_to_string(path.trim())
        && !contents.trim().is_empty()
    {
        return Some(contents.trim().to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_rules_and_yaml_loading() {
        let policy = AuditPolicy::default_policy();
        assert_eq!(
            policy.evaluate("get", None, "admin", &[], "/healthz"),
            AuditLevel::None
        );
        assert_eq!(
            policy.evaluate("get", None, "admin", &[], "/metrics"),
            AuditLevel::None
        );
        let secret_ref = AuditObjectReference {
            resource: "secrets".to_string(),
            namespace: Some("default".to_string()),
            name: Some("db-creds".to_string()),
            api_group: String::new(),
            api_version: "v1".to_string(),
            subresource: None,
        };
        assert_eq!(
            policy.evaluate(
                "create",
                Some(&secret_ref),
                "admin",
                &[],
                "/api/v1/namespaces/default/secrets"
            ),
            AuditLevel::Metadata
        );
        let pod_ref = AuditObjectReference {
            resource: "pods".to_string(),
            namespace: Some("default".to_string()),
            name: Some("web".to_string()),
            api_group: String::new(),
            api_version: "v1".to_string(),
            subresource: None,
        };
        assert_eq!(
            policy.evaluate(
                "create",
                Some(&pod_ref),
                "admin",
                &[],
                "/api/v1/namespaces/default/pods"
            ),
            AuditLevel::Request
        );
        assert_eq!(
            policy.evaluate(
                "get",
                Some(&pod_ref),
                "admin",
                &[],
                "/api/v1/namespaces/default/pods/web"
            ),
            AuditLevel::Metadata
        );

        let yaml = r#"
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: RequestResponse
    verbs: ["create", "delete"]
    resources:
      - group: ""
        resources: ["configmaps"]
  - level: Metadata
"#;
        let parsed = AuditPolicy::parse_yaml_or_json(yaml).expect("parse policy YAML");
        let cm_ref = AuditObjectReference {
            resource: "configmaps".to_string(),
            namespace: Some("default".to_string()),
            name: Some("cfg".to_string()),
            api_group: String::new(),
            api_version: "v1".to_string(),
            subresource: None,
        };
        assert_eq!(
            parsed.evaluate(
                "create",
                Some(&cm_ref),
                "u",
                &[],
                "/api/v1/namespaces/default/configmaps"
            ),
            AuditLevel::RequestResponse
        );
    }

    #[test]
    fn redacts_secret_data_and_uri_tokens() {
        let raw_secret = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "s1",
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"pw\":\"topsecret\"}}"
                }
            },
            "data": {"pw": "c2VjcmV0"},
            "stringData": {"api": "Bearer super-secret-token"}
        });
        let redacted = redact_k8s_object(raw_secret, Some("secrets"));
        assert_eq!(redacted["data"]["pw"], "[REDACTED]");
        assert_eq!(redacted["stringData"]["api"], "[REDACTED]");
        assert_eq!(
            redacted["metadata"]["annotations"]["kubectl.kubernetes.io/last-applied-configuration"],
            "[REDACTED]"
        );

        let clean_uri = redact_uri("/api/v1/pods?watch=true&token=abc123&limit=50");
        assert_eq!(
            clean_uri,
            "/api/v1/pods?watch=true&token=[REDACTED]&limit=50"
        );
    }

    #[test]
    fn sigv4_produces_valid_authorization_header() {
        let auth = sign_s3_put_sigv4(
            "AKIAEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
            "eu-central-1",
            "audit-bucket.s3.eu-central-1.amazonaws.com",
            "/audit/2026/12/28/01/test.jsonl.gz",
            "20261228T010000Z",
            "20261228",
            &sha256_hex(b"{}\n"),
        );
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261228/eu-central-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        let sig = auth.rsplit("Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
