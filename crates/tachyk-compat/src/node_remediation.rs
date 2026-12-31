//! Automatic Node Remediation & Replacement Controller.
//!
//! Consumes `NodeProblemReport`s emitted by the built-in Node Problem Detector
//! (`tachyk_agent::node_problem_detector`) and watches node heartbeat staleness.
//!
//! Enforces strict safety rails before any disruptive action:
//! - Raft quorum preservation (never disrupts a control-plane/voter node if quorum would be lost)
//! - Cluster-wide `max-unavailable` ceiling (absolute count or percentage)
//! - Per-node remediation cooldown window
//! - `PodDisruptionBudget` enforcement during graceful pod drain
//!
//! Escalating remediation pipeline:
//! 1. **Cordon & Taint** (`node.kubernetes.io/unschedulable` + `tachyk.dev/unhealthy:NoSchedule`)
//! 2. **Graceful Drain** (evicting non-DaemonSet pods respecting PDBs and grace periods)
//! 3. **Self-Heal Action** (local runtime/agent restart or reboot signal)
//! 4. **Cloud / Provider Node Replacement Hook** (pluggable webhook/provider hook for
//!    Hetzner, Scaleway, Fly, or bare-metal iPXE replacement, with dry-run & audit trail)

use crate::http_shim::rfc3339_now;
use crate::policy_resources::check_pod_eviction_allowed;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tachyk_agent::node_problem_detector::{
    NODE_HEALTH_PREFIX, NodeProblemReport, ProblemSeverity, node_health_key,
};
use tachyk_scheduler::{Node as SchedNode, Taint, TaintEffect, node_key};
use tachyk_store::Store;
use tokio::sync::oneshot;

/// Store prefix for persisted per-node remediation state machines.
pub const REMEDIATION_STATE_PREFIX: &str = "tachyk/remediation/nodes/";
/// Store prefix for remediation audit trail entries.
pub const REMEDIATION_AUDIT_PREFIX: &str = "tachyk/remediation/audit/";
/// Store prefix for self-heal signals consumed by Node-Agents.
pub const REMEDIATION_SIGNAL_PREFIX: &str = "tachyk/remediation/signals/";
/// Store key holding the persisted remediation safety-brake state.
pub const REMEDIATION_BRAKE_KEY: &str = "tachyk/remediation/brake";
/// Store key holding the Raft leader/quorum view published by `tachyk serve`.
pub const REMEDIATION_RAFT_VIEW_KEY: &str = "tachyk/remediation/raft-view";
/// Default `--remediation-max-unhealthy` value.
pub const DEFAULT_MAX_UNHEALTHY: &str = "30%";
/// Default absolute unhealthy-node count that engages the brake in percentage mode.
pub const DEFAULT_UNHEALTHY_COUNT_FLOOR: usize = 3;
/// Minimum number of unhealthy nodes before a percentage threshold can engage the brake,
/// so that a single node failure is always remediated, even in small clusters.
pub const MIN_UNHEALTHY_FOR_PERCENT_BRAKE: usize = 2;

pub fn remediation_state_key(node_name: &str) -> String {
    format!("{REMEDIATION_STATE_PREFIX}{node_name}")
}

pub fn remediation_signal_key(node_name: &str) -> String {
    format!("{REMEDIATION_SIGNAL_PREFIX}{node_name}")
}

/// Cluster-wide `max-unavailable` limit (absolute node count or percentage).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MaxUnavailable {
    Count(usize),
    Percent(u8),
}

impl MaxUnavailable {
    /// Parses `"1"`, `"2"`, or `"25%"`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if let Some(pct_str) = s.strip_suffix('%') {
            let pct: u8 = pct_str
                .trim()
                .parse()
                .map_err(|_| format!("invalid max-unavailable percentage '{raw}'"))?;
            if pct > 100 {
                return Err(format!(
                    "max-unavailable percentage must be <= 100, got '{raw}'"
                ));
            }
            Ok(Self::Percent(pct))
        } else {
            let count: usize = s
                .parse()
                .map_err(|_| format!("invalid max-unavailable count '{raw}'"))?;
            Ok(Self::Count(count))
        }
    }

    /// Computes the effective maximum number of unavailable nodes for a cluster of `total_nodes`.
    pub fn effective_limit(&self, total_nodes: usize) -> usize {
        match *self {
            Self::Count(n) => n,
            Self::Percent(pct) => {
                if total_nodes == 0 || pct == 0 {
                    0
                } else {
                    (total_nodes * pct as usize).div_ceil(100)
                }
            }
        }
    }
}

/// Pluggable node replacement provider backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RemediationProviderKind {
    #[default]
    None,
    Webhook,
    Hetzner,
    Scaleway,
    Fly,
    BareMetalIpxe,
}

impl RemediationProviderKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Ok(Self::None),
            "webhook" => Ok(Self::Webhook),
            "hetzner" | "hcloud" => Ok(Self::Hetzner),
            "scaleway" | "scw" => Ok(Self::Scaleway),
            "fly" | "flyio" => Ok(Self::Fly),
            "bare-metal-ipxe" | "ipxe" | "baremetal" => Ok(Self::BareMetalIpxe),
            other => Err(format!(
                "unknown remediation provider '{other}' (expected none|webhook|hetzner|scaleway|fly|bare-metal-ipxe)"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Webhook => "webhook",
            Self::Hetzner => "hetzner",
            Self::Scaleway => "scaleway",
            Self::Fly => "fly",
            Self::BareMetalIpxe => "bare-metal-ipxe",
        }
    }
}

/// Escalating remediation stage for a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RemediationStage {
    #[default]
    Healthy,
    Cordoned,
    Drained,
    SelfHealing,
    Replaced,
}

impl RemediationStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Cordoned => "cordon",
            Self::Drained => "drain",
            Self::SelfHealing => "self-heal",
            Self::Replaced => "replace",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "healthy" => Ok(Self::Healthy),
            "cordon" | "cordoned" => Ok(Self::Cordoned),
            "drain" | "drained" => Ok(Self::Drained),
            "self-heal" | "self_heal" | "selfhealing" => Ok(Self::SelfHealing),
            "replace" | "replaced" => Ok(Self::Replaced),
            other => Err(format!(
                "unknown remediation stage '{other}' (expected cordon|drain|self-heal|replace)"
            )),
        }
    }
}

/// Safety-rail block reason recorded in metrics and events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationBlockReason {
    RaftQuorum,
    MaxUnavailable,
    Cooldown,
    PodDisruptionBudget,
    ProviderNotConfigured,
    SafetyBrake,
}

impl RemediationBlockReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RaftQuorum => "raft_quorum",
            Self::MaxUnavailable => "max_unavailable",
            Self::Cooldown => "cooldown",
            Self::PodDisruptionBudget => "pdb",
            Self::ProviderNotConfigured => "provider_not_configured",
            Self::SafetyBrake => "safety_brake",
        }
    }
}

/// Configuration for the control-plane Automatic Node Remediation Controller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRemediationConfig {
    /// Enable automatic remediation loop (`--auto-remediation`, off by default).
    pub enabled: bool,
    /// Controller reconciliation interval.
    pub reconcile_interval: Duration,
    /// Cluster-wide maximum unavailable nodes (`--remediation-max-unavailable`).
    pub max_unavailable: MaxUnavailable,
    /// Per-node cooldown between remediation escalations (`--remediation-cooldown`).
    pub cooldown: Duration,
    /// Heartbeat staleness threshold before a node is considered unresponsive.
    pub heartbeat_timeout: Duration,
    /// Graceful pod termination grace period during drain (seconds).
    pub drain_grace_period_secs: u64,
    /// Pluggable node replacement provider.
    pub provider: RemediationProviderKind,
    /// Optional webhook URL for node replacement (`--remediation-webhook`).
    pub webhook_url: Option<String>,
    /// When true, compute remediation plans and audit events without mutating cluster state.
    pub dry_run: bool,
    /// Automatically uncordon and clear unhealthy taint when node recovers.
    pub auto_uncordon_on_recovery: bool,
    /// Safety-brake threshold for simultaneously unhealthy (NotReady or stale) nodes
    /// (`--remediation-max-unhealthy`, count or percentage, default `30%`).
    pub max_unhealthy: MaxUnavailable,
    /// Optional `host:port` or URL that the control plane must be able to reach before
    /// remediating nodes (`--remediation-probe-target`). `None` disables the probe.
    pub probe_target: Option<String>,
    /// Time the brake conditions must stay clear before remediation resumes (hysteresis).
    pub brake_clear_hold: Duration,
}

impl Default for NodeRemediationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            reconcile_interval: Duration::from_secs(15),
            max_unavailable: MaxUnavailable::Count(1),
            cooldown: Duration::from_secs(600),
            heartbeat_timeout: Duration::from_secs(60),
            drain_grace_period_secs: 30,
            provider: RemediationProviderKind::None,
            webhook_url: None,
            dry_run: false,
            auto_uncordon_on_recovery: true,
            max_unhealthy: MaxUnavailable::Percent(30),
            probe_target: None,
            brake_clear_hold: Duration::from_secs(60),
        }
    }
}

/// Persisted remediation state for a single node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NodeRemediationState {
    pub node_name: String,
    pub stage: RemediationStage,
    pub cordoned_by_controller: bool,
    pub active_problems: Vec<String>,
    pub last_transition_ms: u64,
    pub last_remediation_ms: Option<u64>,
    pub last_block_reason: Option<RemediationBlockReason>,
    pub last_message: String,
    pub remediation_attempts: u64,
}

/// Audit trail record for every remediation action, dry-run, or block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationAuditEntry {
    pub timestamp_ms: u64,
    pub node_name: String,
    pub stage: RemediationStage,
    pub action: String,
    pub dry_run: bool,
    pub outcome: String,
    pub message: String,
}

/// Payload sent to a pluggable cloud/provider node replacement hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeReplacementRequest {
    pub node_name: String,
    pub provider: RemediationProviderKind,
    pub active_problems: Vec<String>,
    pub reason: String,
    pub idempotency_key: String,
    pub dry_run: bool,
    pub timestamp_ms: u64,
}

/// Result returned by a single remediation attempt on a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationOutcome {
    pub node_name: String,
    pub previous_stage: RemediationStage,
    pub current_stage: RemediationStage,
    pub dry_run: bool,
    pub blocked_by: Option<RemediationBlockReason>,
    pub evicted_pods: Vec<String>,
    pub blocked_pods: Vec<String>,
    pub actions_taken: Vec<String>,
    pub message: String,
}

/// Pluggable executor for Stage 3 (self-heal) and Stage 4 (cloud/provider replacement).
pub trait RemediationActionHook: Send + Sync {
    /// Triggers local self-heal (e.g. runtime restart or node reboot signal).
    fn trigger_self_heal(
        &self,
        store: &Store,
        node_name: &str,
        reason: &str,
    ) -> Result<String, String>;

    /// Triggers external cloud/provider node replacement (Hetzner/Scaleway/Fly/bare-metal iPXE/webhook).
    fn trigger_replacement(
        &self,
        req: &NodeReplacementRequest,
        webhook_url: Option<&str>,
    ) -> Result<String, String>;
}

/// Default production hook: writes control-plane self-heal signals to the store and
/// dispatches replacement payloads to the configured webhook/provider endpoint.
#[derive(Debug, Default, Clone)]
pub struct DefaultRemediationHook;

impl RemediationActionHook for DefaultRemediationHook {
    fn trigger_self_heal(
        &self,
        store: &Store,
        node_name: &str,
        reason: &str,
    ) -> Result<String, String> {
        let now_ms = current_time_ms();
        let signal = json!({
            "nodeName": node_name,
            "action": "restart-runtime-or-reboot",
            "reason": reason,
            "timestampMs": now_ms,
        });
        let bytes = serde_json::to_vec(&signal).map_err(|e| e.to_string())?;
        store
            .put(remediation_signal_key(node_name), bytes)
            .map_err(|e| e.to_string())?;
        Ok(format!(
            "published self-heal signal for node '{node_name}' at {REMEDIATION_SIGNAL_PREFIX}{node_name}"
        ))
    }

    fn trigger_replacement(
        &self,
        req: &NodeReplacementRequest,
        webhook_url: Option<&str>,
    ) -> Result<String, String> {
        if req.dry_run {
            return Ok(format!(
                "[dry-run] would invoke {} replacement for node '{}' (key={})",
                req.provider.as_str(),
                req.node_name,
                req.idempotency_key
            ));
        }
        let Some(url) = webhook_url.filter(|u| !u.trim().is_empty()) else {
            return Err(format!(
                "remediation provider '{}' requires --remediation-webhook URL",
                req.provider.as_str()
            ));
        };
        validate_outbound_endpoint_url(url, "remediation webhook")?;
        let payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let url_owned = url.to_string();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(10))
                    .redirect(reqwest::redirect::Policy::none())
                    .build();
                if let Ok(cli) = client {
                    let _ = cli
                        .post(&url_owned)
                        .header("Content-Type", "application/json")
                        .body(payload)
                        .send()
                        .await;
                }
            });
        }
        Ok(format!(
            "dispatched {} replacement webhook for node '{}' to {}",
            req.provider.as_str(),
            req.node_name,
            url
        ))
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

/// Validates a node remediation webhook URL against SSRF, link-local/IMDS, and remote cleartext HTTP.
pub fn validate_remediation_webhook_url(raw: &str) -> Result<(), String> {
    validate_outbound_endpoint_url(raw, "remediation webhook")
}

pub(crate) fn validate_outbound_endpoint_url(raw: &str, label: &str) -> Result<(), String> {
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

/// Parses human durations such as `"30s"`, `"10m"`, `"2h"`, or plain seconds `"600"`.
pub fn parse_duration_str(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if let Some(v) = s.strip_suffix("ms") {
        let n: u64 = v
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration '{raw}'"))?;
        return Ok(Duration::from_millis(n));
    }
    if let Some(v) = s.strip_suffix('s') {
        let n: u64 = v
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration '{raw}'"))?;
        return Ok(Duration::from_secs(n));
    }
    if let Some(v) = s.strip_suffix('m') {
        let n: u64 = v
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration '{raw}'"))?;
        return Ok(Duration::from_secs(n.saturating_mul(60)));
    }
    if let Some(v) = s.strip_suffix('h') {
        let n: u64 = v
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration '{raw}'"))?;
        return Ok(Duration::from_secs(n.saturating_mul(3600)));
    }
    let secs: u64 = s
        .parse()
        .map_err(|_| format!("invalid duration '{raw}' (expected e.g. 30s, 10m, 1h)"))?;
    Ok(Duration::from_secs(secs))
}

/// Returns the current UTC timestamp in RFC-3339 format.
pub fn now_rfc3339() -> String {
    crate::bootstrap::now_rfc3339()
}

fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Emits a standard Kubernetes `v1/Event` targeting `Node/<node_name>`.
pub fn emit_node_event(
    store: &Store,
    node_name: &str,
    component: &str,
    event_type: &str,
    reason: &str,
    message: &str,
    ts_rfc3339: &str,
) {
    let now_ms = current_time_ms();
    let safe_reason: String = reason
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(32)
        .collect::<String>()
        .to_ascii_lowercase();
    let ev_name = format!("node-{node_name}-{safe_reason}-{now_ms}");
    let ev = json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {
            "name": ev_name,
            "namespace": "default",
            "creationTimestamp": ts_rfc3339,
        },
        "involvedObject": {
            "apiVersion": "v1",
            "kind": "Node",
            "name": node_name,
        },
        "reason": reason,
        "message": message,
        "type": event_type,
        "source": {
            "component": component,
            "host": node_name,
        },
        "firstTimestamp": ts_rfc3339,
        "lastTimestamp": ts_rfc3339,
        "count": 1,
    });
    if let Ok(bytes) = serde_json::to_vec(&ev) {
        let key = format!("k8s/v1/events/default/{ev_name}");
        let _ = store.put(key, bytes);
    }
}

/// Ingests a `NodeProblemReport` into the control-plane store:
/// - saves the raw report under `tachyk/node-health/{node}`
/// - updates `Node.status.conditions` on `k8s/v1/nodes/_cluster/{node}`
/// - emits Kubernetes `v1/Event`s for every transition event in the report
pub fn ingest_node_problem_report(
    store: &Store,
    report: &NodeProblemReport,
    ts_rfc3339: &str,
) -> Result<(), String> {
    let raw = serde_json::to_vec(report).map_err(|e| e.to_string())?;
    store
        .put(node_health_key(&report.node_name), raw)
        .map_err(|e| e.to_string())?;

    let k8s_key = format!("k8s/v1/nodes/_cluster/{}", report.node_name);
    if let Some(entry) = store.get(k8s_key.as_bytes())
        && let Ok(mut node_obj) = serde_json::from_slice::<Value>(&entry.value)
    {
        let has_critical = report
            .conditions
            .iter()
            .any(|c| c.status == "True" && c.severity == ProblemSeverity::Critical);
        let status = node_obj
            .as_object_mut()
            .ok_or_else(|| "node object is not a JSON object".to_string())?
            .entry("status")
            .or_insert_with(|| json!({}));
        let conditions = status
            .as_object_mut()
            .ok_or_else(|| "node status is not a JSON object".to_string())?
            .entry("conditions")
            .or_insert_with(|| json!([]));
        if let Some(arr) = conditions.as_array_mut() {
            for cond in &report.conditions {
                let entry_val = json!({
                    "type": cond.condition_type,
                    "status": cond.status,
                    "reason": cond.reason,
                    "message": cond.message,
                    "lastHeartbeatTime": ts_rfc3339,
                    "lastTransitionTime": ts_rfc3339,
                });
                if let Some(existing) = arr.iter_mut().find(|c| {
                    c.get("type").and_then(Value::as_str) == Some(cond.condition_type.as_str())
                }) {
                    let same_status = existing.get("status").and_then(Value::as_str)
                        == Some(cond.status.as_str());
                    let prev_transition = existing
                        .get("lastTransitionTime")
                        .and_then(Value::as_str)
                        .unwrap_or(ts_rfc3339)
                        .to_string();
                    *existing = entry_val;
                    if same_status && let Some(obj) = existing.as_object_mut() {
                        obj.insert("lastTransitionTime".to_string(), json!(prev_transition));
                    }
                } else {
                    arr.push(entry_val);
                }
            }
            if let Some(ready_cond) = arr
                .iter_mut()
                .find(|c| c.get("type").and_then(Value::as_str) == Some("Ready"))
                && let Some(obj) = ready_cond.as_object_mut()
            {
                if has_critical {
                    obj.insert("status".to_string(), json!("False"));
                    obj.insert("reason".to_string(), json!("NodeProblemDetected"));
                    obj.insert(
                        "message".to_string(),
                        json!("critical node problem detected by built-in Node Problem Detector"),
                    );
                } else if obj.get("reason").and_then(Value::as_str) == Some("NodeProblemDetected") {
                    obj.insert("status".to_string(), json!("True"));
                    obj.insert("reason".to_string(), json!("KubeletReady"));
                    obj.insert(
                        "message".to_string(),
                        json!("node problems cleared; node is ready"),
                    );
                }
                obj.insert("lastHeartbeatTime".to_string(), json!(ts_rfc3339));
            }
        }
        if let Ok(updated) = serde_json::to_vec(&node_obj) {
            let _ = store.put(k8s_key, updated);
        }
    }

    for ev in &report.events {
        emit_node_event(
            store,
            &ev.node_name,
            "tachyk-node-problem-detector",
            &ev.event_type,
            &ev.reason,
            &ev.message,
            ts_rfc3339,
        );
    }

    Ok(())
}

fn is_raft_voter_node(node_obj: &Value) -> bool {
    let Some(labels) = node_obj
        .pointer("/metadata/labels")
        .and_then(Value::as_object)
    else {
        return false;
    };
    labels.contains_key("node-role.kubernetes.io/control-plane")
        || labels.contains_key("node-role.kubernetes.io/master")
        || labels.get("tachyk.dev/raft-voter").and_then(Value::as_str) == Some("true")
}

/// Returns true when a node is NotReady (`Ready` is `False` or `Unknown`) or its
/// heartbeat is stale. Used by the safety brake, which reacts to lost nodes rather
/// than to every node problem condition.
pub fn node_not_ready_or_stale(
    store: &Store,
    node_name: &str,
    node_obj: &Value,
    heartbeat_timeout: Duration,
    now_ms: u64,
) -> bool {
    let not_ready = node_obj
        .pointer("/status/conditions")
        .and_then(Value::as_array)
        .is_some_and(|conds| {
            conds.iter().any(|c| {
                c.get("type").and_then(Value::as_str) == Some("Ready")
                    && matches!(
                        c.get("status").and_then(Value::as_str),
                        Some("False") | Some("Unknown")
                    )
            })
        });
    if not_ready {
        return true;
    }
    heartbeat_timeout > Duration::ZERO
        && store
            .get(node_key(node_name).as_bytes())
            .and_then(|e| SchedNode::decode(&e.value).ok())
            .and_then(|n| {
                n.labels
                    .get("tachyk.io/heartbeat-ms")
                    .and_then(|v| v.parse::<u64>().ok())
            })
            .is_some_and(|hb_ms| {
                now_ms > hb_ms
                    && now_ms.saturating_sub(hb_ms) > heartbeat_timeout.as_millis() as u64
            })
}

/// Extracts active unhealthy problem condition names from a K8s Node object and/or heartbeat staleness.
pub fn active_node_problems(
    store: &Store,
    node_name: &str,
    node_obj: &Value,
    heartbeat_timeout: Duration,
    now_ms: u64,
) -> Vec<String> {
    let mut problems = BTreeSet::new();

    if let Some(conds) = node_obj
        .pointer("/status/conditions")
        .and_then(Value::as_array)
    {
        for c in conds {
            let ctype = c.get("type").and_then(Value::as_str).unwrap_or("");
            let status = c.get("status").and_then(Value::as_str).unwrap_or("");
            if ctype == "Ready" {
                if status == "False" || status == "Unknown" {
                    problems.insert("NodeNotReady".to_string());
                }
            } else if !ctype.is_empty() && status == "True" {
                problems.insert(ctype.to_string());
            }
        }
    }

    if let Some(entry) = store.get(node_health_key(node_name).as_bytes())
        && let Ok(report) = serde_json::from_slice::<NodeProblemReport>(&entry.value)
    {
        for c in &report.conditions {
            if c.status == "True" {
                problems.insert(c.condition_type.clone());
            }
        }
    }

    if heartbeat_timeout > Duration::ZERO
        && let Some(entry) = store.get(node_key(node_name).as_bytes())
        && let Ok(sched_node) = SchedNode::decode(&entry.value)
        && let Some(hb_str) = sched_node.labels.get("tachyk.io/heartbeat-ms")
        && let Ok(hb_ms) = hb_str.parse::<u64>()
        && now_ms > hb_ms
        && now_ms.saturating_sub(hb_ms) > heartbeat_timeout.as_millis() as u64
    {
        problems.insert("HeartbeatTimeout".to_string());
    }

    problems.into_iter().collect()
}

fn load_remediation_state(store: &Store, node_name: &str) -> NodeRemediationState {
    store
        .get(remediation_state_key(node_name).as_bytes())
        .and_then(|e| serde_json::from_slice(&e.value).ok())
        .unwrap_or_else(|| NodeRemediationState {
            node_name: node_name.to_string(),
            ..Default::default()
        })
}

fn save_remediation_state(store: &Store, state: &NodeRemediationState) {
    if let Ok(bytes) = serde_json::to_vec(state) {
        let _ = store.put(remediation_state_key(&state.node_name), bytes);
    }
}

fn record_audit(store: &Store, entry: &RemediationAuditEntry) {
    if let Ok(bytes) = serde_json::to_vec(entry) {
        let key = format!(
            "{REMEDIATION_AUDIT_PREFIX}{:016}-{}-{}",
            entry.timestamp_ms,
            entry.node_name,
            entry.stage.as_str()
        );
        let _ = store.put(key, bytes);
    }
}

/// Lists all persisted per-node remediation states.
pub fn list_remediation_states(store: &Store) -> Vec<NodeRemediationState> {
    let mut out = Vec::new();
    for entry in store.list_prefix(REMEDIATION_STATE_PREFIX.as_bytes()) {
        if let Ok(st) = serde_json::from_slice::<NodeRemediationState>(&entry.value) {
            out.push(st);
        }
    }
    out.sort_by(|a, b| a.node_name.cmp(&b.node_name));
    out
}

/// Lists recent remediation audit entries (newest last).
pub fn list_remediation_audit(store: &Store, limit: usize) -> Vec<RemediationAuditEntry> {
    let mut out = Vec::new();
    for entry in store.list_prefix(REMEDIATION_AUDIT_PREFIX.as_bytes()) {
        if let Ok(item) = serde_json::from_slice::<RemediationAuditEntry>(&entry.value) {
            out.push(item);
        }
    }
    out.sort_by_key(|a| a.timestamp_ms);
    if out.len() > limit {
        out.drain(0..out.len() - limit);
    }
    out
}

/// Lists all stored `NodeProblemReport`s.
pub fn list_node_health_reports(store: &Store) -> Vec<NodeProblemReport> {
    let mut out = Vec::new();
    for entry in store.list_prefix(NODE_HEALTH_PREFIX.as_bytes()) {
        if let Ok(rep) = serde_json::from_slice::<NodeProblemReport>(&entry.value) {
            out.push(rep);
        }
    }
    out.sort_by(|a, b| a.node_name.cmp(&b.node_name));
    out
}

/// Automatic Node Remediation Controller holding config and pluggable action hooks.
pub struct NodeRemediationController {
    config: NodeRemediationConfig,
    hook: Arc<dyn RemediationActionHook>,
}

impl NodeRemediationController {
    pub fn new(config: NodeRemediationConfig) -> Self {
        Self {
            config,
            hook: Arc::new(DefaultRemediationHook),
        }
    }

    pub fn with_hook(config: NodeRemediationConfig, hook: Arc<dyn RemediationActionHook>) -> Self {
        Self { config, hook }
    }

    pub fn config(&self) -> &NodeRemediationConfig {
        &self.config
    }

    /// Reconciles all nodes in the store at `now_ms`.
    pub fn reconcile_all_at(
        &self,
        store: &Store,
        now_ms: u64,
        ts_rfc3339: &str,
    ) -> Vec<RemediationOutcome> {
        let mut node_names = Vec::new();
        for entry in store.list_prefix(b"k8s/v1/nodes/_cluster/") {
            let key = String::from_utf8_lossy(&entry.key);
            if let Some(name) = key.strip_prefix("k8s/v1/nodes/_cluster/") {
                node_names.push(name.to_string());
            }
        }
        node_names.sort();
        let mut outcomes = Vec::new();
        for name in node_names {
            if let Some(outcome) =
                self.reconcile_node_at(store, &name, None, self.config.dry_run, now_ms, ts_rfc3339)
            {
                outcomes.push(outcome);
            }
        }
        outcomes
    }

    /// Reconciles a single node, advancing up to `max_stage` (default `Replaced`).
    /// Returns `None` if the node is healthy and already in `Healthy` state.
    pub fn reconcile_node_at(
        &self,
        store: &Store,
        node_name: &str,
        max_stage: Option<RemediationStage>,
        dry_run_override: bool,
        now_ms: u64,
        ts_rfc3339: &str,
    ) -> Option<RemediationOutcome> {
        let k8s_key = format!("k8s/v1/nodes/_cluster/{node_name}");
        let node_obj: Value = store
            .get(k8s_key.as_bytes())
            .and_then(|e| serde_json::from_slice(&e.value).ok())?;

        let dry_run = self.config.dry_run || dry_run_override;
        let cap_stage = max_stage.unwrap_or(RemediationStage::Replaced);
        let mut state = load_remediation_state(store, node_name);
        let prev_stage = state.stage;
        let problems = active_node_problems(
            store,
            node_name,
            &node_obj,
            self.config.heartbeat_timeout,
            now_ms,
        );

        // Case 1: Node is healthy -> handle recovery if previously remediated
        if problems.is_empty() {
            if prev_stage == RemediationStage::Healthy {
                return None;
            }
            let mut actions = Vec::new();
            if !dry_run {
                if self.config.auto_uncordon_on_recovery && state.cordoned_by_controller {
                    uncordon_and_untaint_node(store, node_name);
                    actions.push("uncordoned-and-cleared-unhealthy-taint".to_string());
                }
                state.stage = RemediationStage::Healthy;
                state.cordoned_by_controller = false;
                state.active_problems.clear();
                state.last_transition_ms = now_ms;
                state.last_block_reason = None;
                state.last_message = "node recovered; remediation state cleared".to_string();
                save_remediation_state(store, &state);
                emit_node_event(
                    store,
                    node_name,
                    "tachyk-node-remediation",
                    "Normal",
                    "NodeRecovered",
                    "all node problems cleared; node uncordoned and marked healthy",
                    ts_rfc3339,
                );
                record_remediation_metric(node_name, RemediationStage::Healthy, "recovered");
                record_audit(
                    store,
                    &RemediationAuditEntry {
                        timestamp_ms: now_ms,
                        node_name: node_name.to_string(),
                        stage: RemediationStage::Healthy,
                        action: "recover".to_string(),
                        dry_run: false,
                        outcome: "recovered".to_string(),
                        message: state.last_message.clone(),
                    },
                );
            } else {
                actions.push("[dry-run] would uncordon and mark healthy".to_string());
            }
            return Some(RemediationOutcome {
                node_name: node_name.to_string(),
                previous_stage: prev_stage,
                current_stage: if dry_run {
                    prev_stage
                } else {
                    RemediationStage::Healthy
                },
                dry_run,
                blocked_by: None,
                evicted_pods: Vec::new(),
                blocked_pods: Vec::new(),
                actions_taken: actions,
                message: "node recovered".to_string(),
            });
        }

        // Case 2: Node has active problems -> determine next escalation stage
        let next_stage = match prev_stage {
            RemediationStage::Healthy => RemediationStage::Cordoned,
            RemediationStage::Cordoned => RemediationStage::Drained,
            RemediationStage::Drained => RemediationStage::SelfHealing,
            RemediationStage::SelfHealing => RemediationStage::Replaced,
            RemediationStage::Replaced => {
                return Some(RemediationOutcome {
                    node_name: node_name.to_string(),
                    previous_stage: prev_stage,
                    current_stage: prev_stage,
                    dry_run,
                    blocked_by: None,
                    evicted_pods: Vec::new(),
                    blocked_pods: Vec::new(),
                    actions_taken: Vec::new(),
                    message: "node already reached terminal Replaced stage".to_string(),
                });
            }
        };

        if next_stage > cap_stage {
            return Some(RemediationOutcome {
                node_name: node_name.to_string(),
                previous_stage: prev_stage,
                current_stage: prev_stage,
                dry_run,
                blocked_by: None,
                evicted_pods: Vec::new(),
                blocked_pods: Vec::new(),
                actions_taken: Vec::new(),
                message: format!(
                    "node at stage '{}' (capped by max_stage '{}')",
                    prev_stage.as_str(),
                    cap_stage.as_str()
                ),
            });
        }

        // Safety brake: pause every disruptive stage while the cluster view is unreliable.
        if let Some(brake) = load_brake_state(store)
            && brake.paused
        {
            let reason = RemediationBlockReason::SafetyBrake;
            let msg = format!(
                "remediation for node '{node_name}' paused by safety brake ({}): {}",
                brake.reason, brake.message
            );
            record_remediation_blocked_metric(node_name, reason);
            return Some(RemediationOutcome {
                node_name: node_name.to_string(),
                previous_stage: prev_stage,
                current_stage: prev_stage,
                dry_run,
                blocked_by: Some(reason),
                evicted_pods: Vec::new(),
                blocked_pods: Vec::new(),
                actions_taken: Vec::new(),
                message: msg,
            });
        }

        // Check safety rails: Raft quorum, max-unavailable, cooldown
        if let Some((reason, msg)) =
            self.check_safety_rails(store, node_name, &node_obj, &state, now_ms)
        {
            record_remediation_blocked_metric(node_name, reason);
            if !dry_run {
                state.active_problems = problems;
                state.last_block_reason = Some(reason);
                state.last_message = msg.clone();
                save_remediation_state(store, &state);
                emit_node_event(
                    store,
                    node_name,
                    "tachyk-node-remediation",
                    "Warning",
                    "NodeRemediationBlocked",
                    &msg,
                    ts_rfc3339,
                );
                record_audit(
                    store,
                    &RemediationAuditEntry {
                        timestamp_ms: now_ms,
                        node_name: node_name.to_string(),
                        stage: next_stage,
                        action: next_stage.as_str().to_string(),
                        dry_run: false,
                        outcome: format!("blocked:{}", reason.as_str()),
                        message: msg.clone(),
                    },
                );
            }
            return Some(RemediationOutcome {
                node_name: node_name.to_string(),
                previous_stage: prev_stage,
                current_stage: prev_stage,
                dry_run,
                blocked_by: Some(reason),
                evicted_pods: Vec::new(),
                blocked_pods: Vec::new(),
                actions_taken: Vec::new(),
                message: msg,
            });
        }

        let mut actions = Vec::new();
        let mut evicted_pods = Vec::new();
        let mut blocked_pods = Vec::new();

        match next_stage {
            RemediationStage::Cordoned => {
                if dry_run {
                    actions.push(format!(
                        "[dry-run] would cordon node '{node_name}' and add taint tachyk.dev/unhealthy:NoSchedule"
                    ));
                } else {
                    cordon_and_taint_node(store, node_name);
                    actions.push("cordoned-and-tainted".to_string());
                    state.stage = RemediationStage::Cordoned;
                    state.cordoned_by_controller = true;
                    state.active_problems = problems.clone();
                    state.last_transition_ms = now_ms;
                    state.last_remediation_ms = Some(now_ms);
                    state.last_block_reason = None;
                    state.remediation_attempts += 1;
                    state.last_message = format!("cordoned node due to: {}", problems.join(", "));
                    save_remediation_state(store, &state);
                    emit_node_event(
                        store,
                        node_name,
                        "tachyk-node-remediation",
                        "Warning",
                        "NodeCordoned",
                        &state.last_message,
                        ts_rfc3339,
                    );
                    record_remediation_metric(node_name, RemediationStage::Cordoned, "success");
                    record_audit(
                        store,
                        &RemediationAuditEntry {
                            timestamp_ms: now_ms,
                            node_name: node_name.to_string(),
                            stage: RemediationStage::Cordoned,
                            action: "cordon".to_string(),
                            dry_run: false,
                            outcome: "success".to_string(),
                            message: state.last_message.clone(),
                        },
                    );
                }
            }
            RemediationStage::Drained => {
                let drain_res = drain_node_pods(
                    store,
                    node_name,
                    self.config.drain_grace_period_secs,
                    dry_run,
                    ts_rfc3339,
                );
                evicted_pods = drain_res.evicted;
                blocked_pods = drain_res.blocked_by_pdb;
                if !blocked_pods.is_empty() {
                    let msg = format!(
                        "drain of node '{node_name}' blocked by PodDisruptionBudget for pods: {}",
                        blocked_pods.join(", ")
                    );
                    record_remediation_blocked_metric(
                        node_name,
                        RemediationBlockReason::PodDisruptionBudget,
                    );
                    if !dry_run {
                        state.active_problems = problems;
                        state.last_block_reason = Some(RemediationBlockReason::PodDisruptionBudget);
                        state.last_message = msg.clone();
                        save_remediation_state(store, &state);
                        emit_node_event(
                            store,
                            node_name,
                            "tachyk-node-remediation",
                            "Warning",
                            "NodeDrainBlockedByPDB",
                            &msg,
                            ts_rfc3339,
                        );
                        record_audit(
                            store,
                            &RemediationAuditEntry {
                                timestamp_ms: now_ms,
                                node_name: node_name.to_string(),
                                stage: RemediationStage::Drained,
                                action: "drain".to_string(),
                                dry_run: false,
                                outcome: "blocked:pdb".to_string(),
                                message: msg.clone(),
                            },
                        );
                    }
                    return Some(RemediationOutcome {
                        node_name: node_name.to_string(),
                        previous_stage: prev_stage,
                        current_stage: prev_stage,
                        dry_run,
                        blocked_by: Some(RemediationBlockReason::PodDisruptionBudget),
                        evicted_pods,
                        blocked_pods,
                        actions_taken: actions,
                        message: msg,
                    });
                }
                let msg = if dry_run {
                    format!(
                        "[dry-run] would drain {} pod(s) from node '{node_name}'",
                        evicted_pods.len()
                    )
                } else {
                    format!(
                        "drained {} pod(s) from node '{node_name}'",
                        evicted_pods.len()
                    )
                };
                actions.push(msg.clone());
                if !dry_run {
                    state.stage = RemediationStage::Drained;
                    state.active_problems = problems;
                    state.last_transition_ms = now_ms;
                    state.last_remediation_ms = Some(now_ms);
                    state.last_block_reason = None;
                    state.remediation_attempts += 1;
                    state.last_message = msg.clone();
                    save_remediation_state(store, &state);
                    emit_node_event(
                        store,
                        node_name,
                        "tachyk-node-remediation",
                        "Warning",
                        "NodeDrained",
                        &msg,
                        ts_rfc3339,
                    );
                    record_remediation_metric(node_name, RemediationStage::Drained, "success");
                    record_audit(
                        store,
                        &RemediationAuditEntry {
                            timestamp_ms: now_ms,
                            node_name: node_name.to_string(),
                            stage: RemediationStage::Drained,
                            action: "drain".to_string(),
                            dry_run: false,
                            outcome: "success".to_string(),
                            message: msg,
                        },
                    );
                }
            }
            RemediationStage::SelfHealing => {
                let reason = format!("persistent problems: {}", problems.join(", "));
                if dry_run {
                    actions.push(format!(
                        "[dry-run] would trigger self-heal (runtime restart / reboot signal) for node '{node_name}'"
                    ));
                } else {
                    match self.hook.trigger_self_heal(store, node_name, &reason) {
                        Ok(msg) => {
                            actions.push(msg.clone());
                            state.stage = RemediationStage::SelfHealing;
                            state.active_problems = problems;
                            state.last_transition_ms = now_ms;
                            state.last_remediation_ms = Some(now_ms);
                            state.last_block_reason = None;
                            state.remediation_attempts += 1;
                            state.last_message = msg.clone();
                            save_remediation_state(store, &state);
                            emit_node_event(
                                store,
                                node_name,
                                "tachyk-node-remediation",
                                "Warning",
                                "NodeSelfHealTriggered",
                                &msg,
                                ts_rfc3339,
                            );
                            record_remediation_metric(
                                node_name,
                                RemediationStage::SelfHealing,
                                "success",
                            );
                            record_audit(
                                store,
                                &RemediationAuditEntry {
                                    timestamp_ms: now_ms,
                                    node_name: node_name.to_string(),
                                    stage: RemediationStage::SelfHealing,
                                    action: "self-heal".to_string(),
                                    dry_run: false,
                                    outcome: "success".to_string(),
                                    message: msg,
                                },
                            );
                        }
                        Err(err) => {
                            record_remediation_metric(
                                node_name,
                                RemediationStage::SelfHealing,
                                "error",
                            );
                            return Some(RemediationOutcome {
                                node_name: node_name.to_string(),
                                previous_stage: prev_stage,
                                current_stage: prev_stage,
                                dry_run: false,
                                blocked_by: None,
                                evicted_pods,
                                blocked_pods,
                                actions_taken: actions,
                                message: format!("self-heal failed: {err}"),
                            });
                        }
                    }
                }
            }
            RemediationStage::Replaced => {
                if self.config.provider == RemediationProviderKind::None {
                    let msg = format!(
                        "node replacement skipped for '{node_name}': no remediation provider configured"
                    );
                    record_remediation_blocked_metric(
                        node_name,
                        RemediationBlockReason::ProviderNotConfigured,
                    );
                    return Some(RemediationOutcome {
                        node_name: node_name.to_string(),
                        previous_stage: prev_stage,
                        current_stage: prev_stage,
                        dry_run,
                        blocked_by: Some(RemediationBlockReason::ProviderNotConfigured),
                        evicted_pods,
                        blocked_pods,
                        actions_taken: actions,
                        message: msg,
                    });
                }
                let req = NodeReplacementRequest {
                    node_name: node_name.to_string(),
                    provider: self.config.provider,
                    active_problems: problems.clone(),
                    reason: format!(
                        "node remained unhealthy after self-heal: {}",
                        problems.join(", ")
                    ),
                    idempotency_key: format!("replace-{node_name}-{now_ms}"),
                    dry_run,
                    timestamp_ms: now_ms,
                };
                match self
                    .hook
                    .trigger_replacement(&req, self.config.webhook_url.as_deref())
                {
                    Ok(msg) => {
                        actions.push(msg.clone());
                        if !dry_run {
                            state.stage = RemediationStage::Replaced;
                            state.active_problems = problems;
                            state.last_transition_ms = now_ms;
                            state.last_remediation_ms = Some(now_ms);
                            state.last_block_reason = None;
                            state.remediation_attempts += 1;
                            state.last_message = msg.clone();
                            save_remediation_state(store, &state);
                            emit_node_event(
                                store,
                                node_name,
                                "tachyk-node-remediation",
                                "Warning",
                                "NodeReplacementRequested",
                                &msg,
                                ts_rfc3339,
                            );
                            record_remediation_metric(
                                node_name,
                                RemediationStage::Replaced,
                                "success",
                            );
                            record_audit(
                                store,
                                &RemediationAuditEntry {
                                    timestamp_ms: now_ms,
                                    node_name: node_name.to_string(),
                                    stage: RemediationStage::Replaced,
                                    action: "replace".to_string(),
                                    dry_run: false,
                                    outcome: "success".to_string(),
                                    message: msg,
                                },
                            );
                        } else {
                            emit_node_event(
                                store,
                                node_name,
                                "tachyk-node-remediation",
                                "Normal",
                                "NodeReplacementDryRun",
                                &msg,
                                ts_rfc3339,
                            );
                            record_audit(
                                store,
                                &RemediationAuditEntry {
                                    timestamp_ms: now_ms,
                                    node_name: node_name.to_string(),
                                    stage: RemediationStage::Replaced,
                                    action: "replace".to_string(),
                                    dry_run: true,
                                    outcome: "dry_run".to_string(),
                                    message: msg,
                                },
                            );
                        }
                    }
                    Err(err) => {
                        record_remediation_metric(node_name, RemediationStage::Replaced, "error");
                        return Some(RemediationOutcome {
                            node_name: node_name.to_string(),
                            previous_stage: prev_stage,
                            current_stage: prev_stage,
                            dry_run,
                            blocked_by: None,
                            evicted_pods,
                            blocked_pods,
                            actions_taken: actions,
                            message: format!("replacement hook failed: {err}"),
                        });
                    }
                }
            }
            RemediationStage::Healthy => {}
        }

        Some(RemediationOutcome {
            node_name: node_name.to_string(),
            previous_stage: prev_stage,
            current_stage: if dry_run { prev_stage } else { next_stage },
            dry_run,
            blocked_by: None,
            evicted_pods,
            blocked_pods,
            actions_taken: actions.clone(),
            message: actions.join("; "),
        })
    }

    fn check_safety_rails(
        &self,
        store: &Store,
        node_name: &str,
        target_node_obj: &Value,
        state: &NodeRemediationState,
        now_ms: u64,
    ) -> Option<(RemediationBlockReason, String)> {
        if let Some(last_ms) = state.last_remediation_ms {
            let cooldown_ms = self.config.cooldown.as_millis() as u64;
            if cooldown_ms > 0 && now_ms.saturating_sub(last_ms) < cooldown_ms {
                let remaining_secs = (cooldown_ms - now_ms.saturating_sub(last_ms)).div_ceil(1000);
                return Some((
                    RemediationBlockReason::Cooldown,
                    format!(
                        "remediation for node '{node_name}' blocked by cooldown ({remaining_secs}s remaining)"
                    ),
                ));
            }
        }

        let mut total_nodes: usize = 0;
        let mut other_unavailable: usize = 0;
        let mut total_voters: usize = 0;
        let mut healthy_other_voters: usize = 0;

        for entry in store.list_prefix(b"k8s/v1/nodes/_cluster/") {
            let key = String::from_utf8_lossy(&entry.key);
            let Some(name) = key.strip_prefix("k8s/v1/nodes/_cluster/") else {
                continue;
            };
            let Ok(obj) = serde_json::from_slice::<Value>(&entry.value) else {
                continue;
            };
            total_nodes += 1;
            let voter = is_raft_voter_node(&obj);
            if voter {
                total_voters += 1;
            }
            if name == node_name {
                continue;
            }
            let unsched = obj
                .pointer("/spec/unschedulable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let st = load_remediation_state(store, name);
            let node_in_remediation = st.stage != RemediationStage::Healthy;
            if unsched || node_in_remediation {
                other_unavailable += 1;
            }
            if voter {
                let other_probs =
                    active_node_problems(store, name, &obj, self.config.heartbeat_timeout, now_ms);
                if other_probs.is_empty() && !unsched && !node_in_remediation {
                    healthy_other_voters += 1;
                }
            }
        }

        if is_raft_voter_node(target_node_obj) {
            let quorum = (total_voters / 2) + 1;
            if healthy_other_voters < quorum {
                return Some((
                    RemediationBlockReason::RaftQuorum,
                    format!(
                        "remediation for control-plane/Raft voter '{node_name}' blocked: remaining healthy voters ({healthy_other_voters}) would fall below Raft quorum ({quorum}/{total_voters})"
                    ),
                ));
            }
        }

        let max_unavail = self.config.max_unavailable.effective_limit(total_nodes);
        if state.stage == RemediationStage::Healthy && other_unavailable + 1 > max_unavail {
            return Some((
                RemediationBlockReason::MaxUnavailable,
                format!(
                    "remediation for node '{node_name}' blocked: {other_unavailable} other node(s) already unavailable (max-unavailable={max_unavail})"
                ),
            ));
        }

        None
    }
}

struct DrainResult {
    evicted: Vec<String>,
    blocked_by_pdb: Vec<String>,
}

fn is_daemonset_or_mirror_pod(pod: &Value) -> bool {
    if pod
        .pointer("/metadata/annotations/kubernetes.io~1config.mirror")
        .is_some()
    {
        return true;
    }
    if let Some(owners) = pod
        .pointer("/metadata/ownerReferences")
        .and_then(Value::as_array)
    {
        return owners
            .iter()
            .any(|o| o.get("kind").and_then(Value::as_str) == Some("DaemonSet"));
    }
    false
}

fn drain_node_pods(
    store: &Store,
    node_name: &str,
    grace_period_secs: u64,
    dry_run: bool,
    ts_rfc3339: &str,
) -> DrainResult {
    let mut evicted = Vec::new();
    let mut blocked_by_pdb = Vec::new();

    for entry in store.list_prefix(b"k8s/v1/pods/") {
        let key = String::from_utf8_lossy(&entry.key).into_owned();
        let Ok(pod) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        if pod.pointer("/spec/nodeName").and_then(Value::as_str) != Some(node_name) {
            continue;
        }
        if is_daemonset_or_mirror_pod(&pod) {
            continue;
        }
        let phase = pod
            .pointer("/status/phase")
            .and_then(Value::as_str)
            .unwrap_or("");
        if phase == "Succeeded" || phase == "Failed" {
            continue;
        }
        let ns = pod
            .pointer("/metadata/namespace")
            .and_then(Value::as_str)
            .unwrap_or("default");
        let name = pod
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        if name.is_empty() {
            continue;
        }

        if let Err(_reason) = check_pod_eviction_allowed(store, ns, &pod) {
            blocked_by_pdb.push(format!("{ns}/{name}"));
            continue;
        }

        evicted.push(format!("{ns}/{name}"));
        if !dry_run {
            let mut updated = pod.clone();
            if let Some(meta) = updated.get_mut("metadata").and_then(Value::as_object_mut) {
                meta.insert("deletionTimestamp".to_string(), json!(ts_rfc3339));
                meta.insert(
                    "deletionGracePeriodSeconds".to_string(),
                    json!(grace_period_secs),
                );
            }
            let _ = store.delete(key.as_bytes());
            let sched_key = format!("pods/{ns}/{name}");
            let _ = store.delete(sched_key.as_bytes());
        }
    }

    DrainResult {
        evicted,
        blocked_by_pdb,
    }
}

fn cordon_and_taint_node(store: &Store, node_name: &str) {
    let k8s_key = format!("k8s/v1/nodes/_cluster/{node_name}");
    if let Some(entry) = store.get(k8s_key.as_bytes())
        && let Ok(mut obj) = serde_json::from_slice::<Value>(&entry.value)
    {
        if let Some(root) = obj.as_object_mut() {
            let spec = root.entry("spec").or_insert_with(|| json!({}));
            if let Some(spec_obj) = spec.as_object_mut() {
                spec_obj.insert("unschedulable".to_string(), json!(true));
                let taints = spec_obj.entry("taints").or_insert_with(|| json!([]));
                if let Some(arr) = taints.as_array_mut() {
                    for (key, effect) in [
                        ("node.kubernetes.io/unschedulable", "NoSchedule"),
                        ("tachyk.dev/unhealthy", "NoSchedule"),
                    ] {
                        let exists = arr.iter().any(|t| {
                            t.get("key").and_then(Value::as_str) == Some(key)
                                && t.get("effect").and_then(Value::as_str) == Some(effect)
                        });
                        if !exists {
                            arr.push(json!({ "key": key, "effect": effect }));
                        }
                    }
                }
            }
        }
        if let Ok(bytes) = serde_json::to_vec(&obj) {
            let _ = store.put(k8s_key, bytes);
        }
    }

    let s_key = node_key(node_name);
    if let Some(entry) = store.get(s_key.as_bytes())
        && let Ok(mut snode) = SchedNode::decode(&entry.value)
    {
        for key in ["node.kubernetes.io/unschedulable", "tachyk.dev/unhealthy"] {
            if !snode.taints.iter().any(|t| t.key == key) {
                snode.taints.push(Taint {
                    key: key.to_string(),
                    value: String::new(),
                    effect: TaintEffect::NoSchedule,
                });
            }
        }
        let _ = store.put(s_key, snode.encode().to_vec());
    }
}

fn uncordon_and_untaint_node(store: &Store, node_name: &str) {
    let k8s_key = format!("k8s/v1/nodes/_cluster/{node_name}");
    if let Some(entry) = store.get(k8s_key.as_bytes())
        && let Ok(mut obj) = serde_json::from_slice::<Value>(&entry.value)
    {
        if let Some(spec_obj) = obj.get_mut("spec").and_then(Value::as_object_mut) {
            spec_obj.insert("unschedulable".to_string(), json!(false));
            if let Some(arr) = spec_obj.get_mut("taints").and_then(Value::as_array_mut) {
                arr.retain(|t| {
                    let k = t.get("key").and_then(Value::as_str).unwrap_or("");
                    k != "node.kubernetes.io/unschedulable" && k != "tachyk.dev/unhealthy"
                });
            }
        }
        if let Ok(bytes) = serde_json::to_vec(&obj) {
            let _ = store.put(k8s_key, bytes);
        }
    }

    let s_key = node_key(node_name);
    if let Some(entry) = store.get(s_key.as_bytes())
        && let Ok(mut snode) = SchedNode::decode(&entry.value)
    {
        snode.taints.retain(|t| {
            t.key != "node.kubernetes.io/unschedulable" && t.key != "tachyk.dev/unhealthy"
        });
        let _ = store.put(s_key, snode.encode().to_vec());
    }
}

// Remediation safety brake

/// Raft leader and quorum view published by `tachyk serve` for the remediation brake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaftHealthView {
    /// `standalone` or `raft`.
    pub mode: String,
    /// Local Raft role (`leader`, `follower`, `candidate`) or `standalone`.
    pub role: String,
    /// Whether the cluster currently has a known leader.
    pub has_leader: bool,
    /// Whether this control-plane member can confirm a Raft quorum.
    pub has_quorum: bool,
    /// Publication time in Unix milliseconds.
    pub updated_ms: u64,
}

/// Publishes the local Raft view for the remediation safety brake.
pub fn publish_raft_health_view(store: &Store, view: &RaftHealthView) {
    if let Ok(bytes) = serde_json::to_vec(view) {
        let _ = store.put_local(REMEDIATION_RAFT_VIEW_KEY, bytes);
    }
}

/// Result of the control plane's own reachability probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub target: String,
    pub reachable: bool,
    pub checked_ms: u64,
    pub error: Option<String>,
}

/// Persisted safety-brake state, exposed as the `RemediationPaused` condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationBrakeState {
    /// Condition type, always `RemediationPaused`.
    #[serde(rename = "type")]
    pub condition_type: String,
    /// `True` while remediation is paused, `False` otherwise.
    pub status: String,
    /// Machine-readable reason (`TooManyUnhealthyNodes`, `RaftLeaderMissing`,
    /// `RaftQuorumLost`, `ControlPlaneProbeFailed`, `AwaitingStableRecovery`, `Healthy`).
    pub reason: String,
    pub message: String,
    pub paused: bool,
    pub unhealthy_nodes: usize,
    pub total_nodes: usize,
    pub unhealthy_node_names: Vec<String>,
    /// Reasons currently tripping the brake (empty when conditions are clear).
    pub active_reasons: Vec<String>,
    /// Since when the brake conditions have been continuously clear (Unix ms).
    pub clear_since_ms: Option<u64>,
    pub last_transition_ms: u64,
    pub updated_ms: u64,
}

impl Default for RemediationBrakeState {
    fn default() -> Self {
        Self {
            condition_type: "RemediationPaused".to_string(),
            status: "False".to_string(),
            reason: "Healthy".to_string(),
            message: "remediation safety brake is not engaged".to_string(),
            paused: false,
            unhealthy_nodes: 0,
            total_nodes: 0,
            unhealthy_node_names: Vec::new(),
            active_reasons: Vec::new(),
            clear_since_ms: None,
            last_transition_ms: 0,
            updated_ms: 0,
        }
    }
}

/// Loads the persisted safety-brake state, if the controller has evaluated it.
pub fn load_brake_state(store: &Store) -> Option<RemediationBrakeState> {
    store
        .get(REMEDIATION_BRAKE_KEY.as_bytes())
        .and_then(|e| serde_json::from_slice(&e.value).ok())
}

fn save_brake_state(store: &Store, state: &RemediationBrakeState) {
    if let Ok(bytes) = serde_json::to_vec(state) {
        let _ = store.put(REMEDIATION_BRAKE_KEY, bytes);
    }
}

/// Observation used by the pure brake decision function.
#[derive(Debug, Clone, Default)]
pub struct BrakeObservation {
    pub total_nodes: usize,
    pub unhealthy_nodes: Vec<String>,
    /// `None` when Raft health is unknown (standalone mode).
    pub raft: Option<RaftHealthView>,
    /// `None` when no probe target is configured or no probe has run yet.
    pub probe: Option<ProbeResult>,
}

/// Returns the reasons that trip the brake for `obs` (empty when conditions are clear).
pub fn brake_trip_reasons(max_unhealthy: &MaxUnavailable, obs: &BrakeObservation) -> Vec<String> {
    let mut reasons = Vec::new();
    if let Some(raft) = &obs.raft
        && raft.mode != "standalone"
    {
        if !raft.has_leader {
            reasons.push("raft_leader_missing".to_string());
        }
        if !raft.has_quorum {
            reasons.push("raft_quorum_lost".to_string());
        }
    }
    let unhealthy = obs.unhealthy_nodes.len();
    let too_many = match *max_unhealthy {
        MaxUnavailable::Count(n) => n > 0 && unhealthy >= n,
        MaxUnavailable::Percent(pct) => {
            unhealthy >= MIN_UNHEALTHY_FOR_PERCENT_BRAKE
                && obs.total_nodes > 0
                && (unhealthy >= DEFAULT_UNHEALTHY_COUNT_FLOOR
                    || unhealthy * 100 > obs.total_nodes * pct as usize)
        }
    };
    if too_many {
        reasons.push("too_many_unhealthy_nodes".to_string());
    }
    if let Some(probe) = &obs.probe
        && !probe.reachable
    {
        reasons.push("control_plane_probe_failed".to_string());
    }
    reasons
}

fn brake_reason_name(reasons: &[String]) -> &'static str {
    if reasons.iter().any(|r| r == "raft_leader_missing") {
        "RaftLeaderMissing"
    } else if reasons.iter().any(|r| r == "raft_quorum_lost") {
        "RaftQuorumLost"
    } else if reasons.iter().any(|r| r == "control_plane_probe_failed") {
        "ControlPlaneProbeFailed"
    } else if reasons.iter().any(|r| r == "too_many_unhealthy_nodes") {
        "TooManyUnhealthyNodes"
    } else {
        "Healthy"
    }
}

/// Pure hysteresis step: engages immediately when any reason trips, and releases only
/// after conditions have stayed clear for `clear_hold`.
pub fn next_brake_state(
    prev: &RemediationBrakeState,
    obs: &BrakeObservation,
    trip_reasons: Vec<String>,
    clear_hold: Duration,
    now_ms: u64,
) -> RemediationBrakeState {
    let mut next = prev.clone();
    next.condition_type = "RemediationPaused".to_string();
    next.total_nodes = obs.total_nodes;
    next.unhealthy_nodes = obs.unhealthy_nodes.len();
    next.unhealthy_node_names = obs.unhealthy_nodes.clone();
    next.updated_ms = now_ms;
    let was_paused = prev.paused;
    if !trip_reasons.is_empty() {
        next.paused = true;
        next.status = "True".to_string();
        next.reason = brake_reason_name(&trip_reasons).to_string();
        next.message = format!(
            "automatic node remediation paused ({}): {} of {} node(s) unhealthy",
            trip_reasons.join(", "),
            obs.unhealthy_nodes.len(),
            obs.total_nodes
        );
        next.active_reasons = trip_reasons;
        next.clear_since_ms = None;
    } else if prev.paused {
        let since = prev.clear_since_ms.unwrap_or(now_ms);
        let held = now_ms.saturating_sub(since);
        next.active_reasons.clear();
        if held >= clear_hold.as_millis() as u64 {
            next.paused = false;
            next.status = "False".to_string();
            next.reason = "Healthy".to_string();
            next.message =
                "brake conditions stayed clear for the hysteresis period; remediation resumed"
                    .to_string();
            next.clear_since_ms = None;
        } else {
            next.paused = true;
            next.status = "True".to_string();
            next.reason = "AwaitingStableRecovery".to_string();
            let remaining = (clear_hold.as_millis() as u64 - held).div_ceil(1000);
            next.message = format!(
                "brake conditions cleared; remediation resumes after {remaining}s of stable recovery"
            );
            next.clear_since_ms = Some(since);
        }
    } else {
        next.paused = false;
        next.status = "False".to_string();
        next.reason = "Healthy".to_string();
        next.message = "remediation safety brake is not engaged".to_string();
        next.active_reasons.clear();
        next.clear_since_ms = None;
    }
    if next.paused != was_paused {
        next.last_transition_ms = now_ms;
    }
    next
}

/// Extracts `host:port` from `host:port`, `http://host:port/path`, or `https://host[:port]/path`.
pub fn probe_socket_target(target: &str) -> Result<String, String> {
    let t = target.trim();
    if t.is_empty() {
        return Err("empty probe target".to_string());
    }
    let (rest, default_port) = if let Some(r) = t.strip_prefix("http://") {
        (r, Some("80"))
    } else if let Some(r) = t.strip_prefix("https://") {
        (r, Some("443"))
    } else {
        (t, None)
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(format!("invalid probe target '{target}'"));
    }
    let has_port = if authority.starts_with('[') {
        authority
            .rsplit_once(']')
            .is_some_and(|(_, tail)| tail.starts_with(':'))
    } else {
        authority.matches(':').count() == 1
    };
    if has_port {
        Ok(authority.to_string())
    } else if let Some(port) = default_port {
        Ok(format!("{authority}:{port}"))
    } else {
        Err(format!(
            "invalid probe target '{target}' (expected host:port or http(s):// URL)"
        ))
    }
}

/// Checks whether the control plane itself can open a TCP connection to `target`.
pub async fn probe_reachability(target: &str, timeout: Duration) -> ProbeResult {
    let now = current_time_ms();
    let addr = match probe_socket_target(target) {
        Ok(a) => a,
        Err(e) => {
            return ProbeResult {
                target: target.to_string(),
                reachable: false,
                checked_ms: now,
                error: Some(e),
            };
        }
    };
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr.as_str())).await {
        Ok(Ok(_)) => ProbeResult {
            target: target.to_string(),
            reachable: true,
            checked_ms: current_time_ms(),
            error: None,
        },
        Ok(Err(e)) => ProbeResult {
            target: target.to_string(),
            reachable: false,
            checked_ms: current_time_ms(),
            error: Some(e.to_string()),
        },
        Err(_) => ProbeResult {
            target: target.to_string(),
            reachable: false,
            checked_ms: current_time_ms(),
            error: Some(format!("timed out after {}s", timeout.as_secs())),
        },
    }
}

static BRAKE_PAUSED_GAUGE: LazyLock<Mutex<(u8, String)>> =
    LazyLock::new(|| Mutex::new((0, "none".to_string())));

fn record_brake_metric(state: &RemediationBrakeState) {
    let reason = if state.paused {
        state
            .active_reasons
            .first()
            .cloned()
            .unwrap_or_else(|| "awaiting_stable_recovery".to_string())
    } else {
        "none".to_string()
    };
    *BRAKE_PAUSED_GAUGE.lock() = (u8::from(state.paused), reason);
}

/// Emits a cluster-scoped Kubernetes `v1/Event` for brake transitions.
fn emit_brake_event(store: &Store, event_type: &str, reason: &str, message: &str, ts: &str) {
    let now_ms = current_time_ms();
    let name = format!("tachyk-remediation-brake-{now_ms}");
    let ev = json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {
            "name": name,
            "namespace": "default",
            "creationTimestamp": ts,
        },
        "involvedObject": {
            "apiVersion": "v1",
            "kind": "Namespace",
            "name": "kube-system",
        },
        "reason": reason,
        "message": message,
        "type": event_type,
        "source": { "component": "tachyk-node-remediation" },
        "firstTimestamp": ts,
        "lastTimestamp": ts,
        "count": 1,
    });
    if let Ok(bytes) = serde_json::to_vec(&ev) {
        let _ = store.put(format!("k8s/v1/events/default/{name}"), bytes);
    }
}

impl NodeRemediationController {
    /// Collects the current brake observation from the store.
    pub fn observe_brake(
        &self,
        store: &Store,
        now_ms: u64,
        probe: Option<ProbeResult>,
    ) -> BrakeObservation {
        let mut total_nodes = 0;
        let mut unhealthy = Vec::new();
        for entry in store.list_prefix(b"k8s/v1/nodes/_cluster/") {
            let key = String::from_utf8_lossy(&entry.key);
            let Some(name) = key.strip_prefix("k8s/v1/nodes/_cluster/") else {
                continue;
            };
            let Ok(obj) = serde_json::from_slice::<Value>(&entry.value) else {
                continue;
            };
            total_nodes += 1;
            if node_not_ready_or_stale(store, name, &obj, self.config.heartbeat_timeout, now_ms) {
                unhealthy.push(name.to_string());
            }
        }
        unhealthy.sort();
        let raft = store
            .get(REMEDIATION_RAFT_VIEW_KEY.as_bytes())
            .and_then(|e| serde_json::from_slice::<RaftHealthView>(&e.value).ok());
        BrakeObservation {
            total_nodes,
            unhealthy_nodes: unhealthy,
            raft,
            probe,
        }
    }

    /// Evaluates the safety brake, persists its state, and emits transition events.
    pub fn evaluate_brake_at(
        &self,
        store: &Store,
        now_ms: u64,
        ts_rfc3339: &str,
        probe: Option<ProbeResult>,
    ) -> RemediationBrakeState {
        let obs = self.observe_brake(store, now_ms, probe);
        let reasons = brake_trip_reasons(&self.config.max_unhealthy, &obs);
        let prev = load_brake_state(store).unwrap_or_default();
        let next = next_brake_state(&prev, &obs, reasons, self.config.brake_clear_hold, now_ms);
        if next.paused != prev.paused {
            if next.paused {
                emit_brake_event(
                    store,
                    "Warning",
                    "RemediationPaused",
                    &next.message,
                    ts_rfc3339,
                );
            } else {
                emit_brake_event(
                    store,
                    "Normal",
                    "RemediationResumed",
                    &next.message,
                    ts_rfc3339,
                );
            }
        } else if next.paused
            && next.reason != prev.reason
            && next.reason != "AwaitingStableRecovery"
        {
            emit_brake_event(
                store,
                "Warning",
                "RemediationPaused",
                &next.message,
                ts_rfc3339,
            );
        }
        save_brake_state(store, &next);
        record_brake_metric(&next);
        next
    }
}

/// Spawns the background Node Health Projector + Automatic Node Remediation controller loop.
pub fn spawn_node_remediation_controller(
    store: Arc<Store>,
    config: NodeRemediationConfig,
) -> oneshot::Sender<()> {
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let interval_dur = config.reconcile_interval.max(Duration::from_secs(1));
    let controller = NodeRemediationController::new(config);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval_dur);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        let mut seen_report_ts: BTreeMap<String, u64> = BTreeMap::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                _ = ticker.tick() => {
                    let ts = rfc3339_now();
                    for report in list_node_health_reports(&store) {
                        let prev = seen_report_ts.get(&report.node_name).copied().unwrap_or(0);
                        if report.timestamp_ms > prev {
                            let _ = ingest_node_problem_report(&store, &report, &ts);
                            seen_report_ts.insert(report.node_name.clone(), report.timestamp_ms);
                        }
                    }
                    if controller.config().enabled {
                        let now_ms = current_time_ms();
                        let probe = match controller.config().probe_target.as_deref() {
                            Some(target) if !target.trim().is_empty() => {
                                Some(probe_reachability(target, Duration::from_secs(3)).await)
                            }
                            _ => None,
                        };
                        // Always reconcile: while the brake is paused, reconcile_node_at blocks
                        // every disruptive stage but still handles recovery of healthy nodes.
                        let _ = controller.evaluate_brake_at(&store, now_ms, &ts, probe);
                        let _ = controller.reconcile_all_at(&store, now_ms, &ts);
                    }
                }
            }
        }
    });
    stop_tx
}

// Prometheus Metrics

type RemediationCounterMap = BTreeMap<(String, String, String), u64>;
type RemediationBlockedMap = BTreeMap<(String, String), u64>;

static REMEDIATION_COUNTERS: LazyLock<Mutex<RemediationCounterMap>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));
static REMEDIATION_BLOCKED_COUNTERS: LazyLock<Mutex<RemediationBlockedMap>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

pub fn record_remediation_metric(node: &str, stage: RemediationStage, result: &str) {
    let mut map = REMEDIATION_COUNTERS.lock();
    *map.entry((
        node.to_string(),
        stage.as_str().to_string(),
        result.to_string(),
    ))
    .or_insert(0) += 1;
}

pub fn record_remediation_blocked_metric(node: &str, reason: RemediationBlockReason) {
    let mut map = REMEDIATION_BLOCKED_COUNTERS.lock();
    *map.entry((node.to_string(), reason.as_str().to_string()))
        .or_insert(0) += 1;
}

pub fn render_prometheus_metrics() -> String {
    let mut out = String::new();
    out.push_str(&tachyk_agent::node_problem_detector::render_prometheus_metrics());

    out.push_str("# HELP tachyk_node_remediations_total Cumulative automatic node remediation actions by node, stage, and outcome.\n");
    out.push_str("# TYPE tachyk_node_remediations_total counter\n");
    for ((node, stage, result), count) in REMEDIATION_COUNTERS.lock().iter() {
        let _ = writeln!(
            out,
            r#"tachyk_node_remediations_total{{node="{}",stage="{}",result="{}"}} {}"#,
            escape_label(node),
            escape_label(stage),
            escape_label(result),
            count
        );
    }

    out.push_str("# HELP tachyk_node_remediation_blocked_total Cumulative automatic node remediation actions blocked by safety rails.\n");
    out.push_str("# TYPE tachyk_node_remediation_blocked_total counter\n");
    for ((node, reason), count) in REMEDIATION_BLOCKED_COUNTERS.lock().iter() {
        let _ = writeln!(
            out,
            r#"tachyk_node_remediation_blocked_total{{node="{}",reason="{}"}} {}"#,
            escape_label(node),
            escape_label(reason),
            count
        );
    }

    let (paused, reason) = BRAKE_PAUSED_GAUGE.lock().clone();
    out.push_str("# HELP tachyk_remediation_paused 1 if automatic node remediation is paused by the safety brake, 0 otherwise.\n");
    out.push_str("# TYPE tachyk_remediation_paused gauge\n");
    let _ = writeln!(
        out,
        r#"tachyk_remediation_paused{{reason="{}"}} {}"#,
        escape_label(&reason),
        paused
    );

    out
}

fn escape_label(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use tachyk_agent::node_problem_detector::{
        MockProblemProbeSource, NodeProblemDetector, NodeProblemDetectorConfig,
    };
    use tachyk_store::StoreConfig;

    #[derive(Default)]
    struct MockHook {
        self_heals: StdMutex<Vec<String>>,
        replacements: StdMutex<Vec<NodeReplacementRequest>>,
    }

    impl RemediationActionHook for MockHook {
        fn trigger_self_heal(
            &self,
            _store: &Store,
            node_name: &str,
            _reason: &str,
        ) -> Result<String, String> {
            self.self_heals.lock().unwrap().push(node_name.to_string());
            Ok(format!("mock self-heal triggered for {node_name}"))
        }

        fn trigger_replacement(
            &self,
            req: &NodeReplacementRequest,
            _webhook_url: Option<&str>,
        ) -> Result<String, String> {
            self.replacements.lock().unwrap().push(req.clone());
            Ok(format!(
                "mock replacement ({}) for {}",
                req.provider.as_str(),
                req.node_name
            ))
        }
    }

    fn seed_node(store: &Store, name: &str, voter: bool, ready: bool) {
        let mut labels = serde_json::Map::new();
        if voter {
            labels.insert(
                "node-role.kubernetes.io/control-plane".to_string(),
                json!(""),
            );
        }
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {
                "name": name,
                "labels": labels,
            },
            "spec": {
                "unschedulable": false,
                "taints": [],
            },
            "status": {
                "conditions": [{
                    "type": "Ready",
                    "status": if ready { "True" } else { "False" },
                    "reason": if ready { "KubeletReady" } else { "NodeNotReady" },
                }]
            }
        });
        store
            .put(
                format!("k8s/v1/nodes/_cluster/{name}"),
                serde_json::to_vec(&node).unwrap(),
            )
            .unwrap();
    }

    fn seed_pod(store: &Store, ns: &str, name: &str, node: &str, app_label: &str) {
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": ns,
                "labels": { "app": app_label },
            },
            "spec": { "nodeName": node },
            "status": { "phase": "Running" }
        });
        store
            .put(
                format!("k8s/v1/pods/{ns}/{name}"),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();
    }

    fn seed_blocking_pdb(store: &Store, ns: &str, name: &str, app_label: &str) {
        let pdb = json!({
            "apiVersion": "policy/v1",
            "kind": "PodDisruptionBudget",
            "metadata": { "name": name, "namespace": ns },
            "spec": {
                "minAvailable": 1,
                "selector": { "matchLabels": { "app": app_label } }
            },
            "status": {
                "currentHealthy": 1,
                "desiredHealthy": 1,
                "disruptionsAllowed": 0,
                "expectedPods": 1
            }
        });
        store
            .put(
                format!("k8s/policy/v1/poddisruptionbudgets/{ns}/{name}"),
                serde_json::to_vec(&pdb).unwrap(),
            )
            .unwrap();
    }

    #[test]
    fn full_escalation_pipeline_and_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        seed_node(&store, "worker-1", false, true);
        seed_node(&store, "worker-2", false, true);
        seed_pod(&store, "default", "web-1", "worker-1", "web");

        let mut det = NodeProblemDetector::new("worker-1", NodeProblemDetectorConfig::default());
        let mut src = MockProblemProbeSource::healthy();
        src.proc_mounts = Some("/dev/vda1 / ext4 ro,relatime 0 0\n".to_string());
        let report = det.evaluate_at(&src, 1_000);
        ingest_node_problem_report(&store, &report, "2026-12-28T02:00:00Z").unwrap();

        let node_val: Value =
            serde_json::from_slice(&store.get(b"k8s/v1/nodes/_cluster/worker-1").unwrap().value)
                .unwrap();
        let conds = node_val
            .pointer("/status/conditions")
            .unwrap()
            .as_array()
            .unwrap();
        assert!(conds.iter().any(|c| {
            c.get("type").and_then(Value::as_str) == Some("ReadonlyFilesystem")
                && c.get("status").and_then(Value::as_str) == Some("True")
        }));
        assert!(!store.list_prefix(b"k8s/v1/events/default/").is_empty());

        let hook = Arc::new(MockHook::default());
        let cfg = NodeRemediationConfig {
            enabled: true,
            cooldown: Duration::from_secs(10),
            max_unavailable: MaxUnavailable::Count(1),
            provider: RemediationProviderKind::Hetzner,
            webhook_url: Some("https://remediate.example.invalid/hook".to_string()),
            ..Default::default()
        };
        let ctrl = NodeRemediationController::with_hook(cfg, hook.clone());

        // Stage 1: Cordon
        let o1 = ctrl
            .reconcile_node_at(
                &store,
                "worker-1",
                None,
                false,
                10_000,
                "2026-12-28T02:00:10Z",
            )
            .unwrap();
        assert_eq!(o1.current_stage, RemediationStage::Cordoned);
        let n1: Value =
            serde_json::from_slice(&store.get(b"k8s/v1/nodes/_cluster/worker-1").unwrap().value)
                .unwrap();
        assert_eq!(
            n1.pointer("/spec/unschedulable").and_then(Value::as_bool),
            Some(true)
        );

        // Cooldown blocks immediate escalation 2s later
        let blocked = ctrl
            .reconcile_node_at(
                &store,
                "worker-1",
                None,
                false,
                12_000,
                "2026-12-28T02:00:12Z",
            )
            .unwrap();
        assert_eq!(blocked.blocked_by, Some(RemediationBlockReason::Cooldown));
        assert_eq!(blocked.current_stage, RemediationStage::Cordoned);

        // Stage 2: Drain after cooldown expires
        let o2 = ctrl
            .reconcile_node_at(
                &store,
                "worker-1",
                None,
                false,
                25_000,
                "2026-12-28T02:00:25Z",
            )
            .unwrap();
        assert_eq!(o2.current_stage, RemediationStage::Drained);
        assert_eq!(o2.evicted_pods, vec!["default/web-1".to_string()]);
        assert!(store.get(b"k8s/v1/pods/default/web-1").is_none());

        // Stage 3: Self-Heal
        let o3 = ctrl
            .reconcile_node_at(
                &store,
                "worker-1",
                None,
                false,
                40_000,
                "2026-12-28T02:00:40Z",
            )
            .unwrap();
        assert_eq!(o3.current_stage, RemediationStage::SelfHealing);
        assert_eq!(hook.self_heals.lock().unwrap().len(), 1);

        // Stage 4: Cloud replacement
        let o4 = ctrl
            .reconcile_node_at(
                &store,
                "worker-1",
                None,
                false,
                55_000,
                "2026-12-28T02:00:55Z",
            )
            .unwrap();
        assert_eq!(o4.current_stage, RemediationStage::Replaced);
        assert_eq!(hook.replacements.lock().unwrap().len(), 1);
        assert_eq!(
            hook.replacements.lock().unwrap()[0].provider,
            RemediationProviderKind::Hetzner
        );

        // Recovery clears conditions, uncordons node, and resets state to Healthy
        src.proc_mounts = Some("/dev/vda1 / ext4 rw,relatime 0 0\n".to_string());
        let healed = det.evaluate_at(&src, 70_000);
        ingest_node_problem_report(&store, &healed, "2026-12-28T02:01:10Z").unwrap();
        let o5 = ctrl
            .reconcile_node_at(
                &store,
                "worker-1",
                None,
                false,
                70_000,
                "2026-12-28T02:01:10Z",
            )
            .unwrap();
        assert_eq!(o5.current_stage, RemediationStage::Healthy);
        let n_healed: Value =
            serde_json::from_slice(&store.get(b"k8s/v1/nodes/_cluster/worker-1").unwrap().value)
                .unwrap();
        assert_eq!(
            n_healed
                .pointer("/spec/unschedulable")
                .and_then(Value::as_bool),
            Some(false)
        );
    }

    #[test]
    fn raft_quorum_max_unavailable_pdb_and_dry_run_safety_rails() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        seed_node(&store, "cp-1", true, false);
        seed_node(&store, "cp-2", true, false);
        seed_node(&store, "cp-3", true, true);

        let cfg = NodeRemediationConfig {
            enabled: true,
            cooldown: Duration::ZERO,
            max_unavailable: MaxUnavailable::Count(1),
            ..Default::default()
        };
        let ctrl = NodeRemediationController::new(cfg);
        let quorum_block = ctrl
            .reconcile_node_at(&store, "cp-1", None, false, 10_000, "2026-12-28T02:00:10Z")
            .unwrap();
        assert_eq!(
            quorum_block.blocked_by,
            Some(RemediationBlockReason::RaftQuorum)
        );
        assert_eq!(quorum_block.current_stage, RemediationStage::Healthy);

        seed_node(&store, "worker-1", false, false);
        seed_node(&store, "worker-2", false, false);
        seed_pod(&store, "default", "db-0", "worker-1", "db");
        seed_blocking_pdb(&store, "default", "db-pdb", "db");

        // Dry-run on worker-1 must NOT mutate store
        let dry = ctrl
            .reconcile_node_at(
                &store,
                "worker-1",
                None,
                true,
                10_000,
                "2026-12-28T02:00:10Z",
            )
            .unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.current_stage, RemediationStage::Healthy);
        let w1: Value =
            serde_json::from_slice(&store.get(b"k8s/v1/nodes/_cluster/worker-1").unwrap().value)
                .unwrap();
        assert_eq!(
            w1.pointer("/spec/unschedulable").and_then(Value::as_bool),
            Some(false)
        );

        // Cordon worker-1 for real
        let c1 = ctrl
            .reconcile_node_at(
                &store,
                "worker-1",
                None,
                false,
                10_000,
                "2026-12-28T02:00:10Z",
            )
            .unwrap();
        assert_eq!(c1.current_stage, RemediationStage::Cordoned);

        // worker-2 is now blocked by max-unavailable=1
        let max_block = ctrl
            .reconcile_node_at(
                &store,
                "worker-2",
                None,
                false,
                11_000,
                "2026-12-28T02:00:11Z",
            )
            .unwrap();
        assert_eq!(
            max_block.blocked_by,
            Some(RemediationBlockReason::MaxUnavailable)
        );

        // Draining worker-1 is blocked by PodDisruptionBudget; pod remains intact
        let pdb_block = ctrl
            .reconcile_node_at(
                &store,
                "worker-1",
                None,
                false,
                12_000,
                "2026-12-28T02:00:12Z",
            )
            .unwrap();
        assert_eq!(
            pdb_block.blocked_by,
            Some(RemediationBlockReason::PodDisruptionBudget)
        );
        assert_eq!(pdb_block.blocked_pods, vec!["default/db-0".to_string()]);
        assert!(store.get(b"k8s/v1/pods/default/db-0").is_some());

        let prom = render_prometheus_metrics();
        assert!(prom.contains("tachyk_node_remediations_total"));
        assert!(prom.contains("tachyk_node_remediation_blocked_total"));
    }

    fn obs(total: usize, unhealthy: usize) -> BrakeObservation {
        BrakeObservation {
            total_nodes: total,
            unhealthy_nodes: (0..unhealthy).map(|i| format!("n{i}")).collect(),
            raft: None,
            probe: None,
        }
    }

    #[test]
    fn brake_default_percent_threshold_and_count_floor() {
        let d = MaxUnavailable::Percent(30);
        // Single node failure never trips the brake, even in small clusters.
        assert!(brake_trip_reasons(&d, &obs(1, 1)).is_empty());
        assert!(brake_trip_reasons(&d, &obs(3, 1)).is_empty());
        assert!(brake_trip_reasons(&d, &obs(10, 1)).is_empty());
        // Two of three is more than 30%.
        assert_eq!(
            brake_trip_reasons(&d, &obs(3, 2)),
            vec!["too_many_unhealthy_nodes".to_string()]
        );
        // Exactly 30% does not trip (threshold is "more than"), below the count floor.
        assert!(brake_trip_reasons(&d, &obs(10, 2)).is_empty());
        // Three or more at once always trips in percentage mode.
        assert_eq!(brake_trip_reasons(&d, &obs(20, 3)).len(), 1);
        assert_eq!(brake_trip_reasons(&d, &obs(10, 4)).len(), 1);
    }

    #[test]
    fn brake_count_threshold() {
        let c = MaxUnavailable::Count(2);
        assert!(brake_trip_reasons(&c, &obs(5, 1)).is_empty());
        assert_eq!(brake_trip_reasons(&c, &obs(5, 2)).len(), 1);
        // Count 0 disables the unhealthy-fraction check.
        assert!(brake_trip_reasons(&MaxUnavailable::Count(0), &obs(5, 5)).is_empty());
    }

    #[test]
    fn brake_raft_and_probe_reasons() {
        let d = MaxUnavailable::Percent(30);
        let mut o = obs(3, 0);
        o.raft = Some(RaftHealthView {
            mode: "raft".into(),
            role: "candidate".into(),
            has_leader: false,
            has_quorum: false,
            updated_ms: 0,
        });
        assert_eq!(
            brake_trip_reasons(&d, &o),
            vec![
                "raft_leader_missing".to_string(),
                "raft_quorum_lost".to_string()
            ]
        );
        o.raft = Some(RaftHealthView {
            mode: "standalone".into(),
            role: "standalone".into(),
            has_leader: true,
            has_quorum: true,
            updated_ms: 0,
        });
        assert!(brake_trip_reasons(&d, &o).is_empty());
        o.probe = Some(ProbeResult {
            target: "probe.example:443".into(),
            reachable: false,
            checked_ms: 0,
            error: Some("unreachable".into()),
        });
        assert_eq!(
            brake_trip_reasons(&d, &o),
            vec!["control_plane_probe_failed".to_string()]
        );
    }

    #[test]
    fn brake_hysteresis_engages_immediately_and_releases_after_hold() {
        let hold = Duration::from_secs(60);
        let clear = obs(4, 0);
        let bad = obs(4, 3);
        let trip = vec!["too_many_unhealthy_nodes".to_string()];
        let s0 = RemediationBrakeState::default();
        let s1 = next_brake_state(&s0, &bad, trip.clone(), hold, 1_000);
        assert!(s1.paused);
        assert_eq!(s1.status, "True");
        assert_eq!(s1.reason, "TooManyUnhealthyNodes");
        // Conditions clear, but hold not elapsed: stays paused.
        let s2 = next_brake_state(&s1, &clear, vec![], hold, 2_000);
        assert!(s2.paused);
        assert_eq!(s2.reason, "AwaitingStableRecovery");
        let s3 = next_brake_state(&s2, &clear, vec![], hold, 2_000 + 59_000);
        assert!(s3.paused);
        // Relapse during the hold restarts the hold timer.
        let s4 = next_brake_state(&s3, &bad, trip.clone(), hold, 70_000);
        assert!(s4.paused);
        assert_eq!(s4.clear_since_ms, None);
        let s5 = next_brake_state(&s4, &clear, vec![], hold, 80_000);
        assert!(s5.paused);
        let s6 = next_brake_state(&s5, &clear, vec![], hold, 140_000);
        assert!(!s6.paused);
        assert_eq!(s6.status, "False");
        assert_eq!(s6.reason, "Healthy");
    }

    #[test]
    fn probe_target_parsing() {
        assert_eq!(probe_socket_target("10.0.0.1:443").unwrap(), "10.0.0.1:443");
        assert_eq!(
            probe_socket_target("https://probe.example/health").unwrap(),
            "probe.example:443"
        );
        assert_eq!(
            probe_socket_target("http://probe.example:8080/").unwrap(),
            "probe.example:8080"
        );
        assert_eq!(probe_socket_target("[::1]:6443").unwrap(), "[::1]:6443");
        assert!(probe_socket_target("probe.example").is_err());
        assert!(probe_socket_target("").is_err());
    }

    fn node_unschedulable(store: &Store, name: &str) -> bool {
        store
            .get(format!("k8s/v1/nodes/_cluster/{name}").as_bytes())
            .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
            .and_then(|v| v.pointer("/spec/unschedulable").and_then(Value::as_bool))
            .unwrap_or(false)
    }

    #[test]
    fn brake_blocks_remediation_when_many_nodes_fail_and_allows_single_failure() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let cfg = NodeRemediationConfig {
            enabled: true,
            cooldown: Duration::ZERO,
            max_unavailable: MaxUnavailable::Count(10),
            brake_clear_hold: Duration::from_secs(30),
            ..Default::default()
        };
        let ctrl = NodeRemediationController::new(cfg);

        // Single failure in a four-node cluster: remediation proceeds.
        for n in ["a", "b", "c"] {
            seed_node(&store, n, false, true);
        }
        seed_node(&store, "d", false, false);
        let b = ctrl.evaluate_brake_at(&store, 10_000, "2026-12-29T00:00:00Z", None);
        assert!(!b.paused);
        let out = ctrl.reconcile_all_at(&store, 10_000, "2026-12-29T00:00:00Z");
        assert!(
            out.iter()
                .any(|o| o.node_name == "d" && o.current_stage == RemediationStage::Cordoned)
        );
        assert!(node_unschedulable(&store, "d"));

        // Three of four nodes fail at once: brake engages, nothing is cordoned.
        let dir2 = tempfile::tempdir().unwrap();
        let store2 = Store::open(dir2.path(), StoreConfig::default()).unwrap();
        seed_node(&store2, "a", false, true);
        for n in ["b", "c", "d"] {
            seed_node(&store2, n, false, false);
        }
        let b = ctrl.evaluate_brake_at(&store2, 10_000, "2026-12-29T00:00:00Z", None);
        assert!(b.paused);
        assert_eq!(b.reason, "TooManyUnhealthyNodes");
        assert_eq!(b.unhealthy_nodes, 3);
        let out = ctrl.reconcile_all_at(&store2, 10_000, "2026-12-29T00:00:00Z");
        assert_eq!(out.len(), 3);
        assert!(
            out.iter()
                .all(|o| o.blocked_by == Some(RemediationBlockReason::SafetyBrake))
        );
        for n in ["b", "c", "d"] {
            assert!(!node_unschedulable(&store2, n), "{n} must not be cordoned");
        }
        let events: Vec<Value> = store2
            .list_prefix(b"k8s/v1/events/default/")
            .iter()
            .filter_map(|e| serde_json::from_slice(&e.value).ok())
            .collect();
        assert!(events.iter().any(|e| e["reason"] == "RemediationPaused"));
        assert!(
            render_prometheus_metrics()
                .contains("tachyk_remediation_paused{reason=\"too_many_unhealthy_nodes\"} 1")
        );

        // Recovery: nodes healthy again, brake releases only after the hold.
        for n in ["b", "c", "d"] {
            seed_node(&store2, n, false, true);
        }
        let b = ctrl.evaluate_brake_at(&store2, 20_000, "2026-12-29T00:00:10Z", None);
        assert!(b.paused);
        let b = ctrl.evaluate_brake_at(&store2, 50_001, "2026-12-29T00:00:40Z", None);
        assert!(!b.paused);
        let events: Vec<Value> = store2
            .list_prefix(b"k8s/v1/events/default/")
            .iter()
            .filter_map(|e| serde_json::from_slice(&e.value).ok())
            .collect();
        assert!(events.iter().any(|e| e["reason"] == "RemediationResumed"));
    }
}
