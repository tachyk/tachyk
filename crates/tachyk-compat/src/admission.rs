//! Kubernetes Admission Webhooks and in-process CEL ValidatingAdmissionPolicy engine.
//!
//! Supports:
//! - `admissionregistration.k8s.io/v1` `ValidatingWebhookConfiguration`
//! - `admissionregistration.k8s.io/v1` `MutatingWebhookConfiguration`
//! - `admissionregistration.k8s.io/v1` `ValidatingAdmissionPolicy`
//! - Zero-external-runtime in-process CEL evaluator
//! - RFC 6902 JSONPatch application for mutating admission responses

use base64::Engine;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tachyk_store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const ADMISSION_GROUP: &str = "admissionregistration.k8s.io";
pub const ADMISSION_GROUP_VERSION: &str = "admissionregistration.k8s.io/v1";
pub const VALIDATING_WEBHOOK_PLURAL: &str = "validatingwebhookconfigurations";
pub const MUTATING_WEBHOOK_PLURAL: &str = "mutatingwebhookconfigurations";
pub const VALIDATING_POLICY_PLURAL: &str = "validatingadmissionpolicies";
pub const VALIDATING_POLICY_BINDING_PLURAL: &str = "validatingadmissionpolicybindings";
pub const ADMISSION_BETA_GROUP_VERSION: &str = "admissionregistration.k8s.io/v1beta1";
pub const MUTATING_POLICY_PLURAL: &str = "mutatingadmissionpolicies";
pub const MUTATING_POLICY_BINDING_PLURAL: &str = "mutatingadmissionpolicybindings";

const DEFAULT_WEBHOOK_TIMEOUT_SECS: u64 = 10;

/// Admission operation type matching Kubernetes `admission.k8s.io/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionOperation {
    Create,
    Update,
    Delete,
    Connect,
}

impl AdmissionOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "CREATE",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
            Self::Connect => "CONNECT",
        }
    }
}

/// Request context passed into admission evaluation.
#[derive(Debug, Clone)]
pub struct AdmissionRequest {
    pub uid: String,
    pub operation: AdmissionOperation,
    pub group: String,
    pub version: String,
    pub resource: String,
    pub namespace: Option<String>,
    pub name: String,
    pub object: Value,
    pub old_object: Option<Value>,
    /// Authenticated caller identity forwarded to admission webhooks and CEL policies.
    /// Never populated with a hardcoded privileged identity.
    pub user_info: AdmissionUserInfo,
}

/// Kubernetes AdmissionRequest userInfo for the authenticated caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionUserInfo {
    pub username: String,
    pub uid: String,
    pub groups: Vec<String>,
    pub extra: BTreeMap<String, Vec<String>>,
}

impl Default for AdmissionUserInfo {
    /// Requests without a resolved caller are treated as anonymous, never as an administrator.
    fn default() -> Self {
        Self {
            username: "system:anonymous".to_string(),
            uid: String::new(),
            groups: vec!["system:unauthenticated".to_string()],
            extra: BTreeMap::new(),
        }
    }
}

impl AdmissionUserInfo {
    pub fn new(username: impl Into<String>, groups: Vec<String>) -> Self {
        Self {
            username: username.into(),
            uid: String::new(),
            groups,
            extra: BTreeMap::new(),
        }
    }

    fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("username".into(), Value::String(self.username.clone()));
        if !self.uid.is_empty() {
            m.insert("uid".into(), Value::String(self.uid.clone()));
        }
        m.insert(
            "groups".into(),
            Value::Array(self.groups.iter().cloned().map(Value::String).collect()),
        );
        if !self.extra.is_empty() {
            let extra: Map<String, Value> = self
                .extra
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        Value::Array(v.iter().cloned().map(Value::String).collect()),
                    )
                })
                .collect();
            m.insert("extra".into(), Value::Object(extra));
        }
        Value::Object(m)
    }

    fn to_cel(&self) -> CelValue {
        let mut m = BTreeMap::new();
        m.insert(
            "username".to_string(),
            CelValue::String(self.username.clone()),
        );
        m.insert("uid".to_string(), CelValue::String(self.uid.clone()));
        m.insert(
            "groups".to_string(),
            CelValue::List(
                self.groups
                    .iter()
                    .map(|g| CelValue::String(g.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "extra".to_string(),
            CelValue::Map(
                self.extra
                    .iter()
                    .map(|(k, values)| {
                        (
                            k.clone(),
                            CelValue::List(values.iter().cloned().map(CelValue::String).collect()),
                        )
                    })
                    .collect(),
            ),
        );
        CelValue::Map(m)
    }
}

/// Result of running the admission chain (mutating + validating).
#[derive(Debug, Clone, PartialEq)]
pub enum AdmissionDecision {
    Allow {
        mutated_object: Value,
    },
    Deny {
        message: String,
        status_code: u16,
        reason: String,
    },
}

impl AdmissionDecision {
    fn deny_forbidden(message: String) -> Self {
        Self::Deny {
            message,
            status_code: 403,
            reason: "Forbidden".to_string(),
        }
    }

    fn deny_internal(message: String) -> Self {
        Self::Deny {
            message,
            status_code: 500,
            reason: "InternalError".to_string(),
        }
    }

    fn deny_policy(message: String, rule_reason: Option<&str>) -> Self {
        let (status_code, reason) = match rule_reason {
            Some("Unauthorized") => (401, "Unauthorized"),
            Some("Forbidden") => (403, "Forbidden"),
            Some("BadRequest") => (400, "BadRequest"),
            Some("Invalid") | None | Some("") => (422, "Invalid"),
            Some(other) => (422, other),
        };
        Self::Deny {
            message,
            status_code,
            reason: reason.to_string(),
        }
    }
}

fn value_matches_label_selector(labels: &Map<String, Value>, selector: &Value) -> bool {
    let Some(sel_obj) = selector.as_object() else {
        return true;
    };
    if sel_obj.is_empty() {
        return true;
    }
    if let Some(ml) = sel_obj.get("matchLabels").and_then(Value::as_object) {
        for (k, v) in ml {
            if labels.get(k).and_then(Value::as_str) != v.as_str() {
                return false;
            }
        }
    }
    if let Some(exprs) = sel_obj.get("matchExpressions").and_then(Value::as_array) {
        for expr in exprs {
            let Some(key) = expr.get("key").and_then(Value::as_str) else {
                continue;
            };
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            let vals: Vec<&str> = expr
                .get("values")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let actual = labels.get(key).and_then(Value::as_str);
            let ok = match op {
                "In" => actual.is_some_and(|v| vals.contains(&v)),
                "NotIn" => actual.is_none_or(|v| !vals.contains(&v)),
                "Exists" => actual.is_some(),
                "DoesNotExist" => actual.is_none(),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
    }
    true
}

fn selector_is_non_empty(sel: Option<&Value>) -> bool {
    let Some(obj) = sel.and_then(Value::as_object) else {
        return false;
    };
    let has_ml = obj
        .get("matchLabels")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty());
    let has_me = obj
        .get("matchExpressions")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    has_ml || has_me
}

/// Rule matching Kubernetes resource operations for webhooks and policies.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleWithOperations {
    #[serde(default)]
    pub api_groups: Vec<String>,
    #[serde(default)]
    pub api_versions: Vec<String>,
    #[serde(default)]
    pub operations: Vec<String>,
    #[serde(default)]
    pub resources: Vec<String>,
}

impl RuleWithOperations {
    pub fn matches(&self, req: &AdmissionRequest) -> bool {
        let group_ok = self.api_groups.is_empty()
            || self.api_groups.iter().any(|g| g == "*" || g == &req.group);
        let version_ok = self.api_versions.is_empty()
            || self
                .api_versions
                .iter()
                .any(|v| v == "*" || v == &req.version);
        let op_ok = self.operations.is_empty()
            || self
                .operations
                .iter()
                .any(|o| o == "*" || o.eq_ignore_ascii_case(req.operation.as_str()));
        let (req_base, req_sub) = req
            .resource
            .split_once('/')
            .unwrap_or((req.resource.as_str(), ""));
        let res_ok = self.resources.is_empty()
            || self.resources.iter().any(|r| {
                if r == "*" || r == "*/*" || r == &req.resource {
                    return true;
                }
                if let Some((base, sub)) = r.split_once('/') {
                    let base_ok = base == "*" || base == req_base;
                    let sub_ok = sub == "*" || sub == req_sub;
                    return base_ok && sub_ok;
                }
                false
            });
        group_ok && version_ok && op_ok && res_ok
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookServiceReference {
    pub namespace: String,
    pub name: String,
    pub path: Option<String>,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookClientConfig {
    pub url: Option<String>,
    pub service: Option<WebhookServiceReference>,
    pub ca_bundle: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookConfig {
    pub name: String,
    #[serde(default)]
    pub rules: Vec<RuleWithOperations>,
    #[serde(default)]
    pub client_config: WebhookClientConfig,
    pub failure_policy: Option<String>,
    pub timeout_seconds: Option<u64>,
    #[serde(default)]
    pub admission_review_versions: Vec<String>,
    pub namespace_selector: Option<Value>,
    pub object_selector: Option<Value>,
    pub side_effects: Option<String>,
    pub match_policy: Option<String>,
    pub reinvocation_policy: Option<String>,
    #[serde(default)]
    pub match_conditions: Vec<WebhookMatchCondition>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookMatchCondition {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub expression: String,
}

impl WebhookConfig {
    fn fail_open(&self) -> bool {
        self.failure_policy
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("Ignore"))
    }

    fn matches_with_store(&self, req: &AdmissionRequest, store: Option<&Store>) -> bool {
        if self.rules.is_empty() || !self.rules.iter().any(|r| r.matches(req)) {
            return false;
        }
        // Check namespaceSelector if configured and non-empty.
        // Per Kubernetes admission semantics:
        // - For Namespace objects themselves, match against the Namespace object's own labels.
        // - For other cluster-scoped objects (namespace is None), namespaceSelector does not exclude them.
        if selector_is_non_empty(self.namespace_selector.as_ref())
            && let Some(sel) = self.namespace_selector.as_ref()
        {
            if req.group.is_empty() && req.resource == "namespaces" {
                let target_obj = if req.operation == AdmissionOperation::Delete {
                    req.old_object.as_ref().unwrap_or(&req.object)
                } else {
                    &req.object
                };
                let mut ns_labels = Map::new();
                ns_labels.insert(
                    "kubernetes.io/metadata.name".to_string(),
                    Value::String(req.name.clone()),
                );
                if let Some(lbls) = target_obj
                    .get("metadata")
                    .and_then(|m| m.get("labels"))
                    .and_then(Value::as_object)
                {
                    for (k, v) in lbls {
                        ns_labels.insert(k.clone(), v.clone());
                    }
                }
                if !value_matches_label_selector(&ns_labels, sel) {
                    return false;
                }
            } else if let Some(ns_name) = req.namespace.as_deref().filter(|s| !s.is_empty()) {
                let mut ns_labels = Map::new();
                ns_labels.insert(
                    "kubernetes.io/metadata.name".to_string(),
                    Value::String(ns_name.to_string()),
                );
                if let Some(st) = store {
                    let ns_key = format!("k8s/v1/namespaces/_cluster/{ns_name}");
                    if let Some(entry) = st.get(ns_key.as_bytes())
                        && let Ok(ns_obj) = serde_json::from_slice::<Value>(&entry.value)
                        && let Some(lbls) = ns_obj
                            .get("metadata")
                            .and_then(|m| m.get("labels"))
                            .and_then(Value::as_object)
                    {
                        for (k, v) in lbls {
                            ns_labels.insert(k.clone(), v.clone());
                        }
                    }
                }
                if !value_matches_label_selector(&ns_labels, sel) {
                    return false;
                }
            }
        }
        // Check objectSelector if configured and non-empty.
        if selector_is_non_empty(self.object_selector.as_ref()) {
            let Some(sel) = self.object_selector.as_ref() else {
                return false;
            };
            let target_obj = if req.operation == AdmissionOperation::Delete {
                req.old_object.as_ref().unwrap_or(&req.object)
            } else {
                &req.object
            };
            let empty_map = Map::new();
            let obj_labels = target_obj
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(Value::as_object)
                .unwrap_or(&empty_map);
            if !value_matches_label_selector(obj_labels, sel) {
                return false;
            }
        }
        if !self.match_conditions.is_empty() {
            let env = CelEnv::from_request(req);
            for mc in &self.match_conditions {
                match eval_cel(&mc.expression, &env) {
                    Ok(CelValue::Bool(true)) => {}
                    Ok(CelValue::Bool(false)) => return false,
                    _ => {
                        if !self.fail_open() {
                            return true;
                        }
                        return false;
                    }
                }
            }
        }
        true
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatingWebhookConfiguration {
    pub name: String,
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutatingWebhookConfiguration {
    pub name: String,
    #[serde(default)]
    pub webhooks: Vec<WebhookConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyValidation {
    pub expression: String,
    pub message: Option<String>,
    pub message_expression: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchConstraints {
    #[serde(default)]
    pub resource_rules: Vec<RuleWithOperations>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyVariable {
    pub name: String,
    pub expression: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatingAdmissionPolicy {
    pub name: String,
    #[serde(default)]
    pub failure_policy: Option<String>,
    #[serde(default)]
    pub match_constraints: MatchConstraints,
    #[serde(default)]
    pub validations: Vec<PolicyValidation>,
    #[serde(default)]
    pub variables: Vec<PolicyVariable>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatingAdmissionPolicyBinding {
    pub name: String,
    pub policy_name: String,
    #[serde(default)]
    pub validation_actions: Vec<String>,
    #[serde(default)]
    pub namespace_selector: Option<Value>,
    #[serde(default)]
    pub object_selector: Option<Value>,
    #[serde(default)]
    pub match_constraints: MatchConstraints,
}

impl ValidatingAdmissionPolicyBinding {
    fn denies(&self) -> bool {
        self.validation_actions.is_empty()
            || self
                .validation_actions
                .iter()
                .any(|a| a.eq_ignore_ascii_case("Deny"))
    }

    fn matches(&self, req: &AdmissionRequest, store: Option<&Store>) -> bool {
        if !self.match_constraints.resource_rules.is_empty()
            && !self
                .match_constraints
                .resource_rules
                .iter()
                .any(|r| r.matches(req))
        {
            return false;
        }
        if selector_is_non_empty(self.namespace_selector.as_ref()) {
            let Some(sel) = self.namespace_selector.as_ref() else {
                return false;
            };
            let Some(ns_name) = req.namespace.as_deref().filter(|s| !s.is_empty()) else {
                return false;
            };
            let mut ns_labels = Map::new();
            ns_labels.insert(
                "kubernetes.io/metadata.name".to_string(),
                Value::String(ns_name.to_string()),
            );
            if let Some(st) = store {
                let ns_key = format!("k8s/v1/namespaces/_cluster/{ns_name}");
                if let Some(entry) = st.get(ns_key.as_bytes())
                    && let Ok(ns_obj) = serde_json::from_slice::<Value>(&entry.value)
                    && let Some(lbls) = ns_obj
                        .get("metadata")
                        .and_then(|m| m.get("labels"))
                        .and_then(Value::as_object)
                {
                    for (k, v) in lbls {
                        ns_labels.insert(k.clone(), v.clone());
                    }
                }
            }
            if !value_matches_label_selector(&ns_labels, sel) {
                return false;
            }
        }
        if selector_is_non_empty(self.object_selector.as_ref()) {
            let Some(sel) = self.object_selector.as_ref() else {
                return false;
            };
            let obj_labels = req
                .object
                .get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            if !value_matches_label_selector(&obj_labels, sel) {
                return false;
            }
        }
        true
    }
}

impl ValidatingAdmissionPolicy {
    fn matches(&self, req: &AdmissionRequest) -> bool {
        if self.match_constraints.resource_rules.is_empty() {
            return false;
        }
        self.match_constraints
            .resource_rules
            .iter()
            .any(|r| r.matches(req))
    }

    fn fail_open(&self) -> bool {
        self.failure_policy
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("Ignore"))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyMutation {
    pub patch_type: String,
    pub apply_configuration_expr: Option<String>,
    pub apply_configuration_value: Option<Value>,
    pub json_patch_expr: Option<String>,
    pub json_patch_ops: Option<Vec<Value>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutatingAdmissionPolicy {
    pub name: String,
    #[serde(default)]
    pub failure_policy: Option<String>,
    #[serde(default)]
    pub match_constraints: MatchConstraints,
    #[serde(default)]
    pub mutations: Vec<PolicyMutation>,
}

impl MutatingAdmissionPolicy {
    fn matches(&self, req: &AdmissionRequest) -> bool {
        if self.match_constraints.resource_rules.is_empty() {
            return false;
        }
        self.match_constraints
            .resource_rules
            .iter()
            .any(|r| r.matches(req))
    }

    fn fail_open(&self) -> bool {
        self.failure_policy
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("Ignore"))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutatingAdmissionPolicyBinding {
    pub name: String,
    pub policy_name: String,
    #[serde(default)]
    pub match_constraints: MatchConstraints,
}

impl MutatingAdmissionPolicyBinding {
    fn matches(&self, req: &AdmissionRequest) -> bool {
        if self.match_constraints.resource_rules.is_empty() {
            return true;
        }
        self.match_constraints
            .resource_rules
            .iter()
            .any(|r| r.matches(req))
    }
}

/// Thread-safe registry of active admission webhooks and CEL policies.
#[derive(Default)]
pub struct AdmissionRegistry {
    validating_webhooks: RwLock<BTreeMap<String, ValidatingWebhookConfiguration>>,
    mutating_webhooks: RwLock<BTreeMap<String, MutatingWebhookConfiguration>>,
    validating_policies: RwLock<BTreeMap<String, ValidatingAdmissionPolicy>>,
    validating_bindings: RwLock<BTreeMap<String, ValidatingAdmissionPolicyBinding>>,
    mutating_policies: RwLock<BTreeMap<String, MutatingAdmissionPolicy>>,
    mutating_bindings: RwLock<BTreeMap<String, MutatingAdmissionPolicyBinding>>,
}

impl AdmissionRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Hydrates all persisted `admissionregistration.k8s.io/v1` objects from the store.
    pub fn load_from_store(&self, store: &Store) {
        let prefixes = [
            (
                VALIDATING_WEBHOOK_PLURAL,
                format!("k8s/{ADMISSION_GROUP_VERSION}/{VALIDATING_WEBHOOK_PLURAL}/"),
            ),
            (
                MUTATING_WEBHOOK_PLURAL,
                format!("k8s/{ADMISSION_GROUP_VERSION}/{MUTATING_WEBHOOK_PLURAL}/"),
            ),
            (
                VALIDATING_POLICY_PLURAL,
                format!("k8s/{ADMISSION_GROUP_VERSION}/{VALIDATING_POLICY_PLURAL}/"),
            ),
            (
                VALIDATING_POLICY_BINDING_PLURAL,
                format!("k8s/{ADMISSION_GROUP_VERSION}/{VALIDATING_POLICY_BINDING_PLURAL}/"),
            ),
            (
                MUTATING_POLICY_PLURAL,
                format!("k8s/{ADMISSION_GROUP_VERSION}/{MUTATING_POLICY_PLURAL}/"),
            ),
            (
                MUTATING_POLICY_BINDING_PLURAL,
                format!("k8s/{ADMISSION_GROUP_VERSION}/{MUTATING_POLICY_BINDING_PLURAL}/"),
            ),
            (
                MUTATING_POLICY_PLURAL,
                format!("k8s/{ADMISSION_BETA_GROUP_VERSION}/{MUTATING_POLICY_PLURAL}/"),
            ),
            (
                MUTATING_POLICY_BINDING_PLURAL,
                format!("k8s/{ADMISSION_BETA_GROUP_VERSION}/{MUTATING_POLICY_BINDING_PLURAL}/"),
            ),
        ];
        for (plural, prefix) in prefixes {
            for entry in store.list_prefix(prefix.as_bytes()) {
                if let Ok(obj) = serde_json::from_slice::<Value>(&entry.value) {
                    let _ = self.upsert_from_object(plural, &obj);
                }
            }
        }
    }

    /// Registers or updates a webhook configuration or policy from its JSON representation.
    pub fn upsert_from_object(&self, plural: &str, obj: &Value) -> Result<(), String> {
        let name = obj
            .get("metadata")
            .and_then(|m| m.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "metadata.name is required".to_string())?
            .to_string();

        match plural {
            VALIDATING_WEBHOOK_PLURAL => {
                let webhooks = parse_webhooks(obj)?;
                self.validating_webhooks.write().insert(
                    name.clone(),
                    ValidatingWebhookConfiguration { name, webhooks },
                );
                Ok(())
            }
            MUTATING_WEBHOOK_PLURAL => {
                let webhooks = parse_webhooks(obj)?;
                self.mutating_webhooks.write().insert(
                    name.clone(),
                    MutatingWebhookConfiguration { name, webhooks },
                );
                Ok(())
            }
            VALIDATING_POLICY_PLURAL => {
                let policy = parse_validating_policy(&name, obj)?;
                self.validating_policies.write().insert(name, policy);
                Ok(())
            }
            VALIDATING_POLICY_BINDING_PLURAL => {
                let binding = parse_validating_policy_binding(&name, obj)?;
                self.validating_bindings.write().insert(name, binding);
                Ok(())
            }
            MUTATING_POLICY_PLURAL => {
                let policy = parse_mutating_policy(&name, obj)?;
                self.mutating_policies.write().insert(name, policy);
                Ok(())
            }
            MUTATING_POLICY_BINDING_PLURAL => {
                let binding = parse_mutating_policy_binding(&name, obj)?;
                self.mutating_bindings.write().insert(name, binding);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Removes a webhook configuration or policy by plural and name.
    pub fn remove_by_name(&self, plural: &str, name: &str) {
        match plural {
            VALIDATING_WEBHOOK_PLURAL => {
                self.validating_webhooks.write().remove(name);
            }
            MUTATING_WEBHOOK_PLURAL => {
                self.mutating_webhooks.write().remove(name);
            }
            VALIDATING_POLICY_PLURAL => {
                self.validating_policies.write().remove(name);
            }
            VALIDATING_POLICY_BINDING_PLURAL => {
                self.validating_bindings.write().remove(name);
            }
            MUTATING_POLICY_PLURAL => {
                self.mutating_policies.write().remove(name);
            }
            MUTATING_POLICY_BINDING_PLURAL => {
                self.mutating_bindings.write().remove(name);
            }
            _ => {}
        }
    }

    /// Runs mutating webhooks, then validating webhooks, then `ValidatingAdmissionPolicy` CEL rules.
    pub async fn admit(&self, req: AdmissionRequest) -> AdmissionDecision {
        self.admit_with_store(req, None).await
    }

    /// Runs mutating webhooks, then validating webhooks, then `ValidatingAdmissionPolicy` CEL rules,
    /// using `store` to resolve `clientConfig.service` targets to Endpoints / Service ClusterIPs.
    pub async fn admit_with_store(
        &self,
        mut req: AdmissionRequest,
        store: Option<&Store>,
    ) -> AdmissionDecision {
        // Avoid recursive admission deadlocks on admissionregistration.k8s.io itself.
        if req.group == ADMISSION_GROUP {
            return AdmissionDecision::Allow {
                mutated_object: req.object,
            };
        }

        // Phase 1: Mutating webhooks
        let mutating_list: Vec<WebhookConfig> = {
            let guard = self.mutating_webhooks.read();
            guard
                .values()
                .flat_map(|cfg| cfg.webhooks.iter())
                .filter(|w| w.matches_with_store(&req, store))
                .cloned()
                .collect()
        };

        for webhook in &mutating_list {
            match call_webhook(webhook, &req, store).await {
                Ok(WebhookOutcome::Allow { json_patch }) => {
                    if let Some(ops) = json_patch
                        && let Err(e) = apply_json_patch(&mut req.object, &ops)
                        && !webhook.fail_open()
                    {
                        return AdmissionDecision::deny_internal(format!(
                            "mutating webhook '{}' produced invalid JSONPatch: {e}",
                            webhook.name
                        ));
                    }
                }
                Ok(WebhookOutcome::Deny { message }) => {
                    return AdmissionDecision::deny_forbidden(format!(
                        "admission webhook '{}' denied the request: {message}",
                        webhook.name
                    ));
                }
                Err(e) => {
                    if !webhook.fail_open() {
                        return AdmissionDecision::deny_internal(format!(
                            "failed calling mutating webhook '{}': {e}",
                            webhook.name
                        ));
                    }
                }
            }
        }

        // Phase 1b: MutatingAdmissionPolicy (in-process CEL / ApplyConfiguration / JSONPatch)
        let mutating_policies: Vec<MutatingAdmissionPolicy> = {
            let policies_guard = self.mutating_policies.read();
            let bindings_guard = self.mutating_bindings.read();
            policies_guard
                .values()
                .filter(|p| {
                    if !p.matches(&req) {
                        return false;
                    }
                    let policy_bindings: Vec<&MutatingAdmissionPolicyBinding> = bindings_guard
                        .values()
                        .filter(|b| b.policy_name == p.name)
                        .collect();
                    if policy_bindings.is_empty() {
                        true
                    } else {
                        policy_bindings.iter().any(|b| b.matches(&req))
                    }
                })
                .cloned()
                .collect()
        };

        for policy in &mutating_policies {
            for mutation in &policy.mutations {
                if let Err(e) = apply_policy_mutation(mutation, &mut req)
                    && !policy.fail_open()
                {
                    return AdmissionDecision::deny_forbidden(format!(
                        "MutatingAdmissionPolicy '{}' mutation failed: {e}",
                        policy.name
                    ));
                }
            }
        }

        // Phase 2: Validating webhooks
        let validating_list: Vec<WebhookConfig> = {
            let guard = self.validating_webhooks.read();
            guard
                .values()
                .flat_map(|cfg| cfg.webhooks.iter())
                .filter(|w| w.matches_with_store(&req, store))
                .cloned()
                .collect()
        };

        for webhook in &validating_list {
            match call_webhook(webhook, &req, store).await {
                Ok(WebhookOutcome::Allow { .. }) => {}
                Ok(WebhookOutcome::Deny { message }) => {
                    return AdmissionDecision::deny_forbidden(format!(
                        "admission webhook '{}' denied the request: {message}",
                        webhook.name
                    ));
                }
                Err(e) => {
                    if !webhook.fail_open() {
                        return AdmissionDecision::deny_internal(format!(
                            "failed calling validating webhook '{}': {e}",
                            webhook.name
                        ));
                    }
                }
            }
        }

        // Phase 3: ValidatingAdmissionPolicy (in-process CEL)
        let policies: Vec<ValidatingAdmissionPolicy> = {
            let guard = self.validating_policies.read();
            let bindings_guard = self.validating_bindings.read();
            guard
                .values()
                .filter(|p| {
                    if !p.matches(&req) {
                        return false;
                    }
                    let bound: Vec<&ValidatingAdmissionPolicyBinding> = bindings_guard
                        .values()
                        .filter(|b| b.policy_name == p.name)
                        .collect();
                    if bound.is_empty() {
                        false
                    } else {
                        bound.iter().any(|b| b.denies() && b.matches(&req, store))
                    }
                })
                .cloned()
                .collect()
        };

        if !policies.is_empty() {
            let ns_obj_cel = req
                .namespace
                .as_deref()
                .filter(|s| !s.is_empty())
                .and_then(|ns_name| {
                    store.and_then(|st| {
                        st.get(format!("k8s/v1/namespaces/_cluster/{ns_name}").as_bytes())
                            .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
                    })
                })
                .map(|v| CelValue::from_json(&v))
                .unwrap_or(CelValue::Null);
            for policy in &policies {
                let mut env = CelEnv::from_request(&req);
                env.bind("namespaceObject", ns_obj_cel.clone());
                if !policy.variables.is_empty() {
                    let mut var_map = BTreeMap::new();
                    for v in &policy.variables {
                        env.bind("variables", CelValue::Map(var_map.clone()));
                        match eval_cel(&v.expression, &env) {
                            Ok(val) => {
                                var_map.insert(v.name.clone(), val);
                            }
                            Err(e) => {
                                if !policy.fail_open() {
                                    return AdmissionDecision::deny_policy(
                                        format!(
                                            "ValidatingAdmissionPolicy '{}' CEL variable '{}' evaluation error: {e}",
                                            policy.name, v.name
                                        ),
                                        None,
                                    );
                                }
                            }
                        }
                    }
                    env.bind("variables", CelValue::Map(var_map));
                }
                for rule in &policy.validations {
                    match eval_cel(&rule.expression, &env) {
                        Ok(CelValue::Bool(true)) => {}
                        Ok(CelValue::Bool(false)) => {
                            let msg = if let Some(ref expr) = rule.message_expression {
                                match eval_cel(expr, &env) {
                                    Ok(CelValue::String(s)) => s,
                                    _ => rule.message.clone().unwrap_or_else(|| {
                                        format!("failed expression: {}", rule.expression)
                                    }),
                                }
                            } else {
                                rule.message.clone().unwrap_or_else(|| {
                                    format!("failed expression: {}", rule.expression)
                                })
                            };
                            return AdmissionDecision::deny_policy(
                                format!(
                                    "ValidatingAdmissionPolicy '{}' failed validation: {msg}",
                                    policy.name
                                ),
                                rule.reason.as_deref(),
                            );
                        }
                        Ok(other) => {
                            if !policy.fail_open() {
                                return AdmissionDecision::deny_policy(
                                    format!(
                                        "ValidatingAdmissionPolicy '{}' expression did not return bool (got {:?})",
                                        policy.name, other
                                    ),
                                    None,
                                );
                            }
                        }
                        Err(e) => {
                            if !policy.fail_open() {
                                return AdmissionDecision::deny_policy(
                                    format!(
                                        "ValidatingAdmissionPolicy '{}' CEL evaluation error: {e}",
                                        policy.name
                                    ),
                                    None,
                                );
                            }
                        }
                    }
                }
            }
        }

        AdmissionDecision::Allow {
            mutated_object: req.object,
        }
    }
}

fn validate_match_condition_expression(
    webhook_name: &str,
    mc_name: &str,
    expr: &str,
) -> Result<(), String> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "webhook '{webhook_name}': matchCondition '{mc_name}' compilation failed: expression must be non-empty"
        ));
    }
    // Check balanced delimiters and quotes.
    let mut paren = 0i32;
    let mut bracket = 0i32;
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    for ch in trimmed.chars() {
        if escape {
            escape = false;
            continue;
        }
        if (in_single || in_double) && ch == '\\' {
            escape = true;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if in_single || in_double {
            continue;
        }
        match ch {
            '(' => paren += 1,
            ')' => {
                paren -= 1;
                if paren < 0 {
                    return Err(format!(
                        "webhook '{webhook_name}': matchCondition '{mc_name}' compilation failed: unbalanced ')'"
                    ));
                }
            }
            '[' => bracket += 1,
            ']' => {
                bracket -= 1;
                if bracket < 0 {
                    return Err(format!(
                        "webhook '{webhook_name}': matchCondition '{mc_name}' compilation failed: unbalanced ']'"
                    ));
                }
            }
            _ => {}
        }
    }
    if in_single || in_double || paren != 0 || bracket != 0 {
        return Err(format!(
            "webhook '{webhook_name}': matchCondition '{mc_name}' compilation failed: syntax error in expression"
        ));
    }
    // Reject obvious non-boolean literals (e.g. integer or string literal as entire expression).
    if trimmed.parse::<i64>().is_ok()
        || (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        return Err(format!(
            "webhook '{webhook_name}': matchCondition '{mc_name}' compilation failed: expression must evaluate to bool"
        ));
    }
    // Reject unknown root variables (allowed CEL roots: object, oldObject, request, authorizer, params, namespaceObject, true, false, has, size, int, string, bool).
    let first_ident: String = trimmed
        .trim_start_matches(['!', '(', ' '])
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    const ALLOWED_ROOTS: &[&str] = &[
        "object",
        "oldObject",
        "request",
        "authorizer",
        "params",
        "namespaceObject",
        "true",
        "false",
        "has",
        "size",
        "int",
        "uint",
        "double",
        "string",
        "bool",
        "bytes",
        "duration",
        "timestamp",
    ];
    if !first_ident.is_empty() && !ALLOWED_ROOTS.contains(&first_ident.as_str()) {
        return Err(format!(
            "webhook '{webhook_name}': matchCondition '{mc_name}' compilation failed: undeclared reference to '{first_ident}'"
        ));
    }
    // Reject trailing operators or invalid JS-style equality tokens.
    if trimmed.contains("===") || trimmed.contains("!==") {
        return Err(format!(
            "webhook '{webhook_name}': matchCondition '{mc_name}' compilation failed: invalid operator"
        ));
    }
    for suffix in [
        "&&", "||", "==", "!=", "<=", ">=", "<", ">", "+", "-", "*", "/", ".",
    ] {
        if trimmed.ends_with(suffix) {
            return Err(format!(
                "webhook '{webhook_name}': matchCondition '{mc_name}' compilation failed: incomplete expression"
            ));
        }
    }
    // Reject unknown fields on `request.<field>`.
    if let Some(rest) = trimmed.strip_prefix("request.") {
        let field: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        const VALID_REQUEST_FIELDS: &[&str] = &[
            "uid",
            "kind",
            "resource",
            "subResource",
            "requestKind",
            "requestResource",
            "requestSubResource",
            "name",
            "namespace",
            "operation",
            "userInfo",
            "dryRun",
            "options",
            "object",
            "oldObject",
        ];
        if !field.is_empty() && !VALID_REQUEST_FIELDS.contains(&field.as_str()) {
            return Err(format!(
                "webhook '{webhook_name}': matchCondition '{mc_name}' compilation failed: undefined field '{field}' on request"
            ));
        }
    }
    // Require a boolean-producing construct (literal, comparison, logical op, or boolean predicate).
    let is_bool_expr = trimmed == "true"
        || trimmed == "false"
        || trimmed.starts_with('!')
        || trimmed.starts_with("has(")
        || trimmed.contains("==")
        || trimmed.contains("!=")
        || trimmed.contains("<=")
        || trimmed.contains(">=")
        || trimmed.contains('<')
        || trimmed.contains('>')
        || trimmed.contains("&&")
        || trimmed.contains("||")
        || trimmed.contains(" in ")
        || trimmed.contains(".startsWith(")
        || trimmed.contains(".endsWith(")
        || trimmed.contains(".contains(")
        || trimmed.contains(".matches(")
        || trimmed.contains(".exists(")
        || trimmed.contains(".all(")
        || trimmed.contains(".exists_one(")
        || trimmed.contains(".allowed(")
        || trimmed.contains("has(");
    if !is_bool_expr {
        return Err(format!(
            "webhook '{webhook_name}': matchCondition '{mc_name}' compilation failed: expression must evaluate to bool"
        ));
    }
    Ok(())
}

fn parse_webhooks(obj: &Value) -> Result<Vec<WebhookConfig>, String> {
    let Some(arr) = obj.get("webhooks").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let cfg: WebhookConfig = serde_json::from_value(item.clone())
            .map_err(|e| format!("invalid webhook entry: {e}"))?;
        if cfg.name.is_empty() {
            return Err("webhook.name is required".to_string());
        }
        if cfg.client_config.url.is_some() && cfg.client_config.service.is_some() {
            return Err(format!(
                "webhook '{}': clientConfig.url and clientConfig.service are mutually exclusive",
                cfg.name
            ));
        }
        if cfg.client_config.url.is_none() && cfg.client_config.service.is_none() {
            return Err(format!(
                "webhook '{}': clientConfig must specify either url or service",
                cfg.name
            ));
        }
        if let Some(ref fp) = cfg.failure_policy
            && !matches!(fp.as_str(), "Fail" | "Ignore")
        {
            return Err(format!(
                "webhook '{}': invalid failurePolicy '{fp}' (expected Fail or Ignore)",
                cfg.name
            ));
        }
        if let Some(ref mp) = cfg.match_policy
            && !matches!(mp.as_str(), "Exact" | "Equivalent")
        {
            return Err(format!(
                "webhook '{}': invalid matchPolicy '{mp}' (expected Exact or Equivalent)",
                cfg.name
            ));
        }
        if let Some(ref se) = cfg.side_effects
            && !matches!(se.as_str(), "None" | "NoneOnDryRun")
        {
            return Err(format!(
                "webhook '{}': invalid sideEffects '{se}' (must be None or NoneOnDryRun in v1)",
                cfg.name
            ));
        }
        if let Some(t) = cfg.timeout_seconds
            && !(1..=30).contains(&t)
        {
            return Err(format!(
                "webhook '{}': timeoutSeconds {t} must be between 1 and 30",
                cfg.name
            ));
        }
        if let Some(ref rp) = cfg.reinvocation_policy
            && !matches!(rp.as_str(), "Never" | "IfNeeded")
        {
            return Err(format!(
                "webhook '{}': invalid reinvocationPolicy '{rp}' (expected Never or IfNeeded)",
                cfg.name
            ));
        }
        if cfg.match_conditions.len() > 64 {
            return Err(format!(
                "webhook '{}': matchConditions may contain at most 64 entries",
                cfg.name
            ));
        }
        let mut seen_mc = std::collections::HashSet::new();
        for mc in &cfg.match_conditions {
            if mc.name.trim().is_empty()
                || mc.name.contains(char::is_whitespace)
                || !seen_mc.insert(mc.name.clone())
            {
                return Err(format!(
                    "webhook '{}': invalid or duplicate matchCondition name '{}'",
                    cfg.name, mc.name
                ));
            }
            validate_match_condition_expression(&cfg.name, &mc.name, &mc.expression)?;
        }
        if !cfg.admission_review_versions.is_empty()
            && !cfg
                .admission_review_versions
                .iter()
                .any(|v| v == "v1" || v == "v1beta1")
        {
            return Err(format!(
                "webhook '{}': admissionReviewVersions must include v1 or v1beta1",
                cfg.name
            ));
        }
        out.push(cfg);
    }
    Ok(out)
}

fn parse_mutating_policy(name: &str, obj: &Value) -> Result<MutatingAdmissionPolicy, String> {
    let spec = obj.get("spec").unwrap_or(&Value::Null);
    let failure_policy = spec
        .get("failurePolicy")
        .and_then(Value::as_str)
        .map(str::to_string);
    let match_constraints: MatchConstraints = spec
        .get("matchConstraints")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| format!("invalid matchConstraints: {e}"))?
        .unwrap_or_default();

    let mut mutations = Vec::new();
    if let Some(arr) = spec.get("mutations").and_then(Value::as_array) {
        for item in arr {
            let patch_type = item
                .get("patchType")
                .and_then(Value::as_str)
                .unwrap_or("ApplyConfiguration")
                .to_string();
            let apply_configuration_expr = item
                .get("applyConfiguration")
                .and_then(|a| a.get("expression"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let apply_configuration_value = item
                .get("applyConfiguration")
                .and_then(|a| a.get("object"))
                .cloned();
            let json_patch_expr = item
                .get("jsonPatch")
                .and_then(|j| j.get("expression"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let json_patch_ops = item
                .get("jsonPatch")
                .and_then(|j| j.get("operations"))
                .and_then(Value::as_array)
                .cloned();
            mutations.push(PolicyMutation {
                patch_type,
                apply_configuration_expr,
                apply_configuration_value,
                json_patch_expr,
                json_patch_ops,
            });
        }
    }

    Ok(MutatingAdmissionPolicy {
        name: name.to_string(),
        failure_policy,
        match_constraints,
        mutations,
    })
}

fn parse_mutating_policy_binding(
    name: &str,
    obj: &Value,
) -> Result<MutatingAdmissionPolicyBinding, String> {
    let spec = obj.get("spec").unwrap_or(&Value::Null);
    let policy_name = spec
        .get("policyName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "spec.policyName is required".to_string())?
        .to_string();
    let match_constraints: MatchConstraints = spec
        .get("matchResources")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| format!("invalid matchResources: {e}"))?
        .unwrap_or_default();

    Ok(MutatingAdmissionPolicyBinding {
        name: name.to_string(),
        policy_name,
        match_constraints,
    })
}

fn deep_merge_apply_configuration(target: &mut Value, patch: &Value) {
    match (target, patch) {
        (Value::Object(tmap), Value::Object(pmap)) => {
            for (k, v) in pmap {
                if v.is_null() {
                    tmap.remove(k);
                } else if let Some(existing) = tmap.get_mut(k) {
                    deep_merge_apply_configuration(existing, v);
                } else {
                    tmap.insert(k.clone(), v.clone());
                }
            }
        }
        (t, p) => {
            *t = p.clone();
        }
    }
}

fn apply_policy_mutation(
    mutation: &PolicyMutation,
    req: &mut AdmissionRequest,
) -> Result<(), String> {
    let env = CelEnv::from_request(req);
    if mutation.patch_type.eq_ignore_ascii_case("JSONPatch") {
        if let Some(ref ops) = mutation.json_patch_ops {
            return apply_json_patch(&mut req.object, ops);
        }
        if let Some(ref expr) = mutation.json_patch_expr {
            let val = eval_cel(expr, &env)?;
            let json_val = val.to_json();
            let ops = json_val.as_array().ok_or_else(|| {
                "jsonPatch.expression must evaluate to a list of patch operations".to_string()
            })?;
            return apply_json_patch(&mut req.object, ops);
        }
        return Ok(());
    }

    // Default: ApplyConfiguration
    if let Some(ref patch_obj) = mutation.apply_configuration_value {
        deep_merge_apply_configuration(&mut req.object, patch_obj);
        return Ok(());
    }
    if let Some(ref expr) = mutation.apply_configuration_expr {
        let val = eval_cel(expr, &env)?;
        let patch_obj = val.to_json();
        if patch_obj.is_object() {
            deep_merge_apply_configuration(&mut req.object, &patch_obj);
        }
    }
    Ok(())
}

fn parse_validating_policy(name: &str, obj: &Value) -> Result<ValidatingAdmissionPolicy, String> {
    let spec = obj
        .get("spec")
        .ok_or_else(|| "ValidatingAdmissionPolicy requires spec".to_string())?;
    let match_constraints: MatchConstraints = spec
        .get("matchConstraints")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| format!("invalid spec.matchConstraints: {e}"))?
        .unwrap_or_default();
    let validations: Vec<PolicyValidation> = spec
        .get("validations")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| format!("invalid spec.validations: {e}"))?
        .unwrap_or_default();
    // Validate CEL syntax eagerly on registration so bad policies fail fast.
    for v in &validations {
        parse_cel(&v.expression)
            .map_err(|e| format!("invalid CEL expression '{}': {e}", v.expression))?;
        if let Some(ref me) = v.message_expression {
            parse_cel(me).map_err(|e| format!("invalid CEL messageExpression '{}': {e}", me))?;
        }
    }
    let variables: Vec<PolicyVariable> = spec
        .get("variables")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| format!("invalid spec.variables: {e}"))?
        .unwrap_or_default();
    let failure_policy = spec
        .get("failurePolicy")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok(ValidatingAdmissionPolicy {
        name: name.to_string(),
        failure_policy,
        match_constraints,
        validations,
        variables,
    })
}

fn parse_validating_policy_binding(
    name: &str,
    obj: &Value,
) -> Result<ValidatingAdmissionPolicyBinding, String> {
    let spec = obj
        .get("spec")
        .ok_or_else(|| "ValidatingAdmissionPolicyBinding requires spec".to_string())?;
    let policy_name = spec
        .get("policyName")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let validation_actions: Vec<String> = spec
        .get("validationActions")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mr = spec.get("matchResources");
    let namespace_selector = mr.and_then(|m| m.get("namespaceSelector")).cloned();
    let object_selector = mr.and_then(|m| m.get("objectSelector")).cloned();
    let match_constraints: MatchConstraints = mr
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .unwrap_or_default()
        .unwrap_or_default();
    Ok(ValidatingAdmissionPolicyBinding {
        name: name.to_string(),
        policy_name,
        validation_actions,
        namespace_selector,
        object_selector,
        match_constraints,
    })
}

enum WebhookOutcome {
    Allow { json_patch: Option<Vec<Value>> },
    Deny { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedWebhookTarget {
    pub(crate) is_https: bool,
    pub(crate) connect_addr: String,
    pub(crate) host_header: String,
    pub(crate) sni_name: String,
    pub(crate) path: String,
}

fn normalize_webhook_path(raw: Option<&str>) -> String {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => "/".to_string(),
        Some(p) if p.starts_with('/') => p.to_string(),
        Some(p) => format!("/{p}"),
    }
}

fn host_without_port(host_port: &str) -> String {
    if let Some(rest) = host_port.strip_prefix('[')
        && let Some((ipv6, _)) = rest.split_once(']')
    {
        return ipv6.to_string();
    }
    match host_port.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => host_port.to_string(),
    }
}

/// Returns true for virtual Service ClusterIP CIDRs (`10.96.0.0/12`) that are not
/// directly bound on host interfaces when falling back without Endpoints.
/// Pod IPs (`10.244.0.0/16`) are directly routable via per-pod Linux network namespaces
/// (`tachyk-br0` locally and `tachyk-vxlan0` across worker nodes) and MUST NOT be rewritten.
fn is_synthetic_cluster_ip(ip: &str) -> bool {
    let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let [a, b, _, _] = v4.octets();
    a == 10 && (96..=111).contains(&b)
}

fn connect_host_for_backend_ip(ip: &str) -> String {
    if is_synthetic_cluster_ip(ip) {
        "127.0.0.1".to_string()
    } else {
        ip.to_string()
    }
}

fn resolve_endpoint_connect_host(store: &Store, ns: &str, addr: &Value, ip: &str) -> String {
    // Non-Service-VIP Endpoint addresses (including per-pod netns IPs in 10.244.0.0/16
    // and hostNetwork pod IPs) are directly routable from the control plane.
    if !is_synthetic_cluster_ip(ip) {
        return ip.to_string();
    }
    // Only synthetic Service VIPs (10.96.0.0/12) need hostIP/loopback resolution.
    if let Some(tref) = addr.get("targetRef").and_then(Value::as_object)
        && tref.get("kind").and_then(Value::as_str) == Some("Pod")
        && let Some(pod_name) = tref
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        let pod_ns = tref
            .get("namespace")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(ns);
        let pod_key = format!("k8s/v1/pods/{pod_ns}/{pod_name}");
        if let Some(entry) = store.get(pod_key.as_bytes())
            && let Ok(pod_obj) = serde_json::from_slice::<Value>(&entry.value)
            && let Some(host_ip) = pod_obj
                .get("status")
                .and_then(|s| s.get("hostIP"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && !is_synthetic_cluster_ip(s))
        {
            return host_ip.to_string();
        }
    }
    connect_host_for_backend_ip(ip)
}

fn resolve_subset_port(
    subset: &Value,
    port_name: Option<&str>,
    numeric_target_port: Option<u16>,
    svc_port: u16,
) -> u16 {
    subset
        .get("ports")
        .and_then(Value::as_array)
        .and_then(|ports| {
            if let Some(pn) = port_name
                && let Some(found) = ports
                    .iter()
                    .find(|p| p.get("name").and_then(Value::as_str) == Some(pn))
            {
                return found
                    .get("port")
                    .and_then(Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok());
            }
            ports
                .first()
                .and_then(|p| p.get("port"))
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
        })
        .or(numeric_target_port)
        .unwrap_or(svc_port)
}

fn resolve_service_backend(
    store: &Store,
    ns: &str,
    name: &str,
    svc_port: u16,
) -> Result<(String, u16), String> {
    let svc_key = format!("k8s/v1/services/{ns}/{name}");
    let svc_obj = store
        .get(svc_key.as_bytes())
        .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok());

    // Look up matching port name and numeric targetPort from the Service spec if present.
    let mut port_name: Option<String> = None;
    let mut numeric_target_port: Option<u16> = None;
    if let Some(ref svc) = svc_obj
        && let Some(ports) = svc
            .get("spec")
            .and_then(|s| s.get("ports"))
            .and_then(Value::as_array)
    {
        for p in ports {
            let pnum = p.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
            if pnum == svc_port {
                port_name = p.get("name").and_then(Value::as_str).map(str::to_string);
                if let Some(tp) = p.get("targetPort") {
                    if let Some(n) = tp.as_u64() {
                        numeric_target_port = u16::try_from(n).ok();
                    } else if let Some(s) = tp.as_str() {
                        if let Ok(n) = s.parse::<u16>() {
                            numeric_target_port = Some(n);
                        } else if port_name.is_none() {
                            port_name = Some(s.to_string());
                        }
                    }
                }
                break;
            }
        }
    }

    // 1. Prefer a ready Endpoint address from k8s/v1/endpoints/{ns}/{name}, then fall back to
    // notReadyAddresses while a newly started webhook pod is warming up its readiness probe.
    let ep_key = format!("k8s/v1/endpoints/{ns}/{name}");
    if let Some(ep_entry) = store.get(ep_key.as_bytes())
        && let Ok(ep_obj) = serde_json::from_slice::<Value>(&ep_entry.value)
        && let Some(subsets) = ep_obj.get("subsets").and_then(Value::as_array)
    {
        for field in ["addresses", "notReadyAddresses"] {
            for subset in subsets {
                let Some(addrs) = subset.get(field).and_then(Value::as_array) else {
                    continue;
                };
                let Some((addr_obj, ip)) = addrs.iter().find_map(|a| {
                    a.get("ip")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(|ip| (a, ip))
                }) else {
                    continue;
                };
                let ep_port = resolve_subset_port(
                    subset,
                    port_name.as_deref(),
                    numeric_target_port,
                    svc_port,
                );
                let host = resolve_endpoint_connect_host(store, ns, addr_obj, ip);
                return Ok((host, ep_port));
            }
        }
    }

    // 2. Fallback to Service spec.clusterIP + svc_port.
    if let Some(ref svc) = svc_obj
        && let Some(cip) = svc
            .get("spec")
            .and_then(|s| s.get("clusterIP"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s != "None")
    {
        let target_port = numeric_target_port.unwrap_or(svc_port);
        return Ok((connect_host_for_backend_ip(cip), target_port));
    }

    Err(format!(
        "service {ns}/{name} has no ready endpoints or clusterIP"
    ))
}

pub(crate) fn resolve_webhook_target(
    client_config: &WebhookClientConfig,
    store: Option<&Store>,
) -> Result<ResolvedWebhookTarget, String> {
    if let Some(url) = client_config
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (is_https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
            (true, r, 443u16)
        } else if let Some(r) = url.strip_prefix("http://") {
            (false, r, 80u16)
        } else {
            return Err(format!("unsupported webhook URL scheme: {url}"));
        };
        let (host_port_raw, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        validate_webhook_url_parts(is_https, host_port_raw, path)?;
        let connect_addr = if host_port_raw.contains(':')
            && (!host_port_raw.starts_with('[') || host_port_raw.contains("]:"))
        {
            host_port_raw.to_string()
        } else {
            format!("{host_port_raw}:{default_port}")
        };
        let sni_name = host_without_port(host_port_raw);
        return Ok(ResolvedWebhookTarget {
            is_https,
            connect_addr,
            host_header: host_port_raw.to_string(),
            sni_name,
            path: path.to_string(),
        });
    }

    if let Some(ref svc) = client_config.service {
        let store = store.ok_or_else(|| {
            format!(
                "cannot resolve webhook clientConfig.service {}/{}: store unavailable",
                svc.namespace, svc.name
            )
        })?;
        let svc_port = svc.port.unwrap_or(443);
        let (host, target_port) =
            resolve_service_backend(store, &svc.namespace, &svc.name, svc_port)?;
        let connect_addr = if host.contains(':') {
            format!("[{host}]:{target_port}")
        } else {
            format!("{host}:{target_port}")
        };
        let sni_name = format!("{}.{}.svc", svc.name, svc.namespace);
        let host_header = format!("{sni_name}:{svc_port}");
        let path = normalize_webhook_path(svc.path.as_deref());
        return Ok(ResolvedWebhookTarget {
            is_https: true,
            connect_addr,
            host_header,
            sni_name,
            path,
        });
    }

    Err("webhook clientConfig.url and clientConfig.service are both unset".to_string())
}

pub(crate) fn decode_ca_bundle_pem(ca_bundle_b64: Option<&str>) -> Result<Option<String>, String> {
    let Some(b64) = ca_bundle_b64.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| format!("invalid base64 clientConfig.caBundle: {e}"))?;
    let pem = String::from_utf8(decoded)
        .map_err(|e| format!("clientConfig.caBundle is not valid UTF-8 PEM: {e}"))?;
    Ok(Some(pem))
}

fn decode_http_response_body(headers_raw: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let is_chunked = headers_raw.lines().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    if !is_chunked {
        return Ok(body.to_vec());
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let Some(rel_crlf) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&body[pos..pos + rel_crlf])
            .map_err(|e| format!("invalid chunk size line: {e}"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|e| format!("invalid chunk size '{size_hex}': {e}"))?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > body.len() {
            return Err("truncated chunked webhook response".to_string());
        }
        out.extend_from_slice(&body[pos..pos + chunk_len]);
        pos += chunk_len;
        if body.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

async fn call_webhook(
    webhook: &WebhookConfig,
    req: &AdmissionRequest,
    store: Option<&Store>,
) -> Result<WebhookOutcome, String> {
    let target = resolve_webhook_target(&webhook.client_config, store)?;

    let api_version = if webhook.admission_review_versions.is_empty()
        || webhook.admission_review_versions.iter().any(|v| v == "v1")
    {
        "admission.k8s.io/v1"
    } else if webhook
        .admission_review_versions
        .iter()
        .any(|v| v == "v1beta1")
    {
        "admission.k8s.io/v1beta1"
    } else {
        "admission.k8s.io/v1"
    };

    let (base_resource, sub_resource) = match req.resource.split_once('/') {
        Some((r, s)) => (r, s),
        None => (req.resource.as_str(), ""),
    };
    let obj_kind = req
        .object
        .get("kind")
        .and_then(Value::as_str)
        .or_else(|| {
            req.old_object
                .as_ref()
                .and_then(|o| o.get("kind"))
                .and_then(Value::as_str)
        })
        .unwrap_or("");
    let review = json!({
        "apiVersion": api_version,
        "kind": "AdmissionReview",
        "request": {
            "uid": req.uid,
            "kind": {
                "group": req.group,
                "version": req.version,
                "kind": obj_kind
            },
            "resource": {
                "group": req.group,
                "version": req.version,
                "resource": base_resource
            },
            "subResource": sub_resource,
            "requestKind": {
                "group": req.group,
                "version": req.version,
                "kind": obj_kind
            },
            "requestResource": {
                "group": req.group,
                "version": req.version,
                "resource": base_resource
            },
            "requestSubResource": sub_resource,
            "name": req.name,
            "namespace": req.namespace.as_deref().unwrap_or(""),
            "operation": req.operation.as_str(),
            "userInfo": req.user_info.to_json(),
            "object": req.object,
            "oldObject": req.old_object,
            "dryRun": false
        }
    });
    let body = serde_json::to_vec(&review).map_err(|e| e.to_string())?;
    let timeout = Duration::from_secs(
        webhook
            .timeout_seconds
            .unwrap_or(DEFAULT_WEBHOOK_TIMEOUT_SECS)
            .clamp(1, 30),
    );
    let path_with_timeout = if target.path.contains("timeout=") {
        target.path.clone()
    } else if target.path.contains('?') {
        format!("{}&timeout={}s", target.path, timeout.as_secs())
    } else {
        format!("{}?timeout={}s", target.path, timeout.as_secs())
    };
    let request_scheme = if target.is_https { "https" } else { "http" };
    let header = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        path_with_timeout,
        target.host_header,
        body.len()
    );

    let ca_pem_opt = decode_ca_bundle_pem(webhook.client_config.ca_bundle.as_deref())?;

    let resp_bytes = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(&target.connect_addr)
            .await
            .map_err(|e| format!("connect {}: {e}", target.connect_addr))?;

        if target.is_https {
            let pem = ca_pem_opt
                .as_deref()
                .unwrap_or_else(|| crate::bootstrap::cluster_root_ca_pem());
            let client_cfg = tachyk_security::build_ca_client_tls_config(pem)
                .map_err(|e| format!("build webhook TLS config: {e}"))?;
            let connector = tokio_rustls::TlsConnector::from(client_cfg);
            let sni = rustls::pki_types::ServerName::try_from(target.sni_name.clone())
                .map_err(|e| format!("invalid webhook TLS SNI '{}': {e}", target.sni_name))?;
            let mut tls_stream = connector
                .connect(sni, tcp)
                .await
                .map_err(|e| format!("TLS handshake {}: {e}", target.connect_addr))?;
            tls_stream
                .write_all(header.as_bytes())
                .await
                .map_err(|e| format!("write header: {e}"))?;
            tls_stream
                .write_all(&body)
                .await
                .map_err(|e| format!("write body: {e}"))?;
            let mut buf = Vec::new();
            tls_stream
                .read_to_end(&mut buf)
                .await
                .map_err(|e| format!("read response: {e}"))?;
            Ok::<Vec<u8>, String>(buf)
        } else {
            let mut stream = tcp;
            stream
                .write_all(header.as_bytes())
                .await
                .map_err(|e| format!("write header: {e}"))?;
            stream
                .write_all(&body)
                .await
                .map_err(|e| format!("write body: {e}"))?;
            let mut buf = Vec::new();
            stream
                .read_to_end(&mut buf)
                .await
                .map_err(|e| format!("read response: {e}"))?;
            Ok::<Vec<u8>, String>(buf)
        }
    })
    .await
    .map_err(|_| {
        format!(
            "Post \"{request_scheme}://{}{path_with_timeout}\": context deadline exceeded",
            target.host_header
        )
    })??;

    let body_start = resp_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .ok_or_else(|| "malformed HTTP response from webhook".to_string())?;
    let headers_str = std::str::from_utf8(&resp_bytes[..body_start]).unwrap_or("");
    let status_line = headers_str.lines().next().unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(format!("webhook returned HTTP {status_code}"));
    }

    let decoded_body = decode_http_response_body(headers_str, &resp_bytes[body_start..])?;
    let resp_json: Value = serde_json::from_slice(&decoded_body)
        .map_err(|e| format!("invalid AdmissionReview JSON: {e}"))?;
    let response = resp_json
        .get("response")
        .ok_or_else(|| "AdmissionReview missing response field".to_string())?;
    let allowed = response
        .get("allowed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !allowed {
        let message = response
            .get("status")
            .and_then(|s| {
                s.get("message")
                    .and_then(Value::as_str)
                    .filter(|m| !m.is_empty())
                    .or_else(|| {
                        s.get("reason")
                            .and_then(Value::as_str)
                            .filter(|r| !r.is_empty())
                    })
            })
            .unwrap_or("request denied by webhook")
            .to_string();
        return Ok(WebhookOutcome::Deny { message });
    }

    let json_patch = if let Some(patch_b64) = response.get("patch").and_then(Value::as_str) {
        let patch_type = response
            .get("patchType")
            .and_then(Value::as_str)
            .unwrap_or("JSONPatch");
        if patch_type != "JSONPatch" {
            return Err(format!("unsupported patchType '{patch_type}'"));
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(patch_b64)
            .map_err(|e| format!("invalid base64 patch: {e}"))?;
        let ops: Vec<Value> = serde_json::from_slice(&decoded)
            .map_err(|e| format!("invalid JSONPatch array: {e}"))?;
        Some(ops)
    } else {
        None
    };

    Ok(WebhookOutcome::Allow { json_patch })
}

/// Calls a CRD conversion webhook (`apiextensions.k8s.io/v1` `ConversionReview`) to convert
/// `objects` to `desired_api_version`.
pub(crate) async fn call_conversion_webhook(
    client_config: &WebhookClientConfig,
    desired_api_version: &str,
    objects: Vec<Value>,
    store: Option<&Store>,
) -> Result<Vec<Value>, String> {
    if objects.is_empty() {
        return Ok(Vec::new());
    }
    let target = resolve_webhook_target(client_config, store)?;
    let uid = format!(
        "conv-{:016x}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
    );
    let review = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "ConversionReview",
        "request": {
            "uid": uid,
            "desiredAPIVersion": desired_api_version,
            "objects": objects,
        }
    });
    let body = serde_json::to_vec(&review).map_err(|e| e.to_string())?;
    let timeout = Duration::from_secs(DEFAULT_WEBHOOK_TIMEOUT_SECS);
    let header = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        target.path,
        target.host_header,
        body.len()
    );
    let ca_pem_opt = decode_ca_bundle_pem(client_config.ca_bundle.as_deref())?;
    let resp_bytes = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(&target.connect_addr)
            .await
            .map_err(|e| format!("connect {}: {e}", target.connect_addr))?;
        if target.is_https {
            let pem = ca_pem_opt
                .as_deref()
                .unwrap_or_else(|| crate::bootstrap::cluster_root_ca_pem());
            let client_cfg = tachyk_security::build_ca_client_tls_config(pem)
                .map_err(|e| format!("build conversion webhook TLS config: {e}"))?;
            let connector = tokio_rustls::TlsConnector::from(client_cfg);
            let sni =
                rustls::pki_types::ServerName::try_from(target.sni_name.clone()).map_err(|e| {
                    format!(
                        "invalid conversion webhook TLS SNI '{}': {e}",
                        target.sni_name
                    )
                })?;
            let mut tls_stream = connector
                .connect(sni, tcp)
                .await
                .map_err(|e| format!("TLS handshake {}: {e}", target.connect_addr))?;
            tls_stream
                .write_all(header.as_bytes())
                .await
                .map_err(|e| format!("write header: {e}"))?;
            tls_stream
                .write_all(&body)
                .await
                .map_err(|e| format!("write body: {e}"))?;
            let mut buf = Vec::new();
            tls_stream
                .read_to_end(&mut buf)
                .await
                .map_err(|e| format!("read response: {e}"))?;
            Ok::<Vec<u8>, String>(buf)
        } else {
            let mut stream = tcp;
            stream
                .write_all(header.as_bytes())
                .await
                .map_err(|e| format!("write header: {e}"))?;
            stream
                .write_all(&body)
                .await
                .map_err(|e| format!("write body: {e}"))?;
            let mut buf = Vec::new();
            stream
                .read_to_end(&mut buf)
                .await
                .map_err(|e| format!("read response: {e}"))?;
            Ok::<Vec<u8>, String>(buf)
        }
    })
    .await
    .map_err(|_| {
        format!(
            "context deadline exceeded (conversion webhook timed out after {}s)",
            timeout.as_secs()
        )
    })??;

    let body_start = resp_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .ok_or_else(|| "malformed HTTP response from conversion webhook".to_string())?;
    let headers_str = std::str::from_utf8(&resp_bytes[..body_start]).unwrap_or("");
    let status_code: u16 = headers_str
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(format!("conversion webhook returned HTTP {status_code}"));
    }
    let decoded_body = decode_http_response_body(headers_str, &resp_bytes[body_start..])?;
    let resp_json: Value = serde_json::from_slice(&decoded_body)
        .map_err(|e| format!("invalid ConversionReview JSON: {e}"))?;
    let response = resp_json
        .get("response")
        .ok_or_else(|| "ConversionReview missing response field".to_string())?;
    let result_status = response
        .get("result")
        .and_then(|r| r.get("status"))
        .and_then(Value::as_str)
        .unwrap_or("Success");
    if result_status != "Success" {
        let msg = response
            .get("result")
            .and_then(|r| r.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("conversion failed");
        return Err(format!("conversion webhook failed: {msg}"));
    }
    let converted = response
        .get("convertedObjects")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| "ConversionReview missing convertedObjects".to_string())?;
    Ok(converted)
}

/// Proxies an aggregated API request for an APIService to its backing Kubernetes Service
/// over HTTPS using the configured caBundle or cluster root CA.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_apiservice_request(
    store: &Store,
    svc_ns: &str,
    svc_name: &str,
    svc_port: u16,
    ca_bundle_b64: Option<&str>,
    method: &str,
    path_and_query: &str,
    content_type: Option<&str>,
    accept: Option<&str>,
    body: &[u8],
) -> Result<(u16, String, Vec<u8>), (u16, String)> {
    let (host, target_port) = resolve_service_backend(store, svc_ns, svc_name, svc_port)
        .map_err(|e| (503u16, format!("apiservice backend unavailable: {e}")))?;
    let connect_addr = if host.contains(':') {
        format!("[{host}]:{target_port}")
    } else {
        format!("{host}:{target_port}")
    };
    let sni_name = format!("{svc_name}.{svc_ns}.svc");
    let host_header = format!("{sni_name}:{svc_port}");
    let ca_pem_opt = decode_ca_bundle_pem(ca_bundle_b64)
        .map_err(|e| (500u16, format!("invalid APIService caBundle: {e}")))?;

    let mut header = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nX-Remote-User: system:admin\r\nX-Remote-Group: system:masters\r\nConnection: close\r\n"
    );
    if let Some(ct) = content_type.filter(|s| !s.is_empty()) {
        header.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if let Some(ac) = accept.filter(|s| !s.is_empty()) {
        header.push_str(&format!("Accept: {ac}\r\n"));
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        header.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    header.push_str("\r\n");

    let timeout = Duration::from_secs(15);
    let resp_bytes = tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(&connect_addr)
            .await
            .map_err(|e| (503u16, format!("connect {connect_addr}: {e}")))?;
        let pem = ca_pem_opt
            .as_deref()
            .unwrap_or_else(|| crate::bootstrap::cluster_root_ca_pem());
        let (fp_cert_pem, fp_key_pem) = crate::bootstrap::front_proxy_client_credentials();
        let client_cfg =
            tachyk_security::build_ca_mtls_client_tls_config(pem, fp_cert_pem, fp_key_pem)
                .map_err(|e| (500u16, format!("build APIService mTLS config: {e}")))?;
        let connector = tokio_rustls::TlsConnector::from(client_cfg);
        let sni = rustls::pki_types::ServerName::try_from(sni_name.clone()).map_err(|e| {
            (
                500u16,
                format!("invalid APIService TLS SNI '{sni_name}': {e}"),
            )
        })?;
        let mut tls_stream = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| (503u16, format!("TLS handshake {connect_addr}: {e}")))?;
        tls_stream
            .write_all(header.as_bytes())
            .await
            .map_err(|e| (502u16, format!("write header: {e}")))?;
        if !body.is_empty() {
            tls_stream
                .write_all(body)
                .await
                .map_err(|e| (502u16, format!("write body: {e}")))?;
        }
        let mut buf = Vec::new();
        tls_stream
            .read_to_end(&mut buf)
            .await
            .map_err(|e| (502u16, format!("read response: {e}")))?;
        Ok::<Vec<u8>, (u16, String)>(buf)
    })
    .await
    .map_err(|_| (504u16, "apiservice backend timed out".to_string()))??;

    let body_start = resp_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .ok_or_else(|| {
            (
                502u16,
                "malformed HTTP response from APIService".to_string(),
            )
        })?;
    let headers_str = std::str::from_utf8(&resp_bytes[..body_start]).unwrap_or("");
    let status_code: u16 = headers_str
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);
    let resp_ct = headers_str
        .lines()
        .skip(1)
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-type") {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "application/json".to_string());
    let decoded_body = decode_http_response_body(headers_str, &resp_bytes[body_start..])
        .map_err(|e| (502u16, e))?;
    Ok((status_code, resp_ct, decoded_body))
}

// ---------------------------------------------------------------------------
// RFC 6902 JSONPatch
// ---------------------------------------------------------------------------

const MAX_JSON_PATCH_OPS: usize = 10_000;
const MAX_JSON_POINTER_DEPTH: usize = 64;

/// Applies an RFC 6902 JSONPatch sequence (`add`, `remove`, `replace`, `test`) to `target`.
pub fn apply_json_patch(target: &mut Value, ops: &[Value]) -> Result<(), String> {
    if ops.len() > MAX_JSON_PATCH_OPS {
        return Err(format!(
            "JSONPatch exceeds maximum operation count ({MAX_JSON_PATCH_OPS})"
        ));
    }
    for op_val in ops {
        let op = op_val
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| "JSONPatch entry missing 'op'".to_string())?;
        let path = op_val
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| "JSONPatch entry missing 'path'".to_string())?;
        let tokens = parse_json_pointer(path)?;
        match op {
            "add" => {
                let value = op_val
                    .get("value")
                    .cloned()
                    .ok_or_else(|| "JSONPatch 'add' missing 'value'".to_string())?;
                patch_add(target, &tokens, value)?;
            }
            "replace" => {
                let value = op_val
                    .get("value")
                    .cloned()
                    .ok_or_else(|| "JSONPatch 'replace' missing 'value'".to_string())?;
                patch_replace(target, &tokens, value)?;
            }
            "remove" => {
                patch_remove(target, &tokens)?;
            }
            "test" => {
                let expected = op_val
                    .get("value")
                    .ok_or_else(|| "JSONPatch 'test' missing 'value'".to_string())?;
                let actual = pointer_get(target, &tokens)
                    .ok_or_else(|| format!("JSONPatch 'test' path not found: {path}"))?;
                if actual != expected {
                    return Err(format!("JSONPatch 'test' failed at {path}"));
                }
            }
            other => return Err(format!("unsupported JSONPatch op '{other}'")),
        }
    }
    Ok(())
}

fn parse_json_pointer(path: &str) -> Result<Vec<String>, String> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    if !path.starts_with('/') {
        return Err(format!("JSON Pointer must start with '/': {path}"));
    }
    let tokens: Vec<String> = path[1..]
        .split('/')
        .map(|seg| seg.replace("~1", "/").replace("~0", "~"))
        .collect();
    if tokens.len() > MAX_JSON_POINTER_DEPTH {
        return Err(format!(
            "JSON Pointer exceeds maximum depth ({MAX_JSON_POINTER_DEPTH})"
        ));
    }
    Ok(tokens)
}

fn pointer_get<'a>(mut cur: &'a Value, tokens: &[String]) -> Option<&'a Value> {
    for tok in tokens {
        match cur {
            Value::Object(map) => cur = map.get(tok)?,
            Value::Array(arr) => {
                let idx: usize = tok.parse().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn navigate_parent_mut<'a>(
    mut cur: &'a mut Value,
    tokens: &'a [String],
    create_missing_objects: bool,
) -> Result<(&'a mut Value, &'a str), String> {
    let (last, parents) = tokens
        .split_last()
        .ok_or_else(|| "empty JSON pointer".to_string())?;
    for tok in parents {
        match cur {
            Value::Object(map) => {
                if !map.contains_key(tok) {
                    if create_missing_objects {
                        map.insert(tok.clone(), Value::Object(Map::new()));
                    } else {
                        return Err(format!("missing object key '{tok}'"));
                    }
                }
                cur = map.get_mut(tok).expect("key exists");
            }
            Value::Array(arr) => {
                let idx: usize = tok
                    .parse()
                    .map_err(|_| format!("invalid array index '{tok}'"))?;
                cur = arr
                    .get_mut(idx)
                    .ok_or_else(|| format!("array index out of bounds: {idx}"))?;
            }
            _ => return Err(format!("cannot traverse non-container at '{tok}'")),
        }
    }
    Ok((cur, last.as_str()))
}

fn patch_add(target: &mut Value, tokens: &[String], value: Value) -> Result<(), String> {
    if tokens.is_empty() {
        *target = value;
        return Ok(());
    }
    let (parent, key) = navigate_parent_mut(target, tokens, true)?;
    match parent {
        Value::Object(map) => {
            map.insert(key.to_string(), value);
            Ok(())
        }
        Value::Array(arr) => {
            if key == "-" {
                arr.push(value);
                Ok(())
            } else {
                let idx: usize = key
                    .parse()
                    .map_err(|_| format!("invalid array index '{key}'"))?;
                if idx > arr.len() {
                    return Err(format!("array index out of bounds: {idx}"));
                }
                arr.insert(idx, value);
                Ok(())
            }
        }
        _ => Err(format!("cannot add to non-container at '{key}'")),
    }
}

fn patch_replace(target: &mut Value, tokens: &[String], value: Value) -> Result<(), String> {
    if tokens.is_empty() {
        *target = value;
        return Ok(());
    }
    let (parent, key) = navigate_parent_mut(target, tokens, false)?;
    match parent {
        Value::Object(map) => {
            if !map.contains_key(key) {
                return Err(format!("cannot replace missing key '{key}'"));
            }
            map.insert(key.to_string(), value);
            Ok(())
        }
        Value::Array(arr) => {
            let idx: usize = key
                .parse()
                .map_err(|_| format!("invalid array index '{key}'"))?;
            let slot = arr
                .get_mut(idx)
                .ok_or_else(|| format!("array index out of bounds: {idx}"))?;
            *slot = value;
            Ok(())
        }
        _ => Err(format!("cannot replace in non-container at '{key}'")),
    }
}

fn patch_remove(target: &mut Value, tokens: &[String]) -> Result<(), String> {
    if tokens.is_empty() {
        return Err("cannot remove root document".to_string());
    }
    let (parent, key) = navigate_parent_mut(target, tokens, false)?;
    match parent {
        Value::Object(map) => {
            map.remove(key)
                .ok_or_else(|| format!("cannot remove missing key '{key}'"))?;
            Ok(())
        }
        Value::Array(arr) => {
            let idx: usize = key
                .parse()
                .map_err(|_| format!("invalid array index '{key}'"))?;
            if idx >= arr.len() {
                return Err(format!("array index out of bounds: {idx}"));
            }
            arr.remove(idx);
            Ok(())
        }
        _ => Err(format!("cannot remove from non-container at '{key}'")),
    }
}

// ---------------------------------------------------------------------------
// In-process Rust CEL Evaluator
// ---------------------------------------------------------------------------

/// Runtime value in the in-process CEL engine.
#[derive(Debug, Clone, PartialEq)]
pub enum CelValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    List(Vec<CelValue>),
    Map(BTreeMap<String, CelValue>),
}

impl CelValue {
    pub fn from_json(v: &Value) -> Self {
        match v {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Bool(*b),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(u) = n.as_u64() {
                    Self::Int(i64::try_from(u).unwrap_or(i64::MAX))
                } else {
                    Self::Float(n.as_f64().unwrap_or(0.0))
                }
            }
            Value::String(s) => Self::String(s.clone()),
            Value::Array(arr) => Self::List(arr.iter().map(Self::from_json).collect()),
            Value::Object(map) => Self::Map(
                map.iter()
                    .map(|(k, v)| (k.clone(), Self::from_json(v)))
                    .collect(),
            ),
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(*b),
            Self::Int(i) => Value::Number((*i).into()),
            Self::Float(f) => serde_json::Number::from_f64(*f)
                .map(Value::Number)
                .unwrap_or(Value::Null),
            Self::String(s) => Value::String(s.clone()),
            Self::List(items) => Value::Array(items.iter().map(Self::to_json).collect()),
            Self::Map(map) => {
                let mut out = serde_json::Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), v.to_json());
                }
                Value::Object(out)
            }
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(i) => Some(*i as f64),
            Self::Float(f) => Some(*f),
            _ => None,
        }
    }
}

/// Evaluation environment holding root variables (`object`, `oldObject`, `request`, loop vars).
#[derive(Debug, Clone, Default)]
pub struct CelEnv {
    vars: BTreeMap<String, CelValue>,
}

impl CelEnv {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bind(&mut self, name: impl Into<String>, value: CelValue) {
        self.vars.insert(name.into(), value);
    }

    pub fn from_request(req: &AdmissionRequest) -> Self {
        let mut env = Self::new();
        env.bind("object", CelValue::from_json(&req.object));
        env.bind(
            "oldObject",
            req.old_object
                .as_ref()
                .map(CelValue::from_json)
                .unwrap_or(CelValue::Null),
        );
        let mut req_map = BTreeMap::new();
        req_map.insert(
            "operation".to_string(),
            CelValue::String(req.operation.as_str().to_string()),
        );
        req_map.insert(
            "namespace".to_string(),
            CelValue::String(req.namespace.clone().unwrap_or_default()),
        );
        req_map.insert("name".to_string(), CelValue::String(req.name.clone()));
        req_map.insert(
            "resource".to_string(),
            CelValue::String(req.resource.clone()),
        );
        req_map.insert("group".to_string(), CelValue::String(req.group.clone()));
        req_map.insert("version".to_string(), CelValue::String(req.version.clone()));
        req_map.insert("userInfo".to_string(), req.user_info.to_cel());
        env.bind("request", CelValue::Map(req_map));
        env
    }

    fn with_local(&self, name: &str, value: CelValue) -> Self {
        let mut next = self.clone();
        next.vars.insert(name.to_string(), value);
        next
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Str(String),
    Int(i64),
    Float(f64),
    True,
    False,
    Null,
    In,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Not,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Question,
    Colon,
    Dot,
    Comma,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Eof,
}

fn tokenize(input: &str) -> Result<Vec<Token>, String> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'[' => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            b']' => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            b'{' => {
                tokens.push(Token::LBrace);
                i += 1;
            }
            b'}' => {
                tokens.push(Token::RBrace);
                i += 1;
            }
            b'.' => {
                tokens.push(Token::Dot);
                i += 1;
            }
            b',' => {
                tokens.push(Token::Comma);
                i += 1;
            }
            b'+' => {
                tokens.push(Token::Plus);
                i += 1;
            }
            b'-' => {
                tokens.push(Token::Minus);
                i += 1;
            }
            b'*' => {
                tokens.push(Token::Star);
                i += 1;
            }
            b'/' => {
                tokens.push(Token::Slash);
                i += 1;
            }
            b'%' => {
                tokens.push(Token::Percent);
                i += 1;
            }
            b'?' => {
                tokens.push(Token::Question);
                i += 1;
            }
            b':' => {
                tokens.push(Token::Colon);
                i += 1;
            }
            b'=' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::Eq);
                    i += 2;
                } else {
                    return Err(format!("unexpected '=' at byte {i}"));
                }
            }
            b'!' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::Ne);
                    i += 2;
                } else {
                    tokens.push(Token::Not);
                    i += 1;
                }
            }
            b'<' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::Le);
                    i += 2;
                } else {
                    tokens.push(Token::Lt);
                    i += 1;
                }
            }
            b'>' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::Ge);
                    i += 2;
                } else {
                    tokens.push(Token::Gt);
                    i += 1;
                }
            }
            b'&' => {
                if bytes.get(i + 1) == Some(&b'&') {
                    tokens.push(Token::And);
                    i += 2;
                } else {
                    return Err(format!("unexpected '&' at byte {i}"));
                }
            }
            b'|' => {
                if bytes.get(i + 1) == Some(&b'|') {
                    tokens.push(Token::Or);
                    i += 2;
                } else {
                    return Err(format!("unexpected '|' at byte {i}"));
                }
            }
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = bytes[i];
                    if ch == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                        match bytes[i] {
                            b'n' => s.push('\n'),
                            b'r' => s.push('\r'),
                            b't' => s.push('\t'),
                            b'\\' => s.push('\\'),
                            b'"' => s.push('"'),
                            b'\'' => s.push('\''),
                            other => s.push(other as char),
                        }
                        i += 1;
                    } else if ch == quote {
                        i += 1;
                        closed = true;
                        break;
                    } else {
                        let ch_str = input[i..]
                            .chars()
                            .next()
                            .ok_or_else(|| "invalid utf8 in string".to_string())?;
                        s.push(ch_str);
                        i += ch_str.len_utf8();
                    }
                }
                if !closed {
                    return Err("unterminated string literal".to_string());
                }
                tokens.push(Token::Str(s));
            }
            b'0'..=b'9' => {
                let start = i;
                let mut is_float = false;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i < bytes.len()
                    && bytes[i] == b'.'
                    && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
                {
                    is_float = true;
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                let raw = &input[start..i];
                if is_float {
                    let f = raw
                        .parse::<f64>()
                        .map_err(|_| format!("invalid float '{raw}'"))?;
                    tokens.push(Token::Float(f));
                } else {
                    let n = raw
                        .parse::<i64>()
                        .map_err(|_| format!("invalid int '{raw}'"))?;
                    tokens.push(Token::Int(n));
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let ident = &input[start..i];
                match ident {
                    "true" => tokens.push(Token::True),
                    "false" => tokens.push(Token::False),
                    "null" => tokens.push(Token::Null),
                    "in" => tokens.push(Token::In),
                    _ => tokens.push(Token::Ident(ident.to_string())),
                }
            }
            _ => return Err(format!("unexpected character '{}' at byte {i}", b as char)),
        }
    }
    tokens.push(Token::Eof);
    Ok(tokens)
}

#[derive(Debug, Clone)]
pub enum CelExpr {
    Literal(CelValue),
    Ident(String),
    List(Vec<CelExpr>),
    Map(Vec<(CelExpr, CelExpr)>),
    Field(Box<CelExpr>, String),
    Index(Box<CelExpr>, Box<CelExpr>),
    Unary {
        op: UnaryOp,
        expr: Box<CelExpr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<CelExpr>,
        right: Box<CelExpr>,
    },
    Ternary {
        cond: Box<CelExpr>,
        then_branch: Box<CelExpr>,
        else_branch: Box<CelExpr>,
    },
    Call {
        name: String,
        args: Vec<CelExpr>,
    },
    MethodCall {
        target: Box<CelExpr>,
        method: String,
        args: Vec<CelExpr>,
    },
}

#[derive(Debug, Clone, Copy)]
pub enum UnaryOp {
    Not,
    Neg,
}

#[derive(Debug, Clone, Copy)]
pub enum BinaryOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        self.tokens.get(self.pos).unwrap_or(&Token::Eof)
    }

    fn next(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn expect(&mut self, expected: &Token) -> Result<(), String> {
        let got = self.next();
        if &got == expected {
            Ok(())
        } else {
            Err(format!("expected {expected:?}, got {got:?}"))
        }
    }

    fn parse_expr(&mut self) -> Result<CelExpr, String> {
        let cond = self.parse_or()?;
        if matches!(self.peek(), Token::Question) {
            self.next();
            let then_branch = self.parse_expr()?;
            self.expect(&Token::Colon)?;
            let else_branch = self.parse_expr()?;
            return Ok(CelExpr::Ternary {
                cond: Box::new(cond),
                then_branch: Box::new(then_branch),
                else_branch: Box::new(else_branch),
            });
        }
        Ok(cond)
    }

    fn parse_or(&mut self) -> Result<CelExpr, String> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Token::Or) {
            self.next();
            let right = self.parse_and()?;
            left = CelExpr::Binary {
                op: BinaryOp::Or,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<CelExpr, String> {
        let mut left = self.parse_equality()?;
        while matches!(self.peek(), Token::And) {
            self.next();
            let right = self.parse_equality()?;
            left = CelExpr::Binary {
                op: BinaryOp::And,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_equality(&mut self) -> Result<CelExpr, String> {
        let mut left = self.parse_relational()?;
        loop {
            let op = match self.peek() {
                Token::Eq => BinaryOp::Eq,
                Token::Ne => BinaryOp::Ne,
                _ => break,
            };
            self.next();
            let right = self.parse_relational()?;
            left = CelExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_relational(&mut self) -> Result<CelExpr, String> {
        let mut left = self.parse_additive()?;
        loop {
            let op = match self.peek() {
                Token::Lt => BinaryOp::Lt,
                Token::Le => BinaryOp::Le,
                Token::Gt => BinaryOp::Gt,
                Token::Ge => BinaryOp::Ge,
                Token::In => BinaryOp::In,
                _ => break,
            };
            self.next();
            let right = self.parse_additive()?;
            left = CelExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<CelExpr, String> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek() {
                Token::Plus => BinaryOp::Add,
                Token::Minus => BinaryOp::Sub,
                _ => break,
            };
            self.next();
            let right = self.parse_multiplicative()?;
            left = CelExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<CelExpr, String> {
        let mut left = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Token::Star => BinaryOp::Mul,
                Token::Slash => BinaryOp::Div,
                Token::Percent => BinaryOp::Mod,
                _ => break,
            };
            self.next();
            let right = self.parse_unary()?;
            left = CelExpr::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<CelExpr, String> {
        match self.peek() {
            Token::Not => {
                self.next();
                let expr = self.parse_unary()?;
                Ok(CelExpr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(expr),
                })
            }
            Token::Minus => {
                self.next();
                let expr = self.parse_unary()?;
                Ok(CelExpr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(expr),
                })
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Result<CelExpr, String> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                Token::Dot => {
                    self.next();
                    let field = match self.next() {
                        Token::Ident(s) => s,
                        other => {
                            return Err(format!("expected field name after '.', got {other:?}"));
                        }
                    };
                    if matches!(self.peek(), Token::LParen) {
                        let args = self.parse_arg_list()?;
                        expr = CelExpr::MethodCall {
                            target: Box::new(expr),
                            method: field,
                            args,
                        };
                    } else {
                        expr = CelExpr::Field(Box::new(expr), field);
                    }
                }
                Token::LBracket => {
                    self.next();
                    let index = self.parse_expr()?;
                    self.expect(&Token::RBracket)?;
                    expr = CelExpr::Index(Box::new(expr), Box::new(index));
                }
                Token::LBrace => {
                    // Struct constructor syntax: Object{metadata: Object.metadata{labels: {"k": "v"}}}
                    // or JSONPatch{op: "add", path: "/metadata/labels/x", value: "y"}
                    expr = self.parse_brace_map()?;
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_brace_map(&mut self) -> Result<CelExpr, String> {
        self.expect(&Token::LBrace)?;
        let mut entries = Vec::new();
        if !matches!(self.peek(), Token::RBrace) {
            loop {
                let key = match self.peek() {
                    Token::Ident(s) => {
                        let s = s.clone();
                        self.next();
                        CelExpr::Literal(CelValue::String(s))
                    }
                    _ => self.parse_expr()?,
                };
                self.expect(&Token::Colon)?;
                let val = self.parse_expr()?;
                entries.push((key, val));
                if matches!(self.peek(), Token::Comma) {
                    self.next();
                    if matches!(self.peek(), Token::RBrace) {
                        break;
                    }
                } else {
                    break;
                }
            }
        }
        self.expect(&Token::RBrace)?;
        Ok(CelExpr::Map(entries))
    }

    fn parse_arg_list(&mut self) -> Result<Vec<CelExpr>, String> {
        self.expect(&Token::LParen)?;
        let mut args = Vec::new();
        if !matches!(self.peek(), Token::RParen) {
            loop {
                args.push(self.parse_expr()?);
                if matches!(self.peek(), Token::Comma) {
                    self.next();
                } else {
                    break;
                }
            }
        }
        self.expect(&Token::RParen)?;
        Ok(args)
    }

    fn parse_primary(&mut self) -> Result<CelExpr, String> {
        match self.next() {
            Token::True => Ok(CelExpr::Literal(CelValue::Bool(true))),
            Token::False => Ok(CelExpr::Literal(CelValue::Bool(false))),
            Token::Null => Ok(CelExpr::Literal(CelValue::Null)),
            Token::Int(n) => Ok(CelExpr::Literal(CelValue::Int(n))),
            Token::Float(f) => Ok(CelExpr::Literal(CelValue::Float(f))),
            Token::Str(s) => Ok(CelExpr::Literal(CelValue::String(s))),
            Token::Ident(name) => {
                if matches!(self.peek(), Token::LParen) {
                    let args = self.parse_arg_list()?;
                    Ok(CelExpr::Call { name, args })
                } else {
                    Ok(CelExpr::Ident(name))
                }
            }
            Token::LParen => {
                let inner = self.parse_expr()?;
                self.expect(&Token::RParen)?;
                Ok(inner)
            }
            Token::LBracket => {
                let mut items = Vec::new();
                if !matches!(self.peek(), Token::RBracket) {
                    loop {
                        items.push(self.parse_expr()?);
                        if matches!(self.peek(), Token::Comma) {
                            self.next();
                            if matches!(self.peek(), Token::RBracket) {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                }
                self.expect(&Token::RBracket)?;
                Ok(CelExpr::List(items))
            }
            Token::LBrace => {
                // Rewind one token so parse_brace_map consumes LBrace uniformly.
                self.pos = self.pos.saturating_sub(1);
                self.parse_brace_map()
            }
            other => Err(format!("unexpected token {other:?}")),
        }
    }
}

/// Parses a CEL expression string into an AST.
pub fn parse_cel(expr: &str) -> Result<CelExpr, String> {
    let tokens = tokenize(expr)?;
    let mut parser = Parser { tokens, pos: 0 };
    let ast = parser.parse_expr()?;
    if !matches!(parser.peek(), Token::Eof) {
        return Err(format!("trailing token {:?}", parser.peek()));
    }
    Ok(ast)
}

/// Parses and evaluates a CEL expression against `env`.
pub fn eval_cel(expr: &str, env: &CelEnv) -> Result<CelValue, String> {
    let ast = parse_cel(expr)?;
    eval_ast(&ast, env)
}

fn eval_ast(ast: &CelExpr, env: &CelEnv) -> Result<CelValue, String> {
    match ast {
        CelExpr::Literal(v) => Ok(v.clone()),
        CelExpr::Ident(name) => env
            .vars
            .get(name)
            .cloned()
            .ok_or_else(|| format!("unknown identifier '{name}'")),
        CelExpr::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(eval_ast(item, env)?);
            }
            Ok(CelValue::List(out))
        }
        CelExpr::Map(entries) => {
            let mut out = BTreeMap::new();
            for (k_expr, v_expr) in entries {
                let k = match eval_ast(k_expr, env)? {
                    CelValue::String(s) => s,
                    CelValue::Int(i) => i.to_string(),
                    other => return Err(format!("map key must be string or int, got {other:?}")),
                };
                let v = eval_ast(v_expr, env)?;
                out.insert(k, v);
            }
            Ok(CelValue::Map(out))
        }
        CelExpr::Field(target, field) => {
            let val = eval_ast(target, env)?;
            match val {
                CelValue::Map(map) => Ok(map.get(field).cloned().unwrap_or(CelValue::Null)),
                CelValue::Null => Ok(CelValue::Null),
                _ => Err(format!("cannot access field '{field}' on non-map value")),
            }
        }
        CelExpr::Index(target, index) => {
            let t = eval_ast(target, env)?;
            let idx = eval_ast(index, env)?;
            match (t, idx) {
                (CelValue::Map(map), CelValue::String(k)) => {
                    Ok(map.get(&k).cloned().unwrap_or(CelValue::Null))
                }
                (CelValue::List(list), CelValue::Int(i)) => {
                    if i < 0 || (i as usize) >= list.len() {
                        Err(format!("list index {i} out of bounds"))
                    } else {
                        Ok(list[i as usize].clone())
                    }
                }
                _ => Err("unsupported index operation".to_string()),
            }
        }
        CelExpr::Unary { op, expr } => {
            let v = eval_ast(expr, env)?;
            match (op, v) {
                (UnaryOp::Not, CelValue::Bool(b)) => Ok(CelValue::Bool(!b)),
                (UnaryOp::Neg, CelValue::Int(n)) => Ok(CelValue::Int(-n)),
                (UnaryOp::Neg, CelValue::Float(f)) => Ok(CelValue::Float(-f)),
                _ => Err("invalid unary operand".to_string()),
            }
        }
        CelExpr::Binary { op, left, right } => eval_binary(*op, left, right, env),
        CelExpr::Ternary {
            cond,
            then_branch,
            else_branch,
        } => match eval_ast(cond, env)? {
            CelValue::Bool(true) => eval_ast(then_branch, env),
            CelValue::Bool(false) => eval_ast(else_branch, env),
            _ => Err("ternary condition must evaluate to bool".to_string()),
        },
        CelExpr::Call { name, args } => eval_call(name, args, env),
        CelExpr::MethodCall {
            target,
            method,
            args,
        } => eval_method_call(target, method, args, env),
    }
}

fn eval_binary(
    op: BinaryOp,
    left: &CelExpr,
    right: &CelExpr,
    env: &CelEnv,
) -> Result<CelValue, String> {
    match op {
        BinaryOp::And => {
            let lv = eval_ast(left, env)?;
            match lv {
                CelValue::Bool(false) => Ok(CelValue::Bool(false)),
                CelValue::Bool(true) => match eval_ast(right, env)? {
                    CelValue::Bool(b) => Ok(CelValue::Bool(b)),
                    _ => Err("right operand of && must be bool".to_string()),
                },
                _ => Err("left operand of && must be bool".to_string()),
            }
        }
        BinaryOp::Or => {
            let lv = eval_ast(left, env)?;
            match lv {
                CelValue::Bool(true) => Ok(CelValue::Bool(true)),
                CelValue::Bool(false) => match eval_ast(right, env)? {
                    CelValue::Bool(b) => Ok(CelValue::Bool(b)),
                    _ => Err("right operand of || must be bool".to_string()),
                },
                _ => Err("left operand of || must be bool".to_string()),
            }
        }
        BinaryOp::Eq => {
            let lv = eval_ast(left, env)?;
            let rv = eval_ast(right, env)?;
            Ok(CelValue::Bool(cel_equals(&lv, &rv)))
        }
        BinaryOp::Ne => {
            let lv = eval_ast(left, env)?;
            let rv = eval_ast(right, env)?;
            Ok(CelValue::Bool(!cel_equals(&lv, &rv)))
        }
        BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
            let lv = eval_ast(left, env)?;
            let rv = eval_ast(right, env)?;
            let ord = cel_compare(&lv, &rv)?;
            let res = match op {
                BinaryOp::Lt => ord.is_lt(),
                BinaryOp::Le => ord.is_le(),
                BinaryOp::Gt => ord.is_gt(),
                BinaryOp::Ge => ord.is_ge(),
                _ => unreachable!(),
            };
            Ok(CelValue::Bool(res))
        }
        BinaryOp::In => {
            let lv = eval_ast(left, env)?;
            let rv = eval_ast(right, env)?;
            match rv {
                CelValue::List(items) => {
                    Ok(CelValue::Bool(items.iter().any(|x| cel_equals(&lv, x))))
                }
                CelValue::Map(map) => match lv {
                    CelValue::String(k) => Ok(CelValue::Bool(map.contains_key(&k))),
                    _ => Ok(CelValue::Bool(false)),
                },
                _ => Err("right operand of 'in' must be list or map".to_string()),
            }
        }
        BinaryOp::Add => {
            let lv = eval_ast(left, env)?;
            let rv = eval_ast(right, env)?;
            match (lv, rv) {
                (CelValue::Int(a), CelValue::Int(b)) => Ok(CelValue::Int(a + b)),
                (CelValue::String(a), CelValue::String(b)) => Ok(CelValue::String(a + &b)),
                (a, b) if a.as_f64().is_some() && b.as_f64().is_some() => {
                    Ok(CelValue::Float(a.as_f64().unwrap() + b.as_f64().unwrap()))
                }
                _ => Err("invalid operands for '+'".to_string()),
            }
        }
        BinaryOp::Sub => {
            let lv = eval_ast(left, env)?;
            let rv = eval_ast(right, env)?;
            match (lv, rv) {
                (CelValue::Int(a), CelValue::Int(b)) => Ok(CelValue::Int(a - b)),
                (a, b) if a.as_f64().is_some() && b.as_f64().is_some() => {
                    Ok(CelValue::Float(a.as_f64().unwrap() - b.as_f64().unwrap()))
                }
                _ => Err("invalid operands for '-'".to_string()),
            }
        }
        BinaryOp::Mul => {
            let lv = eval_ast(left, env)?;
            let rv = eval_ast(right, env)?;
            match (lv, rv) {
                (CelValue::Int(a), CelValue::Int(b)) => Ok(CelValue::Int(a * b)),
                (a, b) if a.as_f64().is_some() && b.as_f64().is_some() => {
                    Ok(CelValue::Float(a.as_f64().unwrap() * b.as_f64().unwrap()))
                }
                _ => Err("invalid operands for '*'".to_string()),
            }
        }
        BinaryOp::Div => {
            let lv = eval_ast(left, env)?;
            let rv = eval_ast(right, env)?;
            match (lv, rv) {
                (CelValue::Int(_), CelValue::Int(0)) => Err("division by zero".to_string()),
                (CelValue::Int(a), CelValue::Int(b)) => Ok(CelValue::Int(a / b)),
                (a, b) if a.as_f64().is_some() && b.as_f64().is_some() => {
                    let bf = b.as_f64().unwrap();
                    if bf == 0.0 {
                        Err("division by zero".to_string())
                    } else {
                        Ok(CelValue::Float(a.as_f64().unwrap() / bf))
                    }
                }
                _ => Err("invalid operands for '/'".to_string()),
            }
        }
        BinaryOp::Mod => {
            let lv = eval_ast(left, env)?;
            let rv = eval_ast(right, env)?;
            match (lv, rv) {
                (CelValue::Int(_), CelValue::Int(0)) => Err("modulo by zero".to_string()),
                (CelValue::Int(a), CelValue::Int(b)) => Ok(CelValue::Int(a % b)),
                _ => Err("invalid operands for '%'".to_string()),
            }
        }
    }
}

fn cel_equals(a: &CelValue, b: &CelValue) -> bool {
    match (a, b) {
        (CelValue::Int(x), CelValue::Float(y)) | (CelValue::Float(y), CelValue::Int(x)) => {
            (*x as f64) == *y
        }
        _ => a == b,
    }
}

fn cel_compare(a: &CelValue, b: &CelValue) -> Result<std::cmp::Ordering, String> {
    match (a, b) {
        (CelValue::Int(x), CelValue::Int(y)) => Ok(x.cmp(y)),
        (CelValue::String(x), CelValue::String(y)) => Ok(x.cmp(y)),
        (x, y) if x.as_f64().is_some() && y.as_f64().is_some() => x
            .as_f64()
            .unwrap()
            .partial_cmp(&y.as_f64().unwrap())
            .ok_or_else(|| "cannot compare NaN".to_string()),
        _ => Err(format!("cannot compare {a:?} and {b:?}")),
    }
}

fn eval_has(expr: &CelExpr, env: &CelEnv) -> Result<bool, String> {
    match expr {
        CelExpr::Field(parent, field) => match eval_ast(parent, env) {
            Ok(CelValue::Map(map)) => {
                Ok(map.contains_key(field) && map.get(field) != Some(&CelValue::Null))
            }
            _ => Ok(false),
        },
        CelExpr::Index(parent, key) => {
            let Ok(CelValue::Map(map)) = eval_ast(parent, env) else {
                return Ok(false);
            };
            let Ok(CelValue::String(k)) = eval_ast(key, env) else {
                return Ok(false);
            };
            Ok(map.contains_key(&k) && map.get(&k) != Some(&CelValue::Null))
        }
        _ => Err("has() expects a field or map index expression".to_string()),
    }
}

fn eval_call(name: &str, args: &[CelExpr], env: &CelEnv) -> Result<CelValue, String> {
    match name {
        "has" => {
            if args.len() != 1 {
                return Err("has() takes exactly 1 argument".to_string());
            }
            Ok(CelValue::Bool(eval_has(&args[0], env)?))
        }
        "size" => {
            if args.len() != 1 {
                return Err("size() takes exactly 1 argument".to_string());
            }
            let v = eval_ast(&args[0], env)?;
            eval_size(&v)
        }
        "string" => {
            if args.len() != 1 {
                return Err("string() takes exactly 1 argument".to_string());
            }
            let v = eval_ast(&args[0], env)?;
            let s = match v {
                CelValue::String(s) => s,
                CelValue::Int(i) => i.to_string(),
                CelValue::Float(f) => f.to_string(),
                CelValue::Bool(b) => b.to_string(),
                CelValue::Null => "null".to_string(),
                _ => return Err("cannot convert collection to string".to_string()),
            };
            Ok(CelValue::String(s))
        }
        "int" => {
            if args.len() != 1 {
                return Err("int() takes exactly 1 argument".to_string());
            }
            match eval_ast(&args[0], env)? {
                CelValue::Int(i) => Ok(CelValue::Int(i)),
                CelValue::Float(f) => Ok(CelValue::Int(f as i64)),
                CelValue::String(s) => s
                    .parse::<i64>()
                    .map(CelValue::Int)
                    .map_err(|_| format!("cannot parse int '{s}'")),
                _ => Err("cannot convert value to int".to_string()),
            }
        }
        _ => Err(format!("unknown CEL function '{name}'")),
    }
}

fn eval_size(v: &CelValue) -> Result<CelValue, String> {
    match v {
        CelValue::String(s) => Ok(CelValue::Int(s.chars().count() as i64)),
        CelValue::List(l) => Ok(CelValue::Int(l.len() as i64)),
        CelValue::Map(m) => Ok(CelValue::Int(m.len() as i64)),
        CelValue::Null => Ok(CelValue::Int(0)),
        _ => Err("size() requires string, list, or map".to_string()),
    }
}

fn eval_method_call(
    target: &CelExpr,
    method: &str,
    args: &[CelExpr],
    env: &CelEnv,
) -> Result<CelValue, String> {
    // Handle comprehension macros first: .exists(x, pred), .all(x, pred), .filter(x, pred)
    if matches!(method, "exists" | "all" | "filter") {
        if args.len() != 2 {
            return Err(format!(".{method}() takes 2 arguments (ident, expr)"));
        }
        let CelExpr::Ident(var_name) = &args[0] else {
            return Err(format!(
                "first argument to .{method}() must be an identifier"
            ));
        };
        let predicate = &args[1];
        let items: Vec<CelValue> = match eval_ast(target, env)? {
            CelValue::List(l) => l,
            CelValue::Map(m) => m.into_keys().map(CelValue::String).collect(),
            CelValue::Null => Vec::new(),
            _ => return Err(format!(".{method}() target must be a list or map")),
        };
        return match method {
            "exists" => {
                for item in items {
                    let sub_env = env.with_local(var_name, item);
                    if matches!(eval_ast(predicate, &sub_env)?, CelValue::Bool(true)) {
                        return Ok(CelValue::Bool(true));
                    }
                }
                Ok(CelValue::Bool(false))
            }
            "all" => {
                for item in items {
                    let sub_env = env.with_local(var_name, item);
                    if !matches!(eval_ast(predicate, &sub_env)?, CelValue::Bool(true)) {
                        return Ok(CelValue::Bool(false));
                    }
                }
                Ok(CelValue::Bool(true))
            }
            "filter" => {
                let mut kept = Vec::new();
                for item in items {
                    let sub_env = env.with_local(var_name, item.clone());
                    if matches!(eval_ast(predicate, &sub_env)?, CelValue::Bool(true)) {
                        kept.push(item);
                    }
                }
                Ok(CelValue::List(kept))
            }
            _ => unreachable!(),
        };
    }

    let t = eval_ast(target, env)?;
    match method {
        "startsWith" => {
            if args.len() != 1 {
                return Err(".startsWith() takes 1 argument".to_string());
            }
            match (t, eval_ast(&args[0], env)?) {
                (CelValue::String(s), CelValue::String(p)) => Ok(CelValue::Bool(s.starts_with(&p))),
                _ => Err(".startsWith() requires string target and argument".to_string()),
            }
        }
        "endsWith" => {
            if args.len() != 1 {
                return Err(".endsWith() takes 1 argument".to_string());
            }
            match (t, eval_ast(&args[0], env)?) {
                (CelValue::String(s), CelValue::String(p)) => Ok(CelValue::Bool(s.ends_with(&p))),
                _ => Err(".endsWith() requires string target and argument".to_string()),
            }
        }
        "contains" => {
            if args.len() != 1 {
                return Err(".contains() takes 1 argument".to_string());
            }
            match (t, eval_ast(&args[0], env)?) {
                (CelValue::String(s), CelValue::String(sub)) => {
                    Ok(CelValue::Bool(s.contains(&sub)))
                }
                _ => Err(".contains() requires string target and argument".to_string()),
            }
        }
        "size" => {
            if !args.is_empty() {
                return Err(".size() takes 0 arguments".to_string());
            }
            eval_size(&t)
        }
        _ => Err(format!("unknown CEL method '.{method}()'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pod_request(op: AdmissionOperation) -> AdmissionRequest {
        AdmissionRequest {
            uid: "req-1".to_string(),
            operation: op,
            group: String::new(),
            version: "v1".to_string(),
            resource: "pods".to_string(),
            namespace: Some("prod".to_string()),
            name: "web-1".to_string(),
            object: json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "web-1",
                    "namespace": "prod",
                    "labels": {
                        "app": "web",
                        "tier": "frontend"
                    }
                },
                "spec": {
                    "replicas": 3,
                    "containers": [
                        { "name": "nginx", "image": "registry.example.com/nginx:1.27" },
                        { "name": "sidecar", "image": "registry.example.com/proxy:2.0" }
                    ]
                }
            }),
            old_object: Some(json!({
                "metadata": { "name": "web-1" },
                "spec": { "replicas": 2 }
            })),
            user_info: Default::default(),
        }
    }

    #[test]
    fn cel_evaluates_common_k8s_expressions() {
        let req = sample_pod_request(AdmissionOperation::Update);
        let env = CelEnv::from_request(&req);

        assert_eq!(
            eval_cel("object.metadata.namespace == 'prod'", &env).unwrap(),
            CelValue::Bool(true)
        );
        assert_eq!(
            eval_cel("request.operation in ['CREATE', 'UPDATE']", &env).unwrap(),
            CelValue::Bool(true)
        );
        assert_eq!(
            eval_cel(
                "has(object.metadata.labels) && object.metadata.labels.app == 'web'",
                &env
            )
            .unwrap(),
            CelValue::Bool(true)
        );
        assert_eq!(
            eval_cel("!has(object.metadata.annotations)", &env).unwrap(),
            CelValue::Bool(true)
        );
        assert_eq!(
            eval_cel(
                "object.spec.containers.all(c, c.image.startsWith('registry.example.com/'))",
                &env
            )
            .unwrap(),
            CelValue::Bool(true)
        );
        assert_eq!(
            eval_cel(
                "object.spec.containers.exists(c, c.image.contains(':latest'))",
                &env
            )
            .unwrap(),
            CelValue::Bool(false)
        );
        assert_eq!(
            eval_cel(
                "object.spec.replicas >= oldObject.spec.replicas && object.spec.replicas <= 5",
                &env
            )
            .unwrap(),
            CelValue::Bool(true)
        );
    }

    #[test]
    fn json_patch_applies_add_replace_remove_and_test() {
        let mut obj = json!({
            "metadata": { "name": "demo", "labels": { "env": "dev" } },
            "spec": { "containers": [{ "name": "app" }] }
        });
        let ops = vec![
            json!({ "op": "test", "path": "/metadata/labels/env", "value": "dev" }),
            json!({ "op": "replace", "path": "/metadata/labels/env", "value": "prod" }),
            json!({ "op": "add", "path": "/metadata/annotations/injected", "value": "true" }),
            json!({ "op": "add", "path": "/spec/containers/-", "value": { "name": "sidecar" } }),
            json!({ "op": "remove", "path": "/metadata/labels/env" }),
        ];
        apply_json_patch(&mut obj, &ops).unwrap();
        assert_eq!(obj["metadata"]["annotations"]["injected"], "true");
        assert!(obj["metadata"]["labels"].get("env").is_none());
        assert_eq!(obj["spec"]["containers"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn conversion_webhook_converts_v1_hostport_to_v2_host_and_port() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = sock.read(&mut buf).await.unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]);
            let body_pos = req_str.find("\r\n\r\n").unwrap() + 4;
            let review: Value = serde_json::from_str(&req_str[body_pos..]).unwrap();
            let uid = review["request"]["uid"].as_str().unwrap_or("");
            let desired = review["request"]["desiredAPIVersion"]
                .as_str()
                .unwrap_or("");
            let mut converted = Vec::new();
            for obj in review["request"]["objects"].as_array().unwrap() {
                let mut out = obj.clone();
                if let Some(m) = out.as_object_mut() {
                    m.insert("apiVersion".to_string(), Value::String(desired.to_string()));
                    if let Some(hp) = m
                        .remove("hostPort")
                        .and_then(|v| v.as_str().map(ToString::to_string))
                        && let Some((h, p)) = hp.split_once(':')
                    {
                        m.insert("host".to_string(), Value::String(h.to_string()));
                        m.insert("port".to_string(), Value::String(p.to_string()));
                    }
                }
                converted.push(out);
            }
            let resp_body = serde_json::to_vec(&json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "ConversionReview",
                "response": {
                    "uid": uid,
                    "result": { "status": "Success" },
                    "convertedObjects": converted
                }
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.write_all(&resp_body).await.unwrap();
        });

        let cc = WebhookClientConfig {
            url: Some(format!("http://{addr}/convert")),
            service: None,
            ca_bundle: None,
        };
        let v1_obj = json!({
            "apiVersion": "stable.example.com/v1",
            "kind": "CronTab",
            "metadata": { "name": "ct1" },
            "hostPort": "host1:8080"
        });
        let out = call_conversion_webhook(&cc, "stable.example.com/v2", vec![v1_obj], None)
            .await
            .unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["apiVersion"], "stable.example.com/v2");
        assert_eq!(out[0]["host"], "host1");
        assert_eq!(out[0]["port"], "8080");
        assert!(out[0].get("hostPort").is_none());
        let _ = srv.await;
    }

    #[tokio::test]
    async fn validating_admission_policy_binds_namespace_object() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();
        let ns = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "prod-ns", "labels": { "env": "prod" } }
        });
        store
            .put(
                b"k8s/v1/namespaces/_cluster/prod-ns".to_vec(),
                serde_json::to_vec(&ns).unwrap(),
            )
            .unwrap();

        let reg = AdmissionRegistry::new();
        let policy = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": { "name": "check-ns-label" },
            "spec": {
                "matchConstraints": {
                    "resourceRules": [{
                        "apiGroups": ["apps"],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["deployments"]
                    }]
                },
                "validations": [{
                    "expression": "namespaceObject.metadata.labels['env'] != 'prod' || object.spec.replicas <= 5",
                    "message": "too many replicas in prod"
                }]
            }
        });
        let binding = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": { "name": "check-ns-label-binding" },
            "spec": {
                "policyName": "check-ns-label",
                "validationActions": ["Deny"]
            }
        });
        reg.upsert_from_object("validatingadmissionpolicies", &policy)
            .unwrap();
        reg.upsert_from_object("validatingadmissionpolicybindings", &binding)
            .unwrap();

        let deny_req = AdmissionRequest {
            uid: "u1".to_string(),
            operation: AdmissionOperation::Create,
            group: "apps".to_string(),
            version: "v1".to_string(),
            resource: "deployments".to_string(),
            namespace: Some("prod-ns".to_string()),
            name: "web".to_string(),
            object: json!({ "spec": { "replicas": 10 } }),
            old_object: None,
            user_info: Default::default(),
        };
        let dec = reg.admit_with_store(deny_req, Some(&store)).await;
        assert!(
            matches!(dec, AdmissionDecision::Deny { message, .. } if message.contains("too many replicas in prod"))
        );
    }

    #[tokio::test]
    async fn validating_admission_policy_denies_and_allows() {
        let reg = AdmissionRegistry::new();
        let policy = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": { "name": "no-latest-tag" },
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
                    "expression": "!object.spec.containers.exists(c, c.image.endsWith(':latest'))",
                    "message": "container images must not use :latest tag"
                }]
            }
        });
        reg.upsert_from_object(VALIDATING_POLICY_PLURAL, &policy)
            .unwrap();

        // An unbound ValidatingAdmissionPolicy must not deny requests.
        let mut unbound_bad_req = sample_pod_request(AdmissionOperation::Create);
        unbound_bad_req.object["spec"]["containers"][0]["image"] = json!("nginx:latest");
        assert!(matches!(
            reg.admit(unbound_bad_req).await,
            AdmissionDecision::Allow { .. }
        ));

        let binding = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": { "name": "no-latest-tag-binding" },
            "spec": {
                "policyName": "no-latest-tag",
                "validationActions": ["Deny"]
            }
        });
        reg.upsert_from_object(VALIDATING_POLICY_BINDING_PLURAL, &binding)
            .unwrap();

        let ok_req = sample_pod_request(AdmissionOperation::Create);
        assert!(matches!(
            reg.admit(ok_req).await,
            AdmissionDecision::Allow { .. }
        ));

        let mut bad_req = sample_pod_request(AdmissionOperation::Create);
        bad_req.object["spec"]["containers"][0]["image"] = json!("nginx:latest");
        match reg.admit(bad_req).await {
            AdmissionDecision::Deny {
                message,
                status_code,
                reason,
            } => {
                assert_eq!(status_code, 422);
                assert_eq!(reason, "Invalid");
                assert!(message.contains("must not use :latest tag"));
            }
            AdmissionDecision::Allow { .. } => panic!("expected deny"),
        }
    }
    #[test]
    fn resolve_webhook_target_resolves_service_endpoints_and_cluster_ip_fallback() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();

        let svc = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "wh-svc", "namespace": "wh-ns" },
            "spec": {
                "clusterIP": "10.96.0.42",
                "ports": [{ "name": "https", "port": 443, "targetPort": 8443 }]
            }
        });
        store
            .put(
                b"k8s/v1/services/wh-ns/wh-svc".to_vec(),
                serde_json::to_vec(&svc).unwrap(),
            )
            .unwrap();

        let cc = WebhookClientConfig {
            url: None,
            service: Some(WebhookServiceReference {
                namespace: "wh-ns".to_string(),
                name: "wh-svc".to_string(),
                path: Some("mutate-pods".to_string()),
                port: None,
            }),
            ca_bundle: None,
        };

        // Without Endpoints, synthetic ClusterIP routes to loopback with targetPort 8443 while keeping SNI.
        let fallback = resolve_webhook_target(&cc, Some(&store)).unwrap();
        assert!(fallback.is_https);
        assert_eq!(fallback.connect_addr, "127.0.0.1:8443");
        assert_eq!(fallback.sni_name, "wh-svc.wh-ns.svc");
        assert_eq!(fallback.host_header, "wh-svc.wh-ns.svc:443");
        assert_eq!(fallback.path, "/mutate-pods");

        // With a Pod IP Endpoint (10.244.0.15), routes directly to the pod's isolated netns IP while keeping SNI.
        let synth_ep = json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": { "name": "wh-svc", "namespace": "wh-ns" },
            "subsets": [{
                "addresses": [{ "ip": "10.244.0.15" }],
                "ports": [{ "name": "https", "port": 8443 }]
            }]
        });
        store
            .put(
                b"k8s/v1/endpoints/wh-ns/wh-svc".to_vec(),
                serde_json::to_vec(&synth_ep).unwrap(),
            )
            .unwrap();
        let synth_resolved = resolve_webhook_target(&cc, Some(&store)).unwrap();
        assert!(synth_resolved.is_https);
        assert_eq!(synth_resolved.connect_addr, "10.244.0.15:8443");
        assert_eq!(synth_resolved.sni_name, "wh-svc.wh-ns.svc");
        assert_eq!(synth_resolved.host_header, "wh-svc.wh-ns.svc:443");

        // With ready Endpoints, resolves to Pod IP + targetPort 8443.
        let ep = json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": { "name": "wh-svc", "namespace": "wh-ns" },
            "subsets": [{
                "addresses": [{ "ip": "127.0.0.1" }],
                "ports": [{ "name": "https", "port": 8443 }]
            }]
        });
        store
            .put(
                b"k8s/v1/endpoints/wh-ns/wh-svc".to_vec(),
                serde_json::to_vec(&ep).unwrap(),
            )
            .unwrap();

        let resolved = resolve_webhook_target(&cc, Some(&store)).unwrap();
        assert!(resolved.is_https);
        assert_eq!(resolved.connect_addr, "127.0.0.1:8443");
        assert_eq!(resolved.sni_name, "wh-svc.wh-ns.svc");
        assert_eq!(resolved.host_header, "wh-svc.wh-ns.svc:443");
        assert_eq!(resolved.path, "/mutate-pods");
    }

    #[test]
    fn decode_ca_bundle_pem_decodes_base64_and_rejects_invalid() {
        let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let b64 = base64::engine::general_purpose::STANDARD.encode(pem.as_bytes());
        assert_eq!(
            decode_ca_bundle_pem(Some(&b64)).unwrap().as_deref(),
            Some(pem)
        );
        assert_eq!(decode_ca_bundle_pem(None).unwrap(), None);
        assert_eq!(decode_ca_bundle_pem(Some("   ")).unwrap(), None);
        assert!(decode_ca_bundle_pem(Some("not-valid-base64!!!")).is_err());
    }

    #[tokio::test]
    async fn mutating_webhook_via_client_config_service_https_with_ca_bundle_and_v1beta1() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Store::open(dir.path(), tachyk_store::StoreConfig::default()).unwrap();

        // Generate a dedicated CA + server cert whose SAN covers kubernetes.default.svc.
        let bundle = tachyk_security::generate_cluster_tls_bundle(&[]).unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(bundle.server_config);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wh_port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = tls.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]);
            assert!(req_text.starts_with("POST /mutate?timeout=10s HTTP/1.1"));
            let body_pos = req_text.find("\r\n\r\n").unwrap() + 4;
            let review: Value = serde_json::from_str(&req_text[body_pos..]).unwrap();
            assert_eq!(review["apiVersion"], "admission.k8s.io/v1beta1");
            let uid = review["request"]["uid"].as_str().unwrap();

            let patch = json!([{
                "op": "add",
                "path": "/metadata/labels/mutated-by-svc",
                "value": "true"
            }]);
            let patch_b64 = base64::engine::general_purpose::STANDARD
                .encode(serde_json::to_vec(&patch).unwrap());
            let resp_body = json!({
                "apiVersion": "admission.k8s.io/v1beta1",
                "kind": "AdmissionReview",
                "response": {
                    "uid": uid,
                    "allowed": true,
                    "patchType": "JSONPatch",
                    "patch": patch_b64
                }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            tls.write_all(resp.as_bytes()).await.unwrap();
            let _ = tls.shutdown().await;
        });

        let svc = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "kubernetes", "namespace": "default" },
            "spec": {
                "clusterIP": "10.96.0.99",
                "ports": [{ "name": "https", "port": 443, "targetPort": wh_port }]
            }
        });
        let ep = json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": { "name": "kubernetes", "namespace": "default" },
            "subsets": [{
                "addresses": [{ "ip": "127.0.0.1" }],
                "ports": [{ "name": "https", "port": wh_port }]
            }]
        });
        store
            .put(
                b"k8s/v1/services/default/kubernetes".to_vec(),
                serde_json::to_vec(&svc).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/endpoints/default/kubernetes".to_vec(),
                serde_json::to_vec(&ep).unwrap(),
            )
            .unwrap();

        let ca_b64 =
            base64::engine::general_purpose::STANDARD.encode(bundle.ca_cert_pem.as_bytes());
        let reg = AdmissionRegistry::new();
        let cfg = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingWebhookConfiguration",
            "metadata": { "name": "svc-mutator" },
            "webhooks": [{
                "name": "mutate.wh-test.svc",
                "admissionReviewVersions": ["v1beta1"],
                "clientConfig": {
                    "service": {
                        "namespace": "default",
                        "name": "kubernetes",
                        "path": "/mutate",
                        "port": 443
                    },
                    "caBundle": ca_b64
                },
                "rules": [{
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["pods"]
                }],
                "failurePolicy": "Fail"
            }]
        });
        reg.upsert_from_object(MUTATING_WEBHOOK_PLURAL, &cfg)
            .unwrap();

        let req = sample_pod_request(AdmissionOperation::Create);
        match reg.admit_with_store(req, Some(&store)).await {
            AdmissionDecision::Allow { mutated_object } => {
                assert_eq!(
                    mutated_object["metadata"]["labels"]["mutated-by-svc"],
                    "true"
                );
            }
            AdmissionDecision::Deny { message, .. } => {
                panic!("expected allow with mutation, got deny: {message}");
            }
        }
        srv.await.unwrap();
    }

    #[test]
    fn webhook_namespace_and_object_selectors_filter_requests() {
        let dir = std::env::temp_dir().join(format!(
            "tachyk-adm-sel-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(&dir, tachyk_store::StoreConfig::default()).unwrap();
        let ns_a = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "ns-a", "labels": { "env": "prod" } }
        });
        let ns_b = json!({
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": { "name": "ns-b", "labels": { "env": "dev" } }
        });
        store
            .put(
                b"k8s/v1/namespaces/_cluster/ns-a".to_vec(),
                serde_json::to_vec(&ns_a).unwrap(),
            )
            .unwrap();
        store
            .put(
                b"k8s/v1/namespaces/_cluster/ns-b".to_vec(),
                serde_json::to_vec(&ns_b).unwrap(),
            )
            .unwrap();

        let wh = WebhookConfig {
            name: "filter.example.com".to_string(),
            rules: vec![RuleWithOperations {
                api_groups: vec!["".to_string()],
                api_versions: vec!["v1".to_string()],
                operations: vec!["CREATE".to_string()],
                resources: vec!["configmaps".to_string()],
            }],
            client_config: WebhookClientConfig {
                url: Some("https://127.0.0.1:8443/mutate".to_string()),
                service: None,
                ca_bundle: None,
            },
            namespace_selector: Some(json!({ "matchLabels": { "env": "prod" } })),
            object_selector: Some(json!({
                "matchExpressions": [{ "key": "skip-me", "operator": "DoesNotExist" }]
            })),
            ..WebhookConfig::default()
        };

        let matching_req = AdmissionRequest {
            uid: "u1".to_string(),
            operation: AdmissionOperation::Create,
            group: "".to_string(),
            version: "v1".to_string(),
            resource: "configmaps".to_string(),
            namespace: Some("ns-a".to_string()),
            name: "cm1".to_string(),
            object: json!({ "metadata": { "name": "cm1", "labels": { "app": "ok" } } }),
            old_object: None,
            user_info: Default::default(),
        };
        assert!(wh.matches_with_store(&matching_req, Some(&store)));

        // Wrong namespace label -> skipped
        let wrong_ns = AdmissionRequest {
            namespace: Some("ns-b".to_string()),
            ..matching_req.clone()
        };
        assert!(!wh.matches_with_store(&wrong_ns, Some(&store)));

        // Matching objectSelector exclusion ('skip-me') -> skipped
        let skipped_obj = AdmissionRequest {
            object: json!({ "metadata": { "name": "cm2", "labels": { "skip-me": "true" } } }),
            ..matching_req
        };
        assert!(!wh.matches_with_store(&skipped_obj, Some(&store)));
    }

    #[test]
    fn webhook_configuration_validation_rejects_invalid_fields() {
        let invalid_side_effects = json!({
            "webhooks": [{
                "name": "bad.example.com",
                "sideEffects": "Some",
                "clientConfig": { "url": "https://127.0.0.1:8443/v" }
            }]
        });
        assert!(parse_webhooks(&invalid_side_effects).is_err());

        let invalid_timeout = json!({
            "webhooks": [{
                "name": "bad.example.com",
                "timeoutSeconds": 0,
                "clientConfig": { "url": "https://127.0.0.1:8443/v" }
            }]
        });
        assert!(parse_webhooks(&invalid_timeout).is_err());

        let both_url_and_svc = json!({
            "webhooks": [{
                "name": "bad.example.com",
                "clientConfig": {
                    "url": "https://127.0.0.1:8443/v",
                    "service": { "namespace": "default", "name": "wh" }
                }
            }]
        });
        assert!(parse_webhooks(&both_url_and_svc).is_err());

        let valid = json!({
            "webhooks": [{
                "name": "ok.example.com",
                "sideEffects": "None",
                "failurePolicy": "Fail",
                "matchPolicy": "Equivalent",
                "timeoutSeconds": 10,
                "admissionReviewVersions": ["v1"],
                "clientConfig": { "url": "https://127.0.0.1:8443/v" }
            }]
        });
        assert!(parse_webhooks(&valid).is_ok());
    }

    #[test]
    fn webhook_validation_rejects_invalid_match_conditions() {
        let reg = AdmissionRegistry::new();
        let bad_syntax = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "bad-mc" },
            "webhooks": [{
                "name": "w.example.com",
                "clientConfig": { "url": "https://127.0.0.1:443/validate" },
                "rules": [{ "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["configmaps"] }],
                "admissionReviewVersions": ["v1"],
                "sideEffects": "None",
                "matchConditions": [{ "name": "bad", "expression": "undeclaredVar == 1" }]
            }]
        });
        assert!(
            reg.upsert_from_object(VALIDATING_WEBHOOK_PLURAL, &bad_syntax)
                .is_err()
        );

        let bad_non_bool = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "MutatingWebhookConfiguration",
            "metadata": { "name": "bad-mc-2" },
            "webhooks": [{
                "name": "m.example.com",
                "clientConfig": { "url": "https://127.0.0.1:443/mutate" },
                "rules": [{ "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["configmaps"] }],
                "admissionReviewVersions": ["v1"],
                "sideEffects": "None",
                "matchConditions": [{ "name": "bad", "expression": "123" }]
            }]
        });
        assert!(
            reg.upsert_from_object(MUTATING_WEBHOOK_PLURAL, &bad_non_bool)
                .is_err()
        );

        let good_mc = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingWebhookConfiguration",
            "metadata": { "name": "good-mc" },
            "webhooks": [{
                "name": "w.example.com",
                "clientConfig": { "url": "https://127.0.0.1:443/validate" },
                "rules": [{ "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["configmaps"] }],
                "admissionReviewVersions": ["v1"],
                "sideEffects": "None",
                "matchConditions": [{ "name": "skip-system", "expression": "object.metadata.namespace != 'kube-system'" }]
            }]
        });
        assert!(
            reg.upsert_from_object(VALIDATING_WEBHOOK_PLURAL, &good_mc)
                .is_ok()
        );

        for expr in [
            "object.metadata.name",
            "request.nonExistentField == 'foo'",
            "request.operation == 'CREATE' &&",
            "object.metadata.name === 'foo'",
        ] {
            let invalid_mc = json!({
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingWebhookConfiguration",
                "metadata": { "name": "invalid-mc" },
                "webhooks": [{
                    "name": "w.example.com",
                    "clientConfig": { "url": "https://127.0.0.1:443/validate" },
                    "rules": [{ "apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["configmaps"] }],
                    "admissionReviewVersions": ["v1"],
                    "sideEffects": "None",
                    "matchConditions": [{ "name": "bad", "expression": expr }]
                }]
            });
            let err = reg
                .upsert_from_object(VALIDATING_WEBHOOK_PLURAL, &invalid_mc)
                .expect_err(&format!("expected expression '{expr}' to be rejected"));
            assert!(
                err.contains("compilation failed"),
                "expected 'compilation failed' in error for '{expr}', got: {err}"
            );
        }
    }

    #[test]
    fn resolve_webhook_target_uses_remote_pod_host_ip_and_not_ready_endpoints() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Store::open(tmp.path(), tachyk_store::StoreConfig::default()).unwrap();
        let svc = json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": { "name": "e2e-test-webhook", "namespace": "webhook-ns" },
            "spec": {
                "clusterIP": "10.96.0.55",
                "ports": [{ "name": "https", "port": 443, "targetPort": 8443 }]
            }
        });
        store
            .put(
                b"k8s/v1/services/webhook-ns/e2e-test-webhook".to_vec(),
                serde_json::to_vec(&svc).unwrap(),
            )
            .unwrap();
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": "sample-webhook-0", "namespace": "webhook-ns" },
            "status": {
                "phase": "Running",
                "podIP": "10.244.1.12",
                "hostIP": "78.232.59.233"
            }
        });
        store
            .put(
                b"k8s/v1/pods/webhook-ns/sample-webhook-0".to_vec(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();
        // Only notReadyAddresses populated initially.
        let ep = json!({
            "apiVersion": "v1",
            "kind": "Endpoints",
            "metadata": { "name": "e2e-test-webhook", "namespace": "webhook-ns" },
            "subsets": [{
                "notReadyAddresses": [{
                    "ip": "10.244.1.12",
                    "targetRef": { "kind": "Pod", "namespace": "webhook-ns", "name": "sample-webhook-0" }
                }],
                "ports": [{ "name": "https", "port": 8443 }]
            }]
        });
        store
            .put(
                b"k8s/v1/endpoints/webhook-ns/e2e-test-webhook".to_vec(),
                serde_json::to_vec(&ep).unwrap(),
            )
            .unwrap();

        let cfg = WebhookClientConfig {
            url: None,
            service: Some(WebhookServiceReference {
                namespace: "webhook-ns".to_string(),
                name: "e2e-test-webhook".to_string(),
                path: Some("/validate".to_string()),
                port: Some(443),
            }),
            ca_bundle: None,
        };
        let target = resolve_webhook_target(&cfg, Some(&store)).unwrap();
        assert_eq!(target.connect_addr, "10.244.1.12:8443");
        assert_eq!(target.sni_name, "e2e-test-webhook.webhook-ns.svc");
        assert_eq!(target.path, "/validate");
    }

    #[tokio::test]
    async fn validating_admission_policy_supports_variables_and_binding_actions() {
        let reg = AdmissionRegistry::new();
        let policy = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicy",
            "metadata": { "name": "var-policy" },
            "spec": {
                "matchConstraints": {
                    "resourceRules": [{
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["pods"]
                    }]
                },
                "variables": [{
                    "name": "podName",
                    "expression": "object.metadata.name"
                }],
                "validations": [{
                    "expression": "variables.podName != 'blocked'",
                    "message": "blocked name"
                }]
            }
        });
        reg.upsert_from_object(VALIDATING_POLICY_PLURAL, &policy)
            .unwrap();
        let binding = json!({
            "apiVersion": "admissionregistration.k8s.io/v1",
            "kind": "ValidatingAdmissionPolicyBinding",
            "metadata": { "name": "var-binding" },
            "spec": {
                "policyName": "var-policy",
                "validationActions": ["Deny"]
            }
        });
        reg.upsert_from_object(VALIDATING_POLICY_BINDING_PLURAL, &binding)
            .unwrap();

        let mut req = sample_pod_request(AdmissionOperation::Create);
        req.object["metadata"]["name"] = json!("blocked");
        assert!(matches!(
            reg.admit(req).await,
            AdmissionDecision::Deny { .. }
        ));

        let mut ok_req = sample_pod_request(AdmissionOperation::Create);
        ok_req.object["metadata"]["name"] = json!("allowed");
        assert!(matches!(
            reg.admit(ok_req).await,
            AdmissionDecision::Allow { .. }
        ));
    }

    #[tokio::test]
    async fn slow_webhook_timeout_error_includes_path_and_timeout_query() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let wh = WebhookConfig {
            name: "allow-configmap-with-delay-webhook.k8s.io".to_string(),
            rules: vec![],
            failure_policy: Some("Fail".to_string()),
            match_policy: Some("Equivalent".to_string()),
            side_effects: Some("None".to_string()),
            reinvocation_policy: Some("Never".to_string()),
            namespace_selector: None,
            object_selector: None,
            match_conditions: vec![],
            client_config: WebhookClientConfig {
                url: Some(format!("http://{addr}/always-allow-delay-5s")),
                service: None,
                ca_bundle: None,
            },
            admission_review_versions: vec!["v1".to_string()],
            timeout_seconds: Some(1),
        };
        let req = AdmissionRequest {
            uid: "timeout-uid".to_string(),
            operation: AdmissionOperation::Create,
            group: "".to_string(),
            version: "v1".to_string(),
            resource: "configmaps".to_string(),
            namespace: Some("default".to_string()),
            name: "slow-cm".to_string(),
            object: json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "slow-cm"}}),
            old_object: None,
            user_info: Default::default(),
        };
        let err = match call_webhook(&wh, &req, None).await {
            Err(e) => e,
            Ok(_) => panic!("expected timeout error"),
        };
        assert!(
            err.contains("context deadline exceeded"),
            "expected context deadline exceeded"
        );
        assert!(
            err.contains("/always-allow-delay-5s?timeout=1s"),
            "expected webhook path with ?timeout=1s"
        );
        server.abort();
    }
    #[test]
    fn rule_with_operations_matches_subresource_wildcards() {
        let attach_req = AdmissionRequest {
            uid: "u-attach".to_string(),
            operation: AdmissionOperation::Connect,
            group: String::new(),
            version: "v1".to_string(),
            resource: "pods/attach".to_string(),
            namespace: Some("default".to_string()),
            name: "p1".to_string(),
            object: json!({"kind": "PodAttachOptions"}),
            old_object: None,
            user_info: Default::default(),
        };
        let rule_exact = RuleWithOperations {
            api_groups: vec![String::new()],
            api_versions: vec!["v1".to_string()],
            operations: vec!["CONNECT".to_string()],
            resources: vec!["pods/attach".to_string()],
        };
        assert!(rule_exact.matches(&attach_req));

        let rule_pod_wild = RuleWithOperations {
            api_groups: vec![String::new()],
            api_versions: vec!["v1".to_string()],
            operations: vec!["CONNECT".to_string()],
            resources: vec!["pods/*".to_string()],
        };
        assert!(rule_pod_wild.matches(&attach_req));

        let rule_sub_wild = RuleWithOperations {
            api_groups: vec![String::new()],
            api_versions: vec!["v1".to_string()],
            operations: vec!["CONNECT".to_string()],
            resources: vec!["*/attach".to_string()],
        };
        assert!(rule_sub_wild.matches(&attach_req));

        let rule_other_sub = RuleWithOperations {
            api_groups: vec![String::new()],
            api_versions: vec!["v1".to_string()],
            operations: vec!["CONNECT".to_string()],
            resources: vec!["pods/exec".to_string()],
        };
        assert!(!rule_other_sub.matches(&attach_req));
    }
}

/// Validates admission webhook URL host/path against SSRF (IMDS/link-local),
/// HTTP header/CRLF smuggling, and external cleartext HTTP.
fn validate_webhook_url_parts(is_https: bool, host_port: &str, path: &str) -> Result<(), String> {
    if host_port.is_empty()
        || host_port.contains('@')
        || host_port
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(format!("invalid webhook URL authority: '{host_port}'"));
    }
    if path.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid webhook URL path: contains control characters or whitespace".into());
    }
    let host = host_without_port(host_port).to_ascii_lowercase();
    if host.is_empty()
        || host == "metadata.google.internal"
        || host == "metadata.goog"
        || host == "169.254.169.254"
        || host == "169.254.170.2"
        || host == "fd00:ec2::254"
    {
        return Err(format!(
            "webhook URL host '{host}' is blocked (metadata/IMDS)"
        ));
    }
    let is_loopback = if host == "localhost" {
        true
    } else if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let blocked = match ip {
            std::net::IpAddr::V4(v4) => v4.is_link_local() || v4.is_unspecified(),
            std::net::IpAddr::V6(v6) => {
                v6.is_unspecified()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_link_local() || v4.is_unspecified())
            }
        };
        if blocked {
            return Err(format!(
                "webhook URL IP '{ip}' is blocked (link-local or unspecified)"
            ));
        }
        ip.is_loopback()
    } else {
        false
    };
    if !is_https && !is_loopback {
        return Err(format!(
            "external admission webhook URL must use https:// (host '{host}')"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod webhook_ssrf_tests {
    use super::*;

    fn cfg_url(u: &str) -> WebhookClientConfig {
        WebhookClientConfig {
            url: Some(u.to_string()),
            service: None,
            ca_bundle: None,
        }
    }

    #[test]
    fn webhook_target_blocks_imds_crlf_and_external_http() {
        assert!(
            resolve_webhook_target(&cfg_url("http://169.254.169.254/latest/meta-data"), None)
                .is_err()
        );
        assert!(
            resolve_webhook_target(&cfg_url("https://169.254.169.254/validate"), None).is_err()
        );
        assert!(
            resolve_webhook_target(&cfg_url("https://metadata.google.internal/validate"), None)
                .is_err()
        );
        assert!(resolve_webhook_target(&cfg_url("https://[fe80::1]:443/validate"), None).is_err());
        assert!(resolve_webhook_target(&cfg_url("https://[fd00:ec2::254]/latest"), None).is_err());
        assert!(
            resolve_webhook_target(&cfg_url("https://webhook.local/validate\r\nX-Bad: 1"), None)
                .is_err()
        );
        assert!(
            resolve_webhook_target(&cfg_url("https://user@webhook.local/validate"), None).is_err()
        );
        assert!(
            resolve_webhook_target(&cfg_url("http://webhook.example.com/validate"), None).is_err()
        );
        // Valid HTTPS external and loopback HTTP test endpoints still work
        assert!(
            resolve_webhook_target(&cfg_url("https://webhook.example.com:8443/validate"), None)
                .is_ok()
        );
        assert!(resolve_webhook_target(&cfg_url("http://127.0.0.1:18443/validate"), None).is_ok());
    }
}

#[cfg(test)]
mod admission_user_info_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn capture_webhook_review(user_info: AdmissionUserInfo) -> Value {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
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
            let body = br#"{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","response":{"uid":"u","allowed":true}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.write_all(body).await.unwrap();
            let pos = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            serde_json::from_slice::<Value>(&buf[pos + 4..]).unwrap()
        });
        let wh = WebhookConfig {
            name: "capture.example.com".to_string(),
            rules: vec![],
            failure_policy: Some("Fail".to_string()),
            match_policy: Some("Equivalent".to_string()),
            side_effects: Some("None".to_string()),
            reinvocation_policy: Some("Never".to_string()),
            namespace_selector: None,
            object_selector: None,
            match_conditions: vec![],
            client_config: WebhookClientConfig {
                url: Some(format!("http://{addr}/validate")),
                service: None,
                ca_bundle: None,
            },
            admission_review_versions: vec!["v1".to_string()],
            timeout_seconds: Some(5),
        };
        let mut req = AdmissionRequest {
            uid: "userinfo-uid".to_string(),
            operation: AdmissionOperation::Create,
            group: String::new(),
            version: "v1".to_string(),
            resource: "pods".to_string(),
            namespace: Some("prod".to_string()),
            name: "web-1".to_string(),
            object: json!({"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "web-1"}}),
            old_object: None,
            user_info: Default::default(),
        };
        req.user_info = user_info;
        let _ = call_webhook(&wh, &req, None).await;
        server.await.unwrap()
    }

    #[tokio::test]
    async fn webhook_receives_real_caller_user_info() {
        let mut extra = BTreeMap::new();
        extra.insert(
            "authentication.kubernetes.io/pod-name".to_string(),
            vec!["web-1".to_string()],
        );
        let review = capture_webhook_review(AdmissionUserInfo {
            username: "system:serviceaccount:prod:builder".to_string(),
            uid: "sa-uid-1".to_string(),
            groups: vec![
                "system:serviceaccounts".to_string(),
                "system:serviceaccounts:prod".to_string(),
                "system:authenticated".to_string(),
            ],
            extra,
        })
        .await;
        let ui = &review["request"]["userInfo"];
        assert_eq!(ui["username"], "system:serviceaccount:prod:builder");
        assert_eq!(ui["uid"], "sa-uid-1");
        assert_eq!(ui["groups"][1], "system:serviceaccounts:prod");
        assert_eq!(
            ui["extra"]["authentication.kubernetes.io/pod-name"][0],
            "web-1"
        );
        let text = review.to_string();
        assert!(!text.contains("system:masters"), "{text}");
        assert!(!text.contains("system:admin"), "{text}");
    }

    #[tokio::test]
    async fn webhook_without_resolved_caller_is_anonymous() {
        let review = capture_webhook_review(AdmissionUserInfo::default()).await;
        let ui = &review["request"]["userInfo"];
        assert_eq!(ui["username"], "system:anonymous");
        assert_eq!(ui["groups"][0], "system:unauthenticated");
        assert!(!review.to_string().contains("system:masters"));
    }
}
