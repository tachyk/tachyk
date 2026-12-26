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
}

impl AdmissionOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "CREATE",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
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
}

/// Result of running the admission chain (mutating + validating).
#[derive(Debug, Clone, PartialEq)]
pub enum AdmissionDecision {
    Allow { mutated_object: Value },
    Deny { message: String },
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
        let res_ok = self.resources.is_empty()
            || self
                .resources
                .iter()
                .any(|r| r == "*" || r == &req.resource);
        group_ok && version_ok && op_ok && res_ok
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookClientConfig {
    pub url: Option<String>,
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
}

impl WebhookConfig {
    fn fail_open(&self) -> bool {
        self.failure_policy
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("Ignore"))
    }

    fn matches(&self, req: &AdmissionRequest) -> bool {
        !self.rules.is_empty() && self.rules.iter().any(|r| r.matches(req))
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
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MatchConstraints {
    #[serde(default)]
    pub resource_rules: Vec<RuleWithOperations>,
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
    pub async fn admit(&self, mut req: AdmissionRequest) -> AdmissionDecision {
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
                .filter(|w| w.matches(&req))
                .cloned()
                .collect()
        };

        for webhook in &mutating_list {
            match call_webhook(webhook, &req).await {
                Ok(WebhookOutcome::Allow { json_patch }) => {
                    if let Some(ops) = json_patch
                        && let Err(e) = apply_json_patch(&mut req.object, &ops)
                        && !webhook.fail_open()
                    {
                        return AdmissionDecision::Deny {
                            message: format!(
                                "mutating webhook '{}' produced invalid JSONPatch: {e}",
                                webhook.name
                            ),
                        };
                    }
                }
                Ok(WebhookOutcome::Deny { message }) => {
                    return AdmissionDecision::Deny {
                        message: format!(
                            "admission webhook '{}' denied the request: {message}",
                            webhook.name
                        ),
                    };
                }
                Err(e) => {
                    if !webhook.fail_open() {
                        return AdmissionDecision::Deny {
                            message: format!(
                                "failed calling mutating webhook '{}': {e}",
                                webhook.name
                            ),
                        };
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
                    return AdmissionDecision::Deny {
                        message: format!(
                            "MutatingAdmissionPolicy '{}' mutation failed: {e}",
                            policy.name
                        ),
                    };
                }
            }
        }

        // Phase 2: Validating webhooks
        let validating_list: Vec<WebhookConfig> = {
            let guard = self.validating_webhooks.read();
            guard
                .values()
                .flat_map(|cfg| cfg.webhooks.iter())
                .filter(|w| w.matches(&req))
                .cloned()
                .collect()
        };

        for webhook in &validating_list {
            match call_webhook(webhook, &req).await {
                Ok(WebhookOutcome::Allow { .. }) => {}
                Ok(WebhookOutcome::Deny { message }) => {
                    return AdmissionDecision::Deny {
                        message: format!(
                            "admission webhook '{}' denied the request: {message}",
                            webhook.name
                        ),
                    };
                }
                Err(e) => {
                    if !webhook.fail_open() {
                        return AdmissionDecision::Deny {
                            message: format!(
                                "failed calling validating webhook '{}': {e}",
                                webhook.name
                            ),
                        };
                    }
                }
            }
        }

        // Phase 3: ValidatingAdmissionPolicy (in-process CEL)
        let policies: Vec<ValidatingAdmissionPolicy> = {
            let guard = self.validating_policies.read();
            guard
                .values()
                .filter(|p| p.matches(&req))
                .cloned()
                .collect()
        };

        if !policies.is_empty() {
            let env = CelEnv::from_request(&req);
            for policy in &policies {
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
                            return AdmissionDecision::Deny {
                                message: format!(
                                    "ValidatingAdmissionPolicy '{}' failed validation: {msg}",
                                    policy.name
                                ),
                            };
                        }
                        Ok(other) => {
                            if !policy.fail_open() {
                                return AdmissionDecision::Deny {
                                    message: format!(
                                        "ValidatingAdmissionPolicy '{}' expression did not return bool (got {:?})",
                                        policy.name, other
                                    ),
                                };
                            }
                        }
                        Err(e) => {
                            if !policy.fail_open() {
                                return AdmissionDecision::Deny {
                                    message: format!(
                                        "ValidatingAdmissionPolicy '{}' CEL evaluation error: {e}",
                                        policy.name
                                    ),
                                };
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
    let failure_policy = spec
        .get("failurePolicy")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok(ValidatingAdmissionPolicy {
        name: name.to_string(),
        failure_policy,
        match_constraints,
        validations,
    })
}

enum WebhookOutcome {
    Allow { json_patch: Option<Vec<Value>> },
    Deny { message: String },
}

async fn call_webhook(
    webhook: &WebhookConfig,
    req: &AdmissionRequest,
) -> Result<WebhookOutcome, String> {
    let url = webhook
        .client_config
        .url
        .as_deref()
        .ok_or_else(|| "webhook clientConfig.url is not set".to_string())?;
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        format!("only http:// webhook URLs are supported without TLS client config: {url}")
    })?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    let review = json!({
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": req.uid,
            "resource": {
                "group": req.group,
                "version": req.version,
                "resource": req.resource
            },
            "name": req.name,
            "namespace": req.namespace.as_deref().unwrap_or(""),
            "operation": req.operation.as_str(),
            "object": req.object,
            "oldObject": req.old_object
        }
    });
    let body = serde_json::to_vec(&review).map_err(|e| e.to_string())?;
    let timeout = Duration::from_secs(
        webhook
            .timeout_seconds
            .unwrap_or(DEFAULT_WEBHOOK_TIMEOUT_SECS)
            .clamp(1, 30),
    );

    let resp_bytes = tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(host_port)
            .await
            .map_err(|e| format!("connect {host_port}: {e}"))?;
        let header = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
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
    })
    .await
    .map_err(|_| format!("webhook timed out after {}s", timeout.as_secs()))??;

    let body_start = resp_bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .ok_or_else(|| "malformed HTTP response from webhook".to_string())?;
    let status_line = std::str::from_utf8(&resp_bytes[..body_start])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(format!("webhook returned HTTP {status_code}"));
    }

    let resp_json: Value = serde_json::from_slice(&resp_bytes[body_start..])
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
            .and_then(|s| s.get("message"))
            .and_then(Value::as_str)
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

// ---------------------------------------------------------------------------
// RFC 6902 JSONPatch
// ---------------------------------------------------------------------------

/// Applies an RFC 6902 JSONPatch sequence (`add`, `remove`, `replace`, `test`) to `target`.
pub fn apply_json_patch(target: &mut Value, ops: &[Value]) -> Result<(), String> {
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
    Ok(path[1..]
        .split('/')
        .map(|seg| seg.replace("~1", "/").replace("~0", "~"))
        .collect())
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

        let ok_req = sample_pod_request(AdmissionOperation::Create);
        assert!(matches!(
            reg.admit(ok_req).await,
            AdmissionDecision::Allow { .. }
        ));

        let mut bad_req = sample_pod_request(AdmissionOperation::Create);
        bad_req.object["spec"]["containers"][0]["image"] = json!("nginx:latest");
        match reg.admit(bad_req).await {
            AdmissionDecision::Deny { message } => {
                assert!(message.contains("must not use :latest tag"));
            }
            AdmissionDecision::Allow { .. } => panic!("expected deny"),
        }
    }
}
