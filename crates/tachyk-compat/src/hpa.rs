//! Active `HorizontalPodAutoscaler` reconciler for `autoscaling/v1` and `autoscaling/v2`.
//!
//! Runs on a background timer (default 15s) and reads pod resource usage from the
//! side-channel `MetricsRegistry`, keeping `tachyk-store` hot read/write paths completely
//! free of HPA locks or polling overhead.

use crate::bootstrap::now_rfc3339;
use crate::controllers::{namespace_is_active, reconcile_workload};
use crate::lifecycle::has_deletion_timestamp;
use parking_lot::RwLock;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tachyk_agent::metrics::{
    MetricsRegistry, format_cpu_quantity, format_memory_quantity, parse_quantity_cpu_nanos,
    parse_quantity_memory_bytes,
};
use tachyk_net::EndpointRegistry;
use tachyk_store::Store;
use tokio::sync::oneshot;

/// Default Kubernetes HPA tolerance band (10%).
pub const DEFAULT_HPA_TOLERANCE: f64 = 0.1;
/// Default Kubernetes HPA scale-down stabilization window (300 seconds).
pub const DEFAULT_SCALE_DOWN_STABILIZATION_SECS: u64 = 300;
/// Default Kubernetes HPA scale-up stabilization window (0 seconds).
pub const DEFAULT_SCALE_UP_STABILIZATION_SECS: u64 = 0;

#[derive(Debug, Clone, Copy)]
struct ReplicaRecommendation {
    at_secs: u64,
    replicas: i32,
}

#[derive(Debug, Default)]
struct HpaHistory {
    recommendations: Vec<ReplicaRecommendation>,
}

/// Side-channel state tracking HPA replica recommendations for stabilization windows.
#[derive(Debug, Default)]
pub struct HpaControllerState {
    history: RwLock<HashMap<(String, String), HpaHistory>>,
}

impl HpaControllerState {
    /// Creates a new shared `HpaControllerState`.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Records a raw recommendation and returns the stabilized replica count
    /// according to the scale-up / scale-down stabilization windows.
    #[allow(clippy::too_many_arguments)]
    fn stabilize(
        &self,
        ns: &str,
        name: &str,
        now_secs: u64,
        current_replicas: i32,
        raw_desired: i32,
        scale_down_window_secs: u64,
        scale_up_window_secs: u64,
    ) -> i32 {
        let retention = scale_down_window_secs
            .max(scale_up_window_secs)
            .max(DEFAULT_SCALE_DOWN_STABILIZATION_SECS);
        let mut guard = self.history.write();
        let entry = guard.entry((ns.to_string(), name.to_string())).or_default();
        entry
            .recommendations
            .retain(|r| now_secs.saturating_sub(r.at_secs) <= retention);
        entry.recommendations.push(ReplicaRecommendation {
            at_secs: now_secs,
            replicas: raw_desired,
        });

        if raw_desired < current_replicas && scale_down_window_secs > 0 {
            // Scale-down stabilization: choose the maximum recommendation in the window
            // so transient dips do not cause flapping.
            let cutoff = now_secs.saturating_sub(scale_down_window_secs);
            let max_in_window = entry
                .recommendations
                .iter()
                .filter(|r| r.at_secs >= cutoff)
                .map(|r| r.replicas)
                .max()
                .unwrap_or(raw_desired);
            max_in_window.min(current_replicas)
        } else if raw_desired > current_replicas && scale_up_window_secs > 0 {
            // Scale-up stabilization: choose the minimum recommendation in the window.
            let cutoff = now_secs.saturating_sub(scale_up_window_secs);
            let min_in_window = entry
                .recommendations
                .iter()
                .filter(|r| r.at_secs >= cutoff)
                .map(|r| r.replicas)
                .min()
                .unwrap_or(raw_desired);
            min_in_window.max(current_replicas)
        } else {
            raw_desired
        }
    }

    /// Removes recorded history for a deleted HPA.
    pub fn remove(&self, ns: &str, name: &str) {
        self.history
            .write()
            .remove(&(ns.to_string(), name.to_string()));
    }
}

/// Summary of a single HPA reconciliation pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpaReconcileOutcome {
    pub namespace: String,
    pub name: String,
    pub current_replicas: i32,
    pub desired_replicas: i32,
    pub scaled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResourceKind {
    Cpu,
    Memory,
}

impl ResourceKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Memory => "memory",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum MetricTarget {
    Utilization(u32),
    AverageValue(u64),
    Value(u64),
}

#[derive(Debug, Clone, Copy)]
struct ParsedResourceMetric {
    resource: ResourceKind,
    target: MetricTarget,
}

fn get_json(store: &Store, key: &str) -> Option<Value> {
    let entry = store.get(key.as_bytes())?;
    serde_json::from_slice(&entry.value).ok()
}

fn put_json(store: &Store, key: &str, obj: &mut Value) {
    let next_rev = store.status().revision + 1;
    if let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
        m.insert(
            "resourceVersion".to_string(),
            Value::String(next_rev.to_string()),
        );
    }
    let encoded = serde_json::to_vec(obj).unwrap_or_default();
    if let Ok(rec) = store.put(key.as_bytes().to_vec(), encoded)
        && let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut)
    {
        m.insert(
            "resourceVersion".to_string(),
            Value::String(rec.revision.to_string()),
        );
    }
}

fn target_plural_for_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "Deployment" => Some("deployments"),
        "ReplicaSet" => Some("replicasets"),
        "StatefulSet" => Some("statefulsets"),
        _ => None,
    }
}

fn parse_hpa_metrics(spec: &Value) -> Vec<ParsedResourceMetric> {
    let mut out = Vec::new();
    if let Some(metrics) = spec.get("metrics").and_then(Value::as_array) {
        for m in metrics {
            if m.get("type").and_then(Value::as_str) != Some("Resource") {
                continue;
            }
            let Some(res) = m.get("resource") else {
                continue;
            };
            let resource = match res.get("name").and_then(Value::as_str) {
                Some("cpu") => ResourceKind::Cpu,
                Some("memory") => ResourceKind::Memory,
                _ => continue,
            };
            let Some(target_obj) = res.get("target") else {
                continue;
            };
            let target_type = target_obj.get("type").and_then(Value::as_str).unwrap_or("");
            let parsed_target = match target_type {
                "Utilization" => target_obj
                    .get("averageUtilization")
                    .and_then(Value::as_u64)
                    .filter(|&u| u > 0)
                    .map(|u| MetricTarget::Utilization(u as u32)),
                "AverageValue" => target_obj
                    .get("averageValue")
                    .and_then(Value::as_str)
                    .and_then(|s| parse_resource_quantity(resource, s))
                    .filter(|&v| v > 0)
                    .map(MetricTarget::AverageValue),
                "Value" => target_obj
                    .get("value")
                    .and_then(Value::as_str)
                    .and_then(|s| parse_resource_quantity(resource, s))
                    .filter(|&v| v > 0)
                    .map(MetricTarget::Value),
                _ => None,
            };
            if let Some(target) = parsed_target {
                out.push(ParsedResourceMetric { resource, target });
            }
        }
    }
    // autoscaling/v1 fallback: spec.targetCPUUtilizationPercentage
    if out.is_empty()
        && let Some(pct) = spec
            .get("targetCPUUtilizationPercentage")
            .and_then(Value::as_u64)
        && pct > 0
    {
        out.push(ParsedResourceMetric {
            resource: ResourceKind::Cpu,
            target: MetricTarget::Utilization(pct as u32),
        });
    }
    out
}

fn parse_resource_quantity(resource: ResourceKind, s: &str) -> Option<u64> {
    match resource {
        ResourceKind::Cpu => parse_quantity_cpu_nanos(s),
        ResourceKind::Memory => parse_quantity_memory_bytes(s),
    }
}

fn format_resource_quantity(resource: ResourceKind, val: u64) -> String {
    match resource {
        ResourceKind::Cpu => format_cpu_quantity(val),
        ResourceKind::Memory => format_memory_quantity(val),
    }
}

fn pod_matches_workload_selector(pod: &Value, selector: &Value) -> bool {
    let pod_labels = pod
        .get("metadata")
        .and_then(|m| m.get("labels"))
        .and_then(Value::as_object);

    let mut matched_any_clause = false;

    if let Some(match_labels) = selector.get("matchLabels").and_then(Value::as_object) {
        if !match_labels.is_empty() {
            matched_any_clause = true;
        }
        let Some(labels) = pod_labels else {
            return match_labels.is_empty();
        };
        for (k, v) in match_labels {
            if labels.get(k).and_then(Value::as_str) != v.as_str() {
                return false;
            }
        }
    }

    if let Some(exprs) = selector.get("matchExpressions").and_then(Value::as_array) {
        if !exprs.is_empty() {
            matched_any_clause = true;
        }
        for expr in exprs {
            let key = expr.get("key").and_then(Value::as_str).unwrap_or("");
            let op = expr.get("operator").and_then(Value::as_str).unwrap_or("");
            let values: Vec<&str> = expr
                .get("values")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let actual = pod_labels.and_then(|m| m.get(key)).and_then(Value::as_str);
            let ok = match op {
                "In" => actual.is_some_and(|a| values.contains(&a)),
                "NotIn" => actual.is_none_or(|a| !values.contains(&a)),
                "Exists" => actual.is_some(),
                "DoesNotExist" => actual.is_none(),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
    }

    matched_any_clause
}

fn pod_resource_request(pod: &Value, resource: ResourceKind) -> Option<u64> {
    let containers = pod
        .get("spec")
        .and_then(|s| s.get("containers"))
        .and_then(Value::as_array)?;
    let mut total = 0u64;
    let mut saw_any = false;
    for c in containers {
        if let Some(q) = c
            .get("resources")
            .and_then(|r| r.get("requests"))
            .and_then(|req| req.get(resource.as_str()))
            .and_then(Value::as_str)
            .and_then(|s| parse_resource_quantity(resource, s))
        {
            total = total.saturating_add(q);
            saw_any = true;
        }
    }
    if saw_any && total > 0 {
        Some(total)
    } else {
        None
    }
}

fn apply_ratio_with_tolerance(current_replicas: i32, ratio: f64) -> i32 {
    if !ratio.is_finite() || ratio < 0.0 {
        return current_replicas;
    }
    if (ratio - 1.0).abs() <= DEFAULT_HPA_TOLERANCE {
        return current_replicas;
    }
    ((current_replicas as f64) * ratio).ceil() as i32
}

fn merge_condition(
    prev_conditions: &[Value],
    cond_type: &str,
    status: &str,
    reason: &str,
    message: &str,
    ts: &str,
) -> Value {
    let transition_time = prev_conditions
        .iter()
        .find(|c| c.get("type").and_then(Value::as_str) == Some(cond_type))
        .and_then(|c| {
            if c.get("status").and_then(Value::as_str) == Some(status) {
                c.get("lastTransitionTime")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            } else {
                None
            }
        })
        .unwrap_or_else(|| ts.to_string());

    json!({
        "type": cond_type,
        "status": status,
        "lastTransitionTime": transition_time,
        "reason": reason,
        "message": message,
    })
}

/// Reconciles a single `HorizontalPodAutoscaler` (`autoscaling/v1` or `autoscaling/v2`)
/// at deterministic unix timestamp `now_secs` and RFC3339 timestamp `ts`.
#[allow(clippy::too_many_arguments)]
pub fn reconcile_hpa(
    store: &Store,
    endpoint_registry: &EndpointRegistry,
    metrics_registry: &MetricsRegistry,
    hpa_state: &HpaControllerState,
    api_version: &str,
    ns: &str,
    name: &str,
    now_secs: u64,
    ts: &str,
) -> Option<HpaReconcileOutcome> {
    if !namespace_is_active(store, ns) {
        return None;
    }
    let hpa_key = format!("k8s/{api_version}/horizontalpodautoscalers/{ns}/{name}");
    let mut hpa = get_json(store, &hpa_key)?;
    if has_deletion_timestamp(&hpa) {
        hpa_state.remove(ns, name);
        return None;
    }

    let spec = hpa.get("spec").cloned().unwrap_or_else(|| json!({}));
    let prev_status = hpa.get("status").cloned().unwrap_or_else(|| json!({}));
    let prev_conditions = prev_status
        .get("conditions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let prev_last_scale_time = prev_status
        .get("lastScaleTime")
        .and_then(Value::as_str)
        .map(str::to_string);

    let target_ref = spec
        .get("scaleTargetRef")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let target_kind = target_ref.get("kind").and_then(Value::as_str).unwrap_or("");
    let target_name = target_ref.get("name").and_then(Value::as_str).unwrap_or("");

    let min_replicas = spec
        .get("minReplicas")
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(0) as i32;
    let max_replicas = spec
        .get("maxReplicas")
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(1) as i32;

    let scale_down_window = spec
        .get("behavior")
        .and_then(|b| b.get("scaleDown"))
        .and_then(|sd| sd.get("stabilizationWindowSeconds"))
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_SCALE_DOWN_STABILIZATION_SECS);
    let scale_up_window = spec
        .get("behavior")
        .and_then(|b| b.get("scaleUp"))
        .and_then(|su| su.get("stabilizationWindowSeconds"))
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_SCALE_UP_STABILIZATION_SECS);

    let Some(target_plural) = target_plural_for_kind(target_kind) else {
        let conditions = vec![
            merge_condition(
                &prev_conditions,
                "AbleToScale",
                "False",
                "FailedGetScale",
                &format!("unsupported scaleTargetRef kind \"{target_kind}\""),
                ts,
            ),
            merge_condition(
                &prev_conditions,
                "ScalingActive",
                "False",
                "ScalingDisabled",
                "scaling is disabled because target kind is unsupported",
                ts,
            ),
            merge_condition(
                &prev_conditions,
                "ScalingLimited",
                "False",
                "DesiredWithinRange",
                "the desired replica count is within the acceptable range",
                ts,
            ),
        ];
        write_hpa_status(
            store,
            &hpa_key,
            &mut hpa,
            api_version,
            0,
            0,
            prev_last_scale_time.as_deref(),
            &[],
            None,
            conditions,
        );
        return None;
    };

    let target_key = format!("k8s/apps/v1/{target_plural}/{ns}/{target_name}");
    let Some(mut target_obj) = get_json(store, &target_key) else {
        let conditions = vec![
            merge_condition(
                &prev_conditions,
                "AbleToScale",
                "False",
                "FailedGetScale",
                &format!("{target_kind} \"{target_name}\" not found in namespace \"{ns}\""),
                ts,
            ),
            merge_condition(
                &prev_conditions,
                "ScalingActive",
                "False",
                "FailedGetScale",
                "the HPA controller was unable to get the target's current scale",
                ts,
            ),
            merge_condition(
                &prev_conditions,
                "ScalingLimited",
                "False",
                "DesiredWithinRange",
                "the desired replica count is within the acceptable range",
                ts,
            ),
        ];
        write_hpa_status(
            store,
            &hpa_key,
            &mut hpa,
            api_version,
            0,
            0,
            prev_last_scale_time.as_deref(),
            &[],
            None,
            conditions,
        );
        return None;
    };

    let current_replicas = target_obj
        .get("spec")
        .and_then(|s| s.get("replicas"))
        .and_then(Value::as_i64)
        .unwrap_or(1)
        .max(0) as i32;

    let selector = target_obj
        .get("spec")
        .and_then(|s| s.get("selector"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    // Collect matching active pods in this namespace.
    let pod_prefix = format!("k8s/v1/pods/{ns}/");
    let matching_pods: Vec<Value> = store
        .list_prefix(pod_prefix.as_bytes())
        .into_iter()
        .filter_map(|e| serde_json::from_slice::<Value>(&e.value).ok())
        .filter(|pod| {
            if has_deletion_timestamp(pod) {
                return false;
            }
            let phase = pod
                .get("status")
                .and_then(|s| s.get("phase"))
                .and_then(Value::as_str)
                .unwrap_or("Pending");
            !matches!(phase, "Succeeded" | "Failed")
                && pod_matches_workload_selector(pod, &selector)
        })
        .collect();

    let metrics_specs = parse_hpa_metrics(&spec);
    let mut current_metrics_status = Vec::new();
    let mut current_cpu_pct_v1: Option<u32> = None;
    let mut proposed_replicas: Option<i32> = None;
    let mut metric_error: Option<String> = None;

    if current_replicas == 0 {
        let conditions = vec![
            merge_condition(
                &prev_conditions,
                "AbleToScale",
                "True",
                "SucceededGetScale",
                "the HPA controller was able to get the target's current scale",
                ts,
            ),
            merge_condition(
                &prev_conditions,
                "ScalingActive",
                "False",
                "ScalingDisabled",
                "scaling is disabled since the replica count of the target is zero",
                ts,
            ),
            merge_condition(
                &prev_conditions,
                "ScalingLimited",
                "False",
                "DesiredWithinRange",
                "the desired replica count is within the acceptable range",
                ts,
            ),
        ];
        write_hpa_status(
            store,
            &hpa_key,
            &mut hpa,
            api_version,
            0,
            0,
            prev_last_scale_time.as_deref(),
            &[],
            None,
            conditions,
        );
        return Some(HpaReconcileOutcome {
            namespace: ns.to_string(),
            name: name.to_string(),
            current_replicas: 0,
            desired_replicas: 0,
            scaled: false,
        });
    }

    for mspec in &metrics_specs {
        let mut total_usage: u64 = 0;
        let mut total_request: u64 = 0;
        let mut pods_with_metrics: u64 = 0;

        for pod in &matching_pods {
            let Some(pod_name) = pod
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let Some(sample) = metrics_registry.get_pod(ns, pod_name) else {
                continue;
            };
            let u = sample.total_usage();
            let usage_val = match mspec.resource {
                ResourceKind::Cpu => u.cpu_nanos,
                ResourceKind::Memory => u.memory_bytes,
            };

            if matches!(mspec.target, MetricTarget::Utilization(_)) {
                let Some(req_val) = pod_resource_request(pod, mspec.resource) else {
                    continue;
                };
                total_request = total_request.saturating_add(req_val);
            }
            total_usage = total_usage.saturating_add(usage_val);
            pods_with_metrics += 1;
        }

        if pods_with_metrics == 0 {
            metric_error = Some(format!(
                "unable to get metrics for resource {}: no pod metrics available",
                mspec.resource.as_str()
            ));
            continue;
        }

        let avg_usage = total_usage / pods_with_metrics;
        let metric_desired = match mspec.target {
            MetricTarget::Utilization(target_pct) => {
                if total_request == 0 {
                    metric_error = Some(format!(
                        "missing request for {} in matching pods",
                        mspec.resource.as_str()
                    ));
                    continue;
                }
                let exact_util_pct = (total_usage as f64) * 100.0 / (total_request as f64);
                let reported_pct = exact_util_pct.round() as u32;
                if mspec.resource == ResourceKind::Cpu {
                    current_cpu_pct_v1 = Some(reported_pct);
                }
                current_metrics_status.push(json!({
                    "type": "Resource",
                    "resource": {
                        "name": mspec.resource.as_str(),
                        "current": {
                            "averageUtilization": reported_pct,
                            "averageValue": format_resource_quantity(mspec.resource, avg_usage),
                        }
                    }
                }));
                let ratio = exact_util_pct / (target_pct as f64);
                apply_ratio_with_tolerance(current_replicas, ratio)
            }
            MetricTarget::AverageValue(target_avg) => {
                current_metrics_status.push(json!({
                    "type": "Resource",
                    "resource": {
                        "name": mspec.resource.as_str(),
                        "current": {
                            "averageValue": format_resource_quantity(mspec.resource, avg_usage),
                        }
                    }
                }));
                let ratio = (avg_usage as f64) / (target_avg as f64);
                apply_ratio_with_tolerance(current_replicas, ratio)
            }
            MetricTarget::Value(target_val) => {
                current_metrics_status.push(json!({
                    "type": "Resource",
                    "resource": {
                        "name": mspec.resource.as_str(),
                        "current": {
                            "value": format_resource_quantity(mspec.resource, total_usage),
                        }
                    }
                }));
                let ratio = (total_usage as f64) / (target_val as f64);
                apply_ratio_with_tolerance(current_replicas, ratio)
            }
        };

        proposed_replicas = Some(match proposed_replicas {
            Some(prev) => prev.max(metric_desired),
            None => metric_desired,
        });
    }

    let (raw_desired, scaling_active, active_reason, active_msg) = match proposed_replicas {
        Some(raw) => (
            raw,
            "True",
            "ValidMetricFound",
            "the HPA was able to successfully calculate a replica count from resource metrics"
                .to_string(),
        ),
        None => {
            let reason = if metrics_specs.is_empty() {
                "InvalidSelector"
            } else {
                "FailedGetResourceMetric"
            };
            let msg = metric_error.unwrap_or_else(|| "no valid metrics configured".to_string());
            // Keep current replicas (still clamped to [min, max] if out of bounds).
            (current_replicas, "False", reason, msg)
        }
    };

    // Stabilize before final min/max clamping (matches Kubernetes HPA controller).
    let stabilized = if scaling_active == "True" {
        hpa_state.stabilize(
            ns,
            name,
            now_secs,
            current_replicas,
            raw_desired,
            scale_down_window,
            scale_up_window,
        )
    } else {
        raw_desired
    };

    let (desired_replicas, limited_status, limited_reason, limited_msg) =
        if stabilized > max_replicas {
            (
                max_replicas,
                "True",
                "TooManyReplicas",
                "the desired replica count is more than the maximum replica count",
            )
        } else if stabilized < min_replicas {
            (
                min_replicas,
                "True",
                "TooFewReplicas",
                "the desired replica count is less than the minimum replica count",
            )
        } else {
            (
                stabilized,
                "False",
                "DesiredWithinRange",
                "the desired count is within the acceptable range",
            )
        };

    let mut scaled = false;
    let mut last_scale_time = prev_last_scale_time;

    if desired_replicas != current_replicas {
        if let Some(spec_obj) = target_obj.get_mut("spec").and_then(Value::as_object_mut) {
            spec_obj.insert("replicas".to_string(), json!(desired_replicas));
        }
        if let Some(md) = target_obj
            .get_mut("metadata")
            .and_then(Value::as_object_mut)
        {
            let next_gen = md.get("generation").and_then(Value::as_i64).unwrap_or(1) + 1;
            md.insert("generation".to_string(), json!(next_gen));
        }
        put_json(store, &target_key, &mut target_obj);
        reconcile_workload(
            store,
            endpoint_registry,
            "apps/v1",
            target_plural,
            ns,
            target_name,
            ts,
        );
        scaled = true;
        last_scale_time = Some(ts.to_string());
    }

    let able_reason = if scaled {
        "SucceededRescale"
    } else {
        "ReadyForNewScale"
    };
    let able_msg = if scaled {
        format!("the HPA controller was able to update the target scale to {desired_replicas}")
    } else {
        "recommended size matches current size".to_string()
    };

    let conditions = vec![
        merge_condition(
            &prev_conditions,
            "AbleToScale",
            "True",
            able_reason,
            &able_msg,
            ts,
        ),
        merge_condition(
            &prev_conditions,
            "ScalingActive",
            scaling_active,
            active_reason,
            &active_msg,
            ts,
        ),
        merge_condition(
            &prev_conditions,
            "ScalingLimited",
            limited_status,
            limited_reason,
            limited_msg,
            ts,
        ),
    ];

    write_hpa_status(
        store,
        &hpa_key,
        &mut hpa,
        api_version,
        current_replicas,
        desired_replicas,
        last_scale_time.as_deref(),
        &current_metrics_status,
        current_cpu_pct_v1,
        conditions,
    );

    Some(HpaReconcileOutcome {
        namespace: ns.to_string(),
        name: name.to_string(),
        current_replicas,
        desired_replicas,
        scaled,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_hpa_status(
    store: &Store,
    hpa_key: &str,
    hpa: &mut Value,
    api_version: &str,
    current_replicas: i32,
    desired_replicas: i32,
    last_scale_time: Option<&str>,
    current_metrics: &[Value],
    current_cpu_pct_v1: Option<u32>,
    conditions: Vec<Value>,
) {
    let mut status = Map::new();
    status.insert("currentReplicas".to_string(), json!(current_replicas));
    status.insert("desiredReplicas".to_string(), json!(desired_replicas));
    if let Some(lst) = last_scale_time {
        status.insert("lastScaleTime".to_string(), Value::String(lst.to_string()));
    }
    if !current_metrics.is_empty() {
        status.insert(
            "currentMetrics".to_string(),
            Value::Array(current_metrics.to_vec()),
        );
    }
    if api_version == "autoscaling/v1"
        && let Some(pct) = current_cpu_pct_v1
    {
        status.insert("currentCPUUtilizationPercentage".to_string(), json!(pct));
    }
    status.insert("conditions".to_string(), Value::Array(conditions));

    if let Some(obj) = hpa.as_object_mut() {
        obj.insert("status".to_string(), Value::Object(status));
    }
    put_json(store, hpa_key, hpa);
}

/// Reconciles every `HorizontalPodAutoscaler` across `autoscaling/v2` and `autoscaling/v1`.
///
/// Returns the number of HPAs reconciled.
pub fn reconcile_all_hpas(
    store: &Store,
    endpoint_registry: &EndpointRegistry,
    metrics_registry: &MetricsRegistry,
    hpa_state: &HpaControllerState,
    now_secs: u64,
    ts: &str,
) -> usize {
    let mut count = 0usize;
    for api_version in ["autoscaling/v2", "autoscaling/v1"] {
        let prefix = format!("k8s/{api_version}/horizontalpodautoscalers/");
        for entry in store.list_prefix(prefix.as_bytes()) {
            let Ok(hpa) = serde_json::from_slice::<Value>(&entry.value) else {
                continue;
            };
            let Some(ns) = hpa
                .get("metadata")
                .and_then(|m| m.get("namespace"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let Some(name) = hpa
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            if reconcile_hpa(
                store,
                endpoint_registry,
                metrics_registry,
                hpa_state,
                api_version,
                ns,
                name,
                now_secs,
                ts,
            )
            .is_some()
            {
                count += 1;
            }
        }
    }
    count
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Spawns the background HPA reconciliation loop off the API hot path.
pub(crate) fn spawn_hpa_controller(
    store: Arc<Store>,
    endpoint_registry: Arc<EndpointRegistry>,
    metrics_registry: Arc<MetricsRegistry>,
    hpa_state: Arc<HpaControllerState>,
    interval: Duration,
) -> oneshot::Sender<()> {
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                _ = ticker.tick() => {
                    let now_secs = unix_now_secs();
                    let ts = now_rfc3339();
                    reconcile_all_hpas(
                        &store,
                        &endpoint_registry,
                        &metrics_registry,
                        &hpa_state,
                        now_secs,
                        &ts,
                    );
                }
            }
        }
    });
    stop_tx
}
