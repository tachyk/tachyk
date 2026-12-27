//! Live `metrics.k8s.io/v1beta1` API handlers (`NodeMetrics`, `PodMetrics`) and
//! background host/pod metrics collector loop.
//!
//! All metrics reads come from the side-channel `MetricsRegistry` so normal
//! `tachyk-store` read/write hot paths incur zero additional locks or allocations.

use crate::bootstrap::now_rfc3339;
use crate::http_shim::{
    ShimBody, json_value_response, k8s_status_error_value, matches_label_selector,
};
use http::{Method, Response, StatusCode, Version};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tachyk_agent::metrics::{
    ContainerMetricSample, HostMetricsCollector, MetricsRegistry, NodeMetricSample,
    PodMetricSample, ResourceUsage, SampleSource, format_cpu_quantity, format_memory_quantity,
};
use tachyk_store::Store;
use tokio::sync::oneshot;

const METRICS_API_VERSION: &str = "metrics.k8s.io/v1beta1";

fn get_object_labels(store: &Store, key: &str) -> Map<String, Value> {
    store
        .get(key.as_bytes())
        .and_then(|e| serde_json::from_slice::<Value>(&e.value).ok())
        .and_then(|v| {
            v.get("metadata")
                .and_then(|m| m.get("labels"))
                .and_then(Value::as_object)
                .cloned()
        })
        .unwrap_or_default()
}

fn build_node_metrics_json(sample: &NodeMetricSample, labels: Map<String, Value>) -> Value {
    let mut metadata = Map::new();
    metadata.insert("name".to_string(), Value::String(sample.name.clone()));
    metadata.insert(
        "creationTimestamp".to_string(),
        Value::String(sample.timestamp.clone()),
    );
    if !labels.is_empty() {
        metadata.insert("labels".to_string(), Value::Object(labels));
    }
    json!({
        "kind": "NodeMetrics",
        "apiVersion": METRICS_API_VERSION,
        "metadata": Value::Object(metadata),
        "timestamp": sample.timestamp,
        "window": format!("{}s", sample.window_seconds.max(1)),
        "usage": {
            "cpu": format_cpu_quantity(sample.usage.cpu_nanos),
            "memory": format_memory_quantity(sample.usage.memory_bytes),
        }
    })
}

fn build_pod_metrics_json(sample: &PodMetricSample, labels: Map<String, Value>) -> Value {
    let mut metadata = Map::new();
    metadata.insert("name".to_string(), Value::String(sample.name.clone()));
    metadata.insert(
        "namespace".to_string(),
        Value::String(sample.namespace.clone()),
    );
    metadata.insert(
        "creationTimestamp".to_string(),
        Value::String(sample.timestamp.clone()),
    );
    if !labels.is_empty() {
        metadata.insert("labels".to_string(), Value::Object(labels));
    }
    let containers: Vec<Value> = sample
        .containers
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "usage": {
                    "cpu": format_cpu_quantity(c.usage.cpu_nanos),
                    "memory": format_memory_quantity(c.usage.memory_bytes),
                }
            })
        })
        .collect();
    json!({
        "kind": "PodMetrics",
        "apiVersion": METRICS_API_VERSION,
        "metadata": Value::Object(metadata),
        "timestamp": sample.timestamp,
        "window": format!("{}s", sample.window_seconds.max(1)),
        "containers": containers,
    })
}

/// Handles `GET /apis/metrics.k8s.io/v1beta1/...` requests for `nodes` and `pods`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_metrics_request(
    method: &Method,
    plural: &str,
    namespace: Option<&str>,
    name: Option<&str>,
    label_selector: Option<&str>,
    store: &Store,
    registry: &MetricsRegistry,
    version: Version,
    keep_alive: bool,
) -> Response<ShimBody> {
    if *method != Method::GET {
        let err = k8s_status_error_value(
            405,
            "MethodNotAllowed",
            &format!("metrics.k8s.io/v1beta1 {plural} only supports GET"),
        );
        return json_value_response(StatusCode::METHOD_NOT_ALLOWED, &err, version, keep_alive);
    }

    match (plural, namespace, name) {
        ("nodes", None, None) => {
            let mut items = Vec::new();
            for sample in registry.list_nodes() {
                let labels =
                    get_object_labels(store, &format!("k8s/v1/nodes/_cluster/{}", sample.name));
                let obj = build_node_metrics_json(&sample, labels);
                if label_selector.is_none_or(|sel| matches_label_selector(&obj, sel)) {
                    items.push(obj);
                }
            }
            let body = json!({
                "kind": "NodeMetricsList",
                "apiVersion": METRICS_API_VERSION,
                "metadata": {},
                "items": items,
            });
            json_value_response(StatusCode::OK, &body, version, keep_alive)
        }
        ("nodes", None, Some(node_name)) => {
            if let Some(sample) = registry.get_node(node_name) {
                let labels =
                    get_object_labels(store, &format!("k8s/v1/nodes/_cluster/{node_name}"));
                let body = build_node_metrics_json(&sample, labels);
                json_value_response(StatusCode::OK, &body, version, keep_alive)
            } else {
                let err = k8s_status_error_value(
                    404,
                    "NotFound",
                    &format!("nodes.metrics.k8s.io \"{node_name}\" not found"),
                );
                json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive)
            }
        }
        ("pods", ns_opt, None) => {
            let mut items = Vec::new();
            for sample in registry.list_pods(ns_opt) {
                let labels = get_object_labels(
                    store,
                    &format!("k8s/v1/pods/{}/{}", sample.namespace, sample.name),
                );
                let obj = build_pod_metrics_json(&sample, labels);
                if label_selector.is_none_or(|sel| matches_label_selector(&obj, sel)) {
                    items.push(obj);
                }
            }
            let body = json!({
                "kind": "PodMetricsList",
                "apiVersion": METRICS_API_VERSION,
                "metadata": {},
                "items": items,
            });
            json_value_response(StatusCode::OK, &body, version, keep_alive)
        }
        ("pods", Some(ns), Some(pod_name)) => {
            if let Some(sample) = registry.get_pod(ns, pod_name) {
                let labels = get_object_labels(store, &format!("k8s/v1/pods/{ns}/{pod_name}"));
                let body = build_pod_metrics_json(&sample, labels);
                json_value_response(StatusCode::OK, &body, version, keep_alive)
            } else {
                let err = k8s_status_error_value(
                    404,
                    "NotFound",
                    &format!("pods.metrics.k8s.io \"{pod_name}\" not found in namespace \"{ns}\""),
                );
                json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive)
            }
        }
        _ => {
            let err = k8s_status_error_value(404, "NotFound", "metrics resource path not found");
            json_value_response(StatusCode::NOT_FOUND, &err, version, keep_alive)
        }
    }
}

/// Runs one collection pass from the host cgroup v2 / `/proc` interface into `MetricsRegistry`.
///
/// Never overwrites explicitly injected samples (`SampleSource::Injected`).
pub fn collect_metrics_once(
    store: &Store,
    registry: &MetricsRegistry,
    collector: &mut HostMetricsCollector,
    window_seconds: u64,
    timestamp: &str,
) {
    // 1. Sample all registered nodes in the cluster.
    let mut live_nodes = HashSet::new();
    for entry in store.list_prefix(b"k8s/v1/nodes/_cluster/") {
        if let Ok(node) = serde_json::from_slice::<Value>(&entry.value)
            && let Some(name) = node
                .get("metadata")
                .and_then(|m| m.get("name"))
                .and_then(Value::as_str)
        {
            live_nodes.insert(name.to_string());
            let sample = collector.sample_node_host(name, timestamp, window_seconds);
            registry.record_collected_node(sample);
        }
    }
    for existing in registry.list_nodes() {
        if existing.source == SampleSource::Collected && !live_nodes.contains(&existing.name) {
            registry.remove_node(&existing.name);
        }
    }

    // 2. Sample all active pods and their containers (cgroup v2 or /proc/<pid> when present).
    let mut live_pods = HashSet::new();
    for entry in store.list_prefix(b"k8s/v1/pods/") {
        let Ok(pod) = serde_json::from_slice::<Value>(&entry.value) else {
            continue;
        };
        let Some(md) = pod.get("metadata") else {
            continue;
        };
        let Some(ns) = md.get("namespace").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = md.get("name").and_then(Value::as_str) else {
            continue;
        };
        let phase = pod
            .get("status")
            .and_then(|s| s.get("phase"))
            .and_then(Value::as_str)
            .unwrap_or("Pending");
        if matches!(phase, "Succeeded" | "Failed") {
            continue;
        }
        live_pods.insert((ns.to_string(), name.to_string()));

        let uid = md.get("uid").and_then(Value::as_str).unwrap_or("");
        let mut containers = Vec::new();
        if let Some(spec_containers) = pod
            .get("spec")
            .and_then(|s| s.get("containers"))
            .and_then(Value::as_array)
        {
            for c in spec_containers {
                let cname = c
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("container")
                    .to_string();
                let key = format!("pod:{ns}/{name}/{cname}");
                let usage = sample_container_cgroup_or_proc(collector, &key, uid, ns, name, &cname);
                containers.push(ContainerMetricSample { name: cname, usage });
            }
        }
        if containers.is_empty() {
            containers.push(ContainerMetricSample {
                name: "main".to_string(),
                usage: ResourceUsage::default(),
            });
        }
        registry.record_collected_pod(PodMetricSample {
            namespace: ns.to_string(),
            name: name.to_string(),
            timestamp: timestamp.to_string(),
            window_seconds: window_seconds.max(1),
            containers,
            source: SampleSource::Collected,
        });
    }
    for existing in registry.list_pods(None) {
        if existing.source == SampleSource::Collected
            && !live_pods.contains(&(existing.namespace.clone(), existing.name.clone()))
        {
            registry.remove_pod(&existing.namespace, &existing.name);
        }
    }
}

fn sample_container_cgroup_or_proc(
    collector: &mut HostMetricsCollector,
    key: &str,
    uid: &str,
    ns: &str,
    pod_name: &str,
    container_name: &str,
) -> ResourceUsage {
    // Check standard cgroup v2 paths used by tachyk-agent or crun/systemd slices.
    let candidate_paths = [
        format!("/sys/fs/cgroup/tachyk/{ns}-{pod_name}/{container_name}"),
        format!("/sys/fs/cgroup/tachyk/{ns}-{pod_name}"),
        format!("/sys/fs/cgroup/kubepods/pod{uid}/{container_name}"),
    ];
    for path_str in &candidate_paths {
        let p = Path::new(path_str);
        if p.is_dir()
            && let Some(usage) = collector.sample_cgroup_dir(key, p)
        {
            return usage;
        }
    }
    ResourceUsage::default()
}

/// Spawns the background metrics sampling loop off the API hot path.
pub(crate) fn spawn_metrics_sampler(
    store: Arc<Store>,
    registry: Arc<MetricsRegistry>,
    interval: Duration,
) -> oneshot::Sender<()> {
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let window_secs = interval.as_secs().max(1);
    tokio::spawn(async move {
        let mut collector = HostMetricsCollector::new();
        // Perform an immediate initial sample so kubectl top works right after startup.
        let ts = now_rfc3339();
        collect_metrics_once(&store, &registry, &mut collector, window_secs, &ts);

        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                _ = ticker.tick() => {
                    let ts = now_rfc3339();
                    collect_metrics_once(&store, &registry, &mut collector, window_secs, &ts);
                }
            }
        }
    });
    stop_tx
}
