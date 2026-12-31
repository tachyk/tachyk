use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use tachyk_agent::metrics::{
    ContainerMetricSample, MetricsRegistry, NodeMetricSample, PodMetricSample, ResourceUsage,
    SampleSource,
};
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_on_listener_with_config};
use tachyk_store::{Store, StoreConfig};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

async fn http_req(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<&str>,
) -> (u16, Value) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string());
    let req_body = if let Some(b) = body {
        builder = builder.header("content-type", "application/json");
        Full::new(Bytes::from(b.to_string()))
    } else {
        Full::new(Bytes::new())
    };
    let req = builder.body(req_body).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn metrics_api_discovery_and_endpoints_with_label_selector() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(tmp.path().join("store"), StoreConfig::default()).unwrap());
    let metrics_reg = MetricsRegistry::new();

    // Seed two nodes and two pods in the store so labels can be matched.
    let node_a = json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": { "name": "node-a", "labels": { "role": "worker", "zone": "eu-1a" } }
    });
    let node_b = json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": { "name": "node-b", "labels": { "role": "gpu", "zone": "eu-1b" } }
    });
    store
        .put(
            b"k8s/v1/nodes/_cluster/node-a".to_vec(),
            serde_json::to_vec(&node_a).unwrap(),
        )
        .unwrap();
    store
        .put(
            b"k8s/v1/nodes/_cluster/node-b".to_vec(),
            serde_json::to_vec(&node_b).unwrap(),
        )
        .unwrap();

    let pod_web = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "web-1", "namespace": "default", "labels": { "app": "web" } },
        "spec": { "containers": [{ "name": "nginx", "image": "nginx:1.25" }] },
        "status": { "phase": "Running" }
    });
    let pod_api = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "api-1", "namespace": "prod", "labels": { "app": "api" } },
        "spec": { "containers": [{ "name": "server", "image": "api:1.0" }] },
        "status": { "phase": "Running" }
    });
    store
        .put(
            b"k8s/v1/pods/default/web-1".to_vec(),
            serde_json::to_vec(&pod_web).unwrap(),
        )
        .unwrap();
    store
        .put(
            b"k8s/v1/pods/prod/api-1".to_vec(),
            serde_json::to_vec(&pod_api).unwrap(),
        )
        .unwrap();

    metrics_reg.record_node(NodeMetricSample {
        name: "node-a".to_string(),
        timestamp: "2026-12-24T09:00:00Z".to_string(),
        window_seconds: 15,
        usage: ResourceUsage {
            cpu_nanos: 350_000_000,
            memory_bytes: 512 * 1024 * 1024,
        },
        source: SampleSource::Injected,
    });
    metrics_reg.record_node(NodeMetricSample {
        name: "node-b".to_string(),
        timestamp: "2026-12-24T09:00:00Z".to_string(),
        window_seconds: 15,
        usage: ResourceUsage {
            cpu_nanos: 1_250_000_000,
            memory_bytes: 2 * 1024 * 1024 * 1024,
        },
        source: SampleSource::Injected,
    });
    metrics_reg.record_pod(PodMetricSample {
        namespace: "default".to_string(),
        name: "web-1".to_string(),
        timestamp: "2026-12-24T09:00:00Z".to_string(),
        window_seconds: 15,
        containers: vec![ContainerMetricSample {
            name: "nginx".to_string(),
            usage: ResourceUsage {
                cpu_nanos: 120_000_000,
                memory_bytes: 64 * 1024 * 1024,
            },
        }],
        source: SampleSource::Injected,
    });
    metrics_reg.record_pod(PodMetricSample {
        namespace: "prod".to_string(),
        name: "api-1".to_string(),
        timestamp: "2026-12-24T09:00:00Z".to_string(),
        window_seconds: 15,
        containers: vec![ContainerMetricSample {
            name: "server".to_string(),
            usage: ResourceUsage {
                cpu_nanos: 400_000_000,
                memory_bytes: 128 * 1024 * 1024,
            },
        }],
        source: SampleSource::Injected,
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let cfg = HttpShimConfig {
        metrics_registry: Arc::clone(&metrics_reg),
        auth: None,
        ..HttpShimConfig::default()
    };
    let srv = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, store, cfg, async move {
            let _ = rx.await;
        })
        .await;
    });

    // 1. Discovery: /apis, /apis/metrics.k8s.io, /apis/metrics.k8s.io/v1beta1
    let (st, apis) = http_req(addr, Method::GET, "/apis", None).await;
    assert_eq!(st, 200);
    let groups = apis["groups"].as_array().unwrap();
    assert!(
        groups.iter().any(|g| g["name"] == "metrics.k8s.io"),
        "metrics.k8s.io missing from /apis"
    );

    let (st, grp) = http_req(addr, Method::GET, "/apis/metrics.k8s.io", None).await;
    assert_eq!(st, 200);
    assert_eq!(grp["kind"], "APIGroup");
    assert_eq!(grp["name"], "metrics.k8s.io");
    assert_eq!(
        grp["preferredVersion"]["groupVersion"],
        "metrics.k8s.io/v1beta1"
    );

    let (st, res_list) = http_req(addr, Method::GET, "/apis/metrics.k8s.io/v1beta1", None).await;
    assert_eq!(st, 200);
    assert_eq!(res_list["kind"], "APIResourceList");
    let resources = res_list["resources"].as_array().unwrap();
    let node_res = resources.iter().find(|r| r["name"] == "nodes").unwrap();
    assert_eq!(node_res["kind"], "NodeMetrics");
    assert_eq!(node_res["namespaced"], false);
    assert_eq!(node_res["verbs"], json!(["get", "list"]));
    let pod_res = resources.iter().find(|r| r["name"] == "pods").unwrap();
    assert_eq!(pod_res["kind"], "PodMetrics");
    assert_eq!(pod_res["namespaced"], true);
    assert_eq!(pod_res["verbs"], json!(["get", "list"]));

    // 2. GET /apis/metrics.k8s.io/v1beta1/nodes & labelSelector
    let (st, nodes) = http_req(
        addr,
        Method::GET,
        "/apis/metrics.k8s.io/v1beta1/nodes",
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(nodes["kind"], "NodeMetricsList");
    assert_eq!(nodes["items"].as_array().unwrap().len(), 2);

    let (st, filtered_nodes) = http_req(
        addr,
        Method::GET,
        "/apis/metrics.k8s.io/v1beta1/nodes?labelSelector=role=gpu",
        None,
    )
    .await;
    assert_eq!(st, 200);
    let items = filtered_nodes["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["metadata"]["name"], "node-b");
    assert_eq!(items[0]["usage"]["cpu"], "1250m");

    // 3. GET /apis/metrics.k8s.io/v1beta1/nodes/<name> & 404
    let (st, node_one) = http_req(
        addr,
        Method::GET,
        "/apis/metrics.k8s.io/v1beta1/nodes/node-a",
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(node_one["kind"], "NodeMetrics");
    assert_eq!(node_one["usage"]["cpu"], "350m");
    assert_eq!(node_one["usage"]["memory"], "524288Ki");

    let (st, _) = http_req(
        addr,
        Method::GET,
        "/apis/metrics.k8s.io/v1beta1/nodes/missing",
        None,
    )
    .await;
    assert_eq!(st, 404);

    // 4. GET /apis/metrics.k8s.io/v1beta1/pods, namespaced list, single pod, labelSelector
    let (st, all_pods) =
        http_req(addr, Method::GET, "/apis/metrics.k8s.io/v1beta1/pods", None).await;
    assert_eq!(st, 200);
    assert_eq!(all_pods["kind"], "PodMetricsList");
    assert_eq!(all_pods["items"].as_array().unwrap().len(), 2);

    let (st, ns_pods) = http_req(
        addr,
        Method::GET,
        "/apis/metrics.k8s.io/v1beta1/namespaces/default/pods",
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(ns_pods["items"].as_array().unwrap().len(), 1);
    assert_eq!(ns_pods["items"][0]["metadata"]["name"], "web-1");

    let (st, pod_one) = http_req(
        addr,
        Method::GET,
        "/apis/metrics.k8s.io/v1beta1/namespaces/prod/pods/api-1",
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(pod_one["kind"], "PodMetrics");
    assert_eq!(pod_one["containers"][0]["name"], "server");
    assert_eq!(pod_one["containers"][0]["usage"]["cpu"], "400m");

    let (st, sel_pods) = http_req(
        addr,
        Method::GET,
        "/apis/metrics.k8s.io/v1beta1/pods?labelSelector=app=web",
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(sel_pods["items"].as_array().unwrap().len(), 1);
    assert_eq!(sel_pods["items"][0]["metadata"]["name"], "web-1");

    // 5. Non-GET method rejected with 405
    let (st, _) = http_req(
        addr,
        Method::POST,
        "/apis/metrics.k8s.io/v1beta1/nodes",
        Some("{}"),
    )
    .await;
    assert_eq!(st, 405);

    let _ = tx.send(());
    let _ = srv.await;
}

use std::time::Duration;
use tachyk_compat::hpa::{HpaControllerState, reconcile_all_hpas, reconcile_hpa};
use tachyk_net::EndpointRegistry;

fn seed_deployment_with_pods(
    store: &Store,
    ns: &str,
    name: &str,
    app_label: &str,
    replicas: i32,
    cpu_request: &str,
    mem_request: &str,
) {
    let dep = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": name,
            "namespace": ns,
            "generation": 1,
            "resourceVersion": "1"
        },
        "spec": {
            "replicas": replicas,
            "selector": { "matchLabels": { "app": app_label } },
            "template": {
                "metadata": { "labels": { "app": app_label } },
                "spec": {
                    "containers": [{
                        "name": "app",
                        "image": "app:1.0",
                        "resources": {
                            "requests": { "cpu": cpu_request, "memory": mem_request }
                        }
                    }]
                }
            }
        }
    });
    store
        .put(
            format!("k8s/apps/v1/deployments/{ns}/{name}").into_bytes(),
            serde_json::to_vec(&dep).unwrap(),
        )
        .unwrap();

    for i in 0..replicas {
        let pod_name = format!("{name}-pod-{i}");
        let pod = json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": pod_name,
                "namespace": ns,
                "labels": { "app": app_label }
            },
            "spec": {
                "containers": [{
                    "name": "app",
                    "image": "app:1.0",
                    "resources": {
                        "requests": { "cpu": cpu_request, "memory": mem_request }
                    }
                }]
            },
            "status": { "phase": "Running" }
        });
        store
            .put(
                format!("k8s/v1/pods/{ns}/{pod_name}").into_bytes(),
                serde_json::to_vec(&pod).unwrap(),
            )
            .unwrap();
    }
}

fn record_pod_usage(
    reg: &MetricsRegistry,
    ns: &str,
    pod_name: &str,
    cpu_nanos: u64,
    memory_bytes: u64,
) {
    reg.record_pod(PodMetricSample {
        namespace: ns.to_string(),
        name: pod_name.to_string(),
        timestamp: "2026-12-24T09:00:00Z".to_string(),
        window_seconds: 15,
        containers: vec![ContainerMetricSample {
            name: "app".to_string(),
            usage: ResourceUsage {
                cpu_nanos,
                memory_bytes,
            },
        }],
        source: SampleSource::Injected,
    });
}

fn get_json(store: &Store, key: &str) -> Value {
    let entry = store.get(key.as_bytes()).expect("expected key in store");
    serde_json::from_slice(&entry.value).unwrap()
}

#[test]
fn hpa_v2_cpu_scale_up_tolerance_band_and_stabilized_scale_down() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path().join("store"), StoreConfig::default()).unwrap();
    let endpoints = EndpointRegistry::new();
    let metrics = MetricsRegistry::new();
    let hpa_state = HpaControllerState::new();

    // 2 replicas requesting 100m CPU each. Target: 50% CPU utilization (50m).
    seed_deployment_with_pods(&store, "default", "web", "web", 2, "100m", "128Mi");

    let hpa = json!({
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": { "name": "web-hpa", "namespace": "default" },
        "spec": {
            "scaleTargetRef": {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "name": "web"
            },
            "minReplicas": 1,
            "maxReplicas": 6,
            "metrics": [{
                "type": "Resource",
                "resource": {
                    "name": "cpu",
                    "target": {
                        "type": "Utilization",
                        "averageUtilization": 50
                    }
                }
            }]
        }
    });
    store
        .put(
            b"k8s/autoscaling/v2/horizontalpodautoscalers/default/web-hpa".to_vec(),
            serde_json::to_vec(&hpa).unwrap(),
        )
        .unwrap();

    // 1. Within 10% tolerance band: 54m / 100m = 54% -> ratio = 1.08 <= 1.10 -> no scale.
    record_pod_usage(
        &metrics,
        "default",
        "web-pod-0",
        54_000_000,
        64 * 1024 * 1024,
    );
    record_pod_usage(
        &metrics,
        "default",
        "web-pod-1",
        54_000_000,
        64 * 1024 * 1024,
    );
    let out = reconcile_hpa(
        &store,
        &endpoints,
        &metrics,
        &hpa_state,
        "autoscaling/v2",
        "default",
        "web-hpa",
        1000,
        "2026-12-24T09:16:40Z",
    )
    .unwrap();
    assert!(!out.scaled);
    assert_eq!(out.desired_replicas, 2);

    // 2. High load: 100m each = 100% utilization -> ratio 2.0 -> ceil(2 * 2.0) = 4 replicas.
    record_pod_usage(
        &metrics,
        "default",
        "web-pod-0",
        100_000_000,
        64 * 1024 * 1024,
    );
    record_pod_usage(
        &metrics,
        "default",
        "web-pod-1",
        100_000_000,
        64 * 1024 * 1024,
    );
    let out = reconcile_hpa(
        &store,
        &endpoints,
        &metrics,
        &hpa_state,
        "autoscaling/v2",
        "default",
        "web-hpa",
        1015,
        "2026-12-24T09:16:55Z",
    )
    .unwrap();
    assert!(out.scaled);
    assert_eq!(out.desired_replicas, 4);

    let dep = get_json(&store, "k8s/apps/v1/deployments/default/web");
    assert_eq!(dep["spec"]["replicas"], 4);

    let hpa_after = get_json(
        &store,
        "k8s/autoscaling/v2/horizontalpodautoscalers/default/web-hpa",
    );
    assert_eq!(hpa_after["status"]["desiredReplicas"], 4);
    assert_eq!(hpa_after["status"]["lastScaleTime"], "2026-12-24T09:16:55Z");
    assert_eq!(
        hpa_after["status"]["currentMetrics"][0]["resource"]["current"]["averageUtilization"],
        100
    );
    let conds = hpa_after["status"]["conditions"].as_array().unwrap();
    assert_eq!(
        conds.iter().find(|c| c["type"] == "AbleToScale").unwrap()["status"],
        "True"
    );
    assert_eq!(
        conds.iter().find(|c| c["type"] == "ScalingActive").unwrap()["status"],
        "True"
    );
    assert_eq!(
        conds
            .iter()
            .find(|c| c["type"] == "ScalingLimited")
            .unwrap()["status"],
        "False"
    );

    // 3. Sudden drop in load 30s later (10m each = 10% -> raw desired = 1).
    // Default scaleDown stabilization window is 300s, so the recent 4-replica
    // recommendation at t=1015 prevents immediate scale-down!
    record_pod_usage(
        &metrics,
        "default",
        "web-pod-0",
        10_000_000,
        64 * 1024 * 1024,
    );
    record_pod_usage(
        &metrics,
        "default",
        "web-pod-1",
        10_000_000,
        64 * 1024 * 1024,
    );
    let out = reconcile_hpa(
        &store,
        &endpoints,
        &metrics,
        &hpa_state,
        "autoscaling/v2",
        "default",
        "web-hpa",
        1045,
        "2026-12-24T09:17:25Z",
    )
    .unwrap();
    assert!(!out.scaled, "scale-down must wait for stabilization window");
    assert_eq!(out.desired_replicas, 4);

    // 4. After 301s past t=1015 (t=1320), old 4-replica recommendation expires -> scales down to 1.
    let out = reconcile_hpa(
        &store,
        &endpoints,
        &metrics,
        &hpa_state,
        "autoscaling/v2",
        "default",
        "web-hpa",
        1320,
        "2026-12-24T09:22:00Z",
    )
    .unwrap();
    assert!(out.scaled);
    assert_eq!(out.desired_replicas, 1);
    let dep = get_json(&store, "k8s/apps/v1/deployments/default/web");
    assert_eq!(dep["spec"]["replicas"], 1);
}

#[test]
fn hpa_clamps_to_min_and_max_replicas_and_sets_scaling_limited() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path().join("store"), StoreConfig::default()).unwrap();
    let endpoints = EndpointRegistry::new();
    let metrics = MetricsRegistry::new();
    let hpa_state = HpaControllerState::new();

    seed_deployment_with_pods(&store, "default", "worker", "worker", 2, "100m", "128Mi");

    // Memory AverageValue target: 100Mi, minReplicas=2, maxReplicas=5, scaleDown window=0.
    let hpa = json!({
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": { "name": "worker-hpa", "namespace": "default" },
        "spec": {
            "scaleTargetRef": {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "name": "worker"
            },
            "minReplicas": 2,
            "maxReplicas": 5,
            "behavior": {
                "scaleDown": { "stabilizationWindowSeconds": 0 }
            },
            "metrics": [{
                "type": "Resource",
                "resource": {
                    "name": "memory",
                    "target": {
                        "type": "AverageValue",
                        "averageValue": "100Mi"
                    }
                }
            }]
        }
    });
    store
        .put(
            b"k8s/autoscaling/v2/horizontalpodautoscalers/default/worker-hpa".to_vec(),
            serde_json::to_vec(&hpa).unwrap(),
        )
        .unwrap();

    // 400Mi per pod -> ratio 4.0 -> raw desired = 8 -> clamped to maxReplicas = 5.
    record_pod_usage(
        &metrics,
        "default",
        "worker-pod-0",
        10_000_000,
        400 * 1024 * 1024,
    );
    record_pod_usage(
        &metrics,
        "default",
        "worker-pod-1",
        10_000_000,
        400 * 1024 * 1024,
    );
    let out = reconcile_hpa(
        &store,
        &endpoints,
        &metrics,
        &hpa_state,
        "autoscaling/v2",
        "default",
        "worker-hpa",
        2000,
        "2026-12-24T09:33:20Z",
    )
    .unwrap();
    assert!(out.scaled);
    assert_eq!(out.desired_replicas, 5);
    let hpa_after = get_json(
        &store,
        "k8s/autoscaling/v2/horizontalpodautoscalers/default/worker-hpa",
    );
    let limited = hpa_after["status"]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "ScalingLimited")
        .unwrap();
    assert_eq!(limited["status"], "True");
    assert_eq!(limited["reason"], "TooManyReplicas");

    // Drop memory to 10Mi -> raw desired = 1 -> clamped to minReplicas = 2.
    record_pod_usage(
        &metrics,
        "default",
        "worker-pod-0",
        10_000_000,
        10 * 1024 * 1024,
    );
    record_pod_usage(
        &metrics,
        "default",
        "worker-pod-1",
        10_000_000,
        10 * 1024 * 1024,
    );
    let out = reconcile_hpa(
        &store,
        &endpoints,
        &metrics,
        &hpa_state,
        "autoscaling/v2",
        "default",
        "worker-hpa",
        2015,
        "2026-12-24T09:33:35Z",
    )
    .unwrap();
    assert!(out.scaled);
    assert_eq!(out.desired_replicas, 2);
    let hpa_after = get_json(
        &store,
        "k8s/autoscaling/v2/horizontalpodautoscalers/default/worker-hpa",
    );
    let limited = hpa_after["status"]["conditions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["type"] == "ScalingLimited")
        .unwrap();
    assert_eq!(limited["status"], "True");
    assert_eq!(limited["reason"], "TooFewReplicas");
}

#[test]
fn hpa_v1_targets_statefulset_and_replicaset() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::open(tmp.path().join("store"), StoreConfig::default()).unwrap();
    let endpoints = EndpointRegistry::new();
    let metrics = MetricsRegistry::new();
    let hpa_state = HpaControllerState::new();

    // Seed a StatefulSet with 1 replica + running pod.
    let sts = json!({
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": { "name": "cache", "namespace": "default", "generation": 1 },
        "spec": {
            "replicas": 1,
            "serviceName": "cache",
            "selector": { "matchLabels": { "app": "cache" } },
            "template": {
                "metadata": { "labels": { "app": "cache" } },
                "spec": {
                    "containers": [{
                        "name": "app",
                        "image": "redis:7",
                        "resources": { "requests": { "cpu": "200m" } }
                    }]
                }
            }
        }
    });
    store
        .put(
            b"k8s/apps/v1/statefulsets/default/cache".to_vec(),
            serde_json::to_vec(&sts).unwrap(),
        )
        .unwrap();
    let sts_pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "cache-0", "namespace": "default", "labels": { "app": "cache" } },
        "spec": {
            "containers": [{
                "name": "app",
                "image": "redis:7",
                "resources": { "requests": { "cpu": "200m" } }
            }]
        },
        "status": { "phase": "Running" }
    });
    store
        .put(
            b"k8s/v1/pods/default/cache-0".to_vec(),
            serde_json::to_vec(&sts_pod).unwrap(),
        )
        .unwrap();

    // autoscaling/v1 HPA targeting StatefulSet with targetCPUUtilizationPercentage=50.
    let hpa_v1 = json!({
        "apiVersion": "autoscaling/v1",
        "kind": "HorizontalPodAutoscaler",
        "metadata": { "name": "cache-hpa", "namespace": "default" },
        "spec": {
            "scaleTargetRef": {
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "name": "cache"
            },
            "minReplicas": 1,
            "maxReplicas": 4,
            "targetCPUUtilizationPercentage": 50
        }
    });
    store
        .put(
            b"k8s/autoscaling/v1/horizontalpodautoscalers/default/cache-hpa".to_vec(),
            serde_json::to_vec(&hpa_v1).unwrap(),
        )
        .unwrap();

    // 300m / 200m = 150% utilization -> ratio = 3.0 -> desired = 3.
    record_pod_usage(
        &metrics,
        "default",
        "cache-0",
        300_000_000,
        64 * 1024 * 1024,
    );

    let count = reconcile_all_hpas(
        &store,
        &endpoints,
        &metrics,
        &hpa_state,
        3000,
        "2026-12-24T09:50:00Z",
    );
    assert_eq!(count, 1);

    let sts_after = get_json(&store, "k8s/apps/v1/statefulsets/default/cache");
    assert_eq!(sts_after["spec"]["replicas"], 3);

    let hpa_after = get_json(
        &store,
        "k8s/autoscaling/v1/horizontalpodautoscalers/default/cache-hpa",
    );
    assert_eq!(hpa_after["status"]["desiredReplicas"], 3);
    assert_eq!(hpa_after["status"]["currentCPUUtilizationPercentage"], 150);
}

#[tokio::test]
async fn hpa_background_loop_scales_deployment_via_http_shim() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(tmp.path().join("store"), StoreConfig::default()).unwrap());
    let metrics_reg = MetricsRegistry::new();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let cfg = HttpShimConfig {
        metrics_registry: Arc::clone(&metrics_reg),
        hpa_sync_interval: Duration::from_millis(50),
        auth: None,
        ..HttpShimConfig::default()
    };
    let srv = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, store, cfg, async move {
            let _ = rx.await;
        })
        .await;
    });

    // Create a Deployment with 1 replica via HTTP API.
    let dep_body = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "api", "namespace": "default" },
        "spec": {
            "replicas": 1,
            "selector": { "matchLabels": { "app": "api" } },
            "template": {
                "metadata": { "labels": { "app": "api" } },
                "spec": {
                    "containers": [{
                        "name": "app",
                        "image": "api:1.0",
                        "resources": { "requests": { "cpu": "100m" } }
                    }]
                }
            }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        Method::POST,
        "/apis/apps/v1/namespaces/default/deployments",
        Some(&dep_body),
    )
    .await;
    assert_eq!(st, 201);

    // Find the reconciled pod name and inject high CPU metrics (250m on 100m request = 250%).
    let (st, pods) = http_req(addr, Method::GET, "/api/v1/namespaces/default/pods", None).await;
    assert_eq!(st, 200);
    let pod_name = pods["items"][0]["metadata"]["name"]
        .as_str()
        .unwrap()
        .to_string();
    record_pod_usage(
        &metrics_reg,
        "default",
        &pod_name,
        250_000_000,
        64 * 1024 * 1024,
    );

    // Create an autoscaling/v2 HPA targeting Deployment/api (target 50% CPU -> desired 5, clamped to 3).
    let hpa_body = json!({
        "apiVersion": "autoscaling/v2",
        "kind": "HorizontalPodAutoscaler",
        "metadata": { "name": "api-hpa", "namespace": "default" },
        "spec": {
            "scaleTargetRef": {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "name": "api"
            },
            "minReplicas": 1,
            "maxReplicas": 3,
            "metrics": [{
                "type": "Resource",
                "resource": {
                    "name": "cpu",
                    "target": { "type": "Utilization", "averageUtilization": 50 }
                }
            }]
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        Method::POST,
        "/apis/autoscaling/v2/namespaces/default/horizontalpodautoscalers",
        Some(&hpa_body),
    )
    .await;
    assert_eq!(st, 201);

    // Wait for background HPA loop to reconcile and scale the Deployment to 3.
    let mut scaled_to_3 = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let (st, dep) = http_req(
            addr,
            Method::GET,
            "/apis/apps/v1/namespaces/default/deployments/api",
            None,
        )
        .await;
        if st == 200 && dep["spec"]["replicas"] == 3 {
            scaled_to_3 = true;
            break;
        }
    }
    assert!(
        scaled_to_3,
        "expected background HPA loop to scale Deployment/api to 3 replicas"
    );

    let _ = tx.send(());
    let _ = srv.await;
}
