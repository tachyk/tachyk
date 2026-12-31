//! Integration tests for Kubernetes Pod `nvidia.com/gpu` scheduling, exhaustion enforcement,
//! YAML import, and Prometheus GPU metrics (`tachyk_gpu_devices_total`, `tachyk_gpu_devices_allocated`).

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_on_listener_with_config};
use tachyk_compat::{K8sResource, parse_k8s_yaml};
use tachyk_scheduler::{Node, node_key, now_ms};
use tachyk_store::{Store, StoreConfig};
use tokio::net::{TcpListener, TcpStream};

async fn send_http(
    addr: SocketAddr,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (u16, String) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let bytes = body
        .map(|v| Bytes::from(serde_json::to_vec(&v).unwrap()))
        .unwrap_or_default();
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", addr.to_string())
        .header("content-type", "application/json")
        .body(Full::new(bytes))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let out = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&out).into_owned())
}

#[test]
fn parse_k8s_yaml_extracts_nvidia_gpu_extended_resources() {
    let yaml = r#"
apiVersion: v1
kind: Pod
metadata:
  name: cuda-worker
  namespace: ai
spec:
  containers:
    - name: cuda
      image: nvcr.io/nvidia/cuda:12.4.1-base-ubuntu22.04
      resources:
        limits:
          cpu: "2"
          memory: "4Gi"
          nvidia.com/gpu: "2"
"#;
    let resources = parse_k8s_yaml(yaml).unwrap();
    assert_eq!(resources.len(), 1);
    match &resources[0] {
        K8sResource::Pod(pod) => {
            assert_eq!(pod.name, "cuda-worker");
            assert_eq!(pod.namespace, "ai");
            assert_eq!(pod.extended_resources.get("nvidia.com/gpu"), Some(&2));
        }
        other => panic!("expected Pod, got {other:?}"),
    }
}

#[tokio::test]
async fn k8s_http_scheduler_enforces_gpu_bin_packing_exhaustion_and_prometheus_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());

    // Register 1 GPU node (2 nvidia.com/gpu) and 1 CPU-only node in the native store
    let gpu_node = Node {
        name: "gpu-worker-1".to_string(),
        cpu_capacity_millis: 8_000,
        mem_capacity_mib: 16_384,
        cpu_allocatable_millis: 8_000,
        mem_allocatable_mib: 16_384,
        labels: BTreeMap::from([
            ("tachyk.dev/gpu.present".to_string(), "true".to_string()),
            ("tachyk.dev/gpu.count".to_string(), "2".to_string()),
            ("tachyk.dev/gpu.vendor".to_string(), "nvidia".to_string()),
            ("tachyk.io/heartbeat-ms".to_string(), now_ms().to_string()),
        ]),
        taints: Vec::new(),
        ready: true,
        extended_allocatable: BTreeMap::from([("nvidia.com/gpu".to_string(), 2)]),
    };
    let cpu_node = Node {
        name: "cpu-worker-1".to_string(),
        cpu_capacity_millis: 8_000,
        mem_capacity_mib: 16_384,
        cpu_allocatable_millis: 8_000,
        mem_allocatable_mib: 16_384,
        labels: BTreeMap::from([("tachyk.io/heartbeat-ms".to_string(), now_ms().to_string())]),
        taints: Vec::new(),
        ready: true,
        extended_allocatable: BTreeMap::new(),
    };
    store
        .put(node_key(&gpu_node.name).into_bytes(), gpu_node.encode())
        .unwrap();
    store
        .put(node_key(&cpu_node.name).into_bytes(), cpu_node.encode())
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_store = Arc::clone(&store);
    let srv_task = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(
            listener,
            srv_store,
            HttpShimConfig {
                auth: None,
                ..HttpShimConfig::default()
            },
            async move {
                let _ = stop_rx.await;
            },
        )
        .await;
    });

    // Verify Node object advertises nvidia.com/gpu in status.capacity and status.allocatable
    let (st, body) = send_http(addr, Method::GET, "/api/v1/nodes/gpu-worker-1", None).await;
    assert_eq!(st, 200, "GET node failed: {body}");
    let node_resp: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(node_resp["status"]["capacity"]["nvidia.com/gpu"], "2");
    assert_eq!(node_resp["status"]["allocatable"]["nvidia.com/gpu"], "2");
    assert_eq!(
        node_resp["metadata"]["labels"]["tachyk.dev/gpu.present"],
        "true"
    );

    let make_gpu_pod = |name: &str, gpus: &str| {
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": { "name": name, "namespace": "default" },
            "spec": {
                "containers": [{
                    "name": "worker",
                    "image": "busybox:latest",
                    "command": ["/bin/sleep", "300"],
                    "resources": {
                        "limits": { "nvidia.com/gpu": gpus }
                    }
                }]
            }
        })
    };

    // Pod 1 requesting 1 nvidia.com/gpu -> scheduled onto gpu-worker-1
    let (st1, b1) = send_http(
        addr,
        Method::POST,
        "/api/v1/namespaces/default/pods",
        Some(make_gpu_pod("gpu-pod-1", "1")),
    )
    .await;
    assert_eq!(st1, 201, "POST pod1 failed: {b1}");
    let (_, g1) = send_http(
        addr,
        Method::GET,
        "/api/v1/namespaces/default/pods/gpu-pod-1",
        None,
    )
    .await;
    let p1: Value = serde_json::from_str(&g1).unwrap();
    assert_eq!(p1["spec"]["nodeName"], "gpu-worker-1");

    // Pod 2 requesting 1 nvidia.com/gpu -> bin-packed onto gpu-worker-1 (2/2 GPUs used)
    let (st2, b2) = send_http(
        addr,
        Method::POST,
        "/api/v1/namespaces/default/pods",
        Some(make_gpu_pod("gpu-pod-2", "1")),
    )
    .await;
    assert_eq!(st2, 201, "POST pod2 failed: {b2}");
    let (_, g2) = send_http(
        addr,
        Method::GET,
        "/api/v1/namespaces/default/pods/gpu-pod-2",
        None,
    )
    .await;
    let p2: Value = serde_json::from_str(&g2).unwrap();
    assert_eq!(p2["spec"]["nodeName"], "gpu-worker-1");

    // Pod 3 requesting 1 nvidia.com/gpu -> must remain Pending (GPUs exhausted)
    let (st3, b3) = send_http(
        addr,
        Method::POST,
        "/api/v1/namespaces/default/pods",
        Some(make_gpu_pod("gpu-pod-3", "1")),
    )
    .await;
    assert_eq!(st3, 201, "POST pod3 failed: {b3}");
    let (_, g3) = send_http(
        addr,
        Method::GET,
        "/api/v1/namespaces/default/pods/gpu-pod-3",
        None,
    )
    .await;
    let p3: Value = serde_json::from_str(&g3).unwrap();
    assert!(
        p3["spec"]["nodeName"].is_null(),
        "Pod 3 must remain unbound when GPUs are exhausted: {p3}"
    );
    let conds = p3["status"]["conditions"].as_array().unwrap();
    assert!(conds.iter().any(|c| {
        c["type"] == "PodScheduled"
            && c["status"] == "False"
            && c["message"]
                .as_str()
                .is_some_and(|m| m.contains("Insufficient nvidia.com/gpu"))
    }));

    // Verify Prometheus /metrics reports 2 total and 2 allocated GPUs
    let (stm, metrics_text) = send_http(addr, Method::GET, "/metrics", None).await;
    assert_eq!(stm, 200);
    assert!(
        metrics_text.contains("tachyk_gpu_devices_total 2"),
        "missing tachyk_gpu_devices_total 2 in:\n{metrics_text}"
    );
    assert!(
        metrics_text.contains("tachyk_gpu_devices_allocated 2"),
        "missing tachyk_gpu_devices_allocated 2 in:\n{metrics_text}"
    );

    // Delete Pending Pod 3, then delete Pod 1 -> allocated drops to 1 and Pod 4 schedules cleanly
    let (std3, _) = send_http(
        addr,
        Method::DELETE,
        "/api/v1/namespaces/default/pods/gpu-pod-3",
        None,
    )
    .await;
    assert_eq!(std3, 200);
    let (std, _) = send_http(
        addr,
        Method::DELETE,
        "/api/v1/namespaces/default/pods/gpu-pod-1",
        None,
    )
    .await;
    assert_eq!(std, 200);

    let (_, metrics_after) = send_http(addr, Method::GET, "/metrics", None).await;
    assert!(
        metrics_after.contains("tachyk_gpu_devices_allocated 1"),
        "expected tachyk_gpu_devices_allocated 1 after delete:\n{metrics_after}"
    );

    let (st4, _b4) = send_http(
        addr,
        Method::POST,
        "/api/v1/namespaces/default/pods",
        Some(make_gpu_pod("gpu-pod-4", "1")),
    )
    .await;
    assert_eq!(st4, 201);
    let (_, g4) = send_http(
        addr,
        Method::GET,
        "/api/v1/namespaces/default/pods/gpu-pod-4",
        None,
    )
    .await;
    let p4: Value = serde_json::from_str(&g4).unwrap();
    assert_eq!(p4["spec"]["nodeName"], "gpu-worker-1");

    let _ = stop_tx.send(());
    let _ = srv_task.await;
}
