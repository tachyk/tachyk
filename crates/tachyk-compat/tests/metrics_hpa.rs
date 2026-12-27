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
