//! Integration tests for OpenStack Nova/Keystone node identity, autoscaling,
//! and string/UUID network IDs across providers.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tachyk_compat::autoscaler::{
    AutoscalerConfig, AutoscalerError, BoxFuture, CloudNodeProvider, CloudProviderKind,
    ClusterNode, ClusterPod, ClusterStateClient, NODE_POOL_LABEL, NodeAutoscaler,
    OpenStackNovaProvider, generate_cloud_init_user_data,
};
use tachyk_compat::openstack::{KeystoneClient, NovaClient, OpenStackAuth, OpenStackConfig};
use tachyk_scheduler::{Node, node_key};
use tachyk_store::Store;
use tokio::net::TcpListener;

#[test]
fn autoscaler_config_accepts_both_numeric_and_uuid_network_ids() {
    let yaml = r#"
pools:
  - name: hetzner-pool
    provider: hetzner
    min_nodes: 1
    max_nodes: 3
    server_type: cx23
    location: fsn1
    network_id: 123456
    join_url: 10.0.0.10:7443
  - name: openstack-pool
    provider: openstack
    min_nodes: 1
    max_nodes: 5
    server_type: m1.small
    location: nova
    image: ubuntu-24.04
    network_id: 550e8400-e29b-41d4-a716-446655440000
    security_groups:
      - default
      - tachyk-workers
    server_group_id: 660e8400-e29b-41d4-a716-446655440000
    join_url: 10.0.0.10:7443
"#;
    let cfg = AutoscalerConfig::from_yaml_str(yaml).unwrap();
    assert_eq!(cfg.pools.len(), 2);
    assert_eq!(cfg.pools[0].provider, CloudProviderKind::Hetzner);
    assert_eq!(cfg.pools[0].network_id.as_deref(), Some("123456"));
    assert_eq!(cfg.pools[1].provider, CloudProviderKind::OpenStack);
    assert_eq!(
        cfg.pools[1].network_id.as_deref(),
        Some("550e8400-e29b-41d4-a716-446655440000")
    );
    assert_eq!(
        cfg.pools[1].security_groups,
        vec!["default".to_string(), "tachyk-workers".to_string()]
    );
    assert_eq!(
        cfg.pools[1].server_group_id.as_deref(),
        Some("660e8400-e29b-41d4-a716-446655440000")
    );

    let cloud_init = generate_cloud_init_user_data(&cfg.pools[1], "os-w1", Some("tok")).unwrap();
    assert!(cloud_init.contains("--cloud-provider openstack"));
}

#[tokio::test]
async fn node_projector_preserves_provider_id_and_external_ip() {
    let store_dir = tempfile::tempdir().unwrap();
    let store =
        Arc::new(Store::open(store_dir.path(), tachyk_store::StoreConfig::default()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let st_srv = Arc::clone(&store);
    let srv = tokio::spawn(async move {
        let _ = serve_k8s_http_shim(addr, st_srv, async move {
            let _ = rx.await;
        })
        .await;
    });

    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut labels = BTreeMap::new();
    labels.insert("tachyk.io/node-ip".to_string(), "10.0.0.21".to_string());
    labels.insert(
        tachyk_agent::cloud_metadata::INTERNAL_PROVIDER_ID_LABEL.to_string(),
        "openstack:///11111111-2222-3333-4444-555555555555".to_string(),
    );
    labels.insert(
        tachyk_agent::cloud_metadata::INTERNAL_EXTERNAL_IP_LABEL.to_string(),
        "203.0.113.21".to_string(),
    );
    labels.insert(
        "topology.kubernetes.io/region".to_string(),
        "RegionOne".to_string(),
    );
    labels.insert(
        "topology.kubernetes.io/zone".to_string(),
        "nova".to_string(),
    );
    labels.insert(
        "node.kubernetes.io/instance-type".to_string(),
        "m1.small".to_string(),
    );

    let node = Node {
        name: "os-node-1".to_string(),
        cpu_capacity_millis: 2000,
        mem_capacity_mib: 4096,
        cpu_allocatable_millis: 2000,
        mem_allocatable_mib: 4096,
        labels,
        taints: vec![],
        ready: true,
        extended_allocatable: BTreeMap::new(),
    };
    store
        .put(node_key(&node.name).into_bytes(), node.encode().to_vec())
        .unwrap();

    let mut projected: Option<Value> = None;
    for _ in 0..30 {
        if let Some(entry) = store.get(b"k8s/v1/nodes/_cluster/os-node-1") {
            projected = serde_json::from_slice(&entry.value).ok();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let obj = projected.expect("projected Node should exist");
    assert_eq!(
        obj.pointer("/spec/providerID").and_then(Value::as_str),
        Some("openstack:///11111111-2222-3333-4444-555555555555")
    );
    assert!(
        obj.pointer("/metadata/labels/tachyk.io~1provider-id")
            .is_none()
    );
    assert!(
        obj.pointer("/metadata/labels/tachyk.io~1external-ip")
            .is_none()
    );
    assert_eq!(
        obj.pointer("/metadata/labels/topology.kubernetes.io~1region")
            .and_then(Value::as_str),
        Some("RegionOne")
    );
    let addrs = obj
        .pointer("/status/addresses")
        .and_then(Value::as_array)
        .unwrap();
    assert!(
        addrs
            .iter()
            .any(|a| { a["type"] == "ExternalIP" && a["address"] == "203.0.113.21" })
    );
    assert!(
        addrs
            .iter()
            .any(|a| { a["type"] == "InternalIP" && a["address"] == "10.0.0.21" })
    );

    let mut rebuilt = node.clone();
    rebuilt
        .labels
        .remove(tachyk_agent::cloud_metadata::INTERNAL_PROVIDER_ID_LABEL);
    rebuilt
        .labels
        .remove(tachyk_agent::cloud_metadata::INTERNAL_EXTERNAL_IP_LABEL);
    rebuilt.ready = false;
    store
        .put(
            node_key(&rebuilt.name).into_bytes(),
            rebuilt.encode().to_vec(),
        )
        .unwrap();

    let mut updated: Option<Value> = None;
    for _ in 0..30 {
        if let Some(entry) = store.get(b"k8s/v1/nodes/_cluster/os-node-1")
            && let Ok(v) = serde_json::from_slice::<Value>(&entry.value)
            && v.pointer("/status/conditions/3/status")
                .and_then(Value::as_str)
                == Some("False")
        {
            updated = Some(v);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let updated_obj = updated.expect("rebuilt Node should reflect Ready=False");
    assert_eq!(
        updated_obj
            .pointer("/spec/providerID")
            .and_then(Value::as_str),
        Some("openstack:///11111111-2222-3333-4444-555555555555")
    );
    let updated_addrs = updated_obj
        .pointer("/status/addresses")
        .and_then(Value::as_array)
        .unwrap();
    assert!(
        updated_addrs
            .iter()
            .any(|a| { a["type"] == "ExternalIP" && a["address"] == "203.0.113.21" })
    );

    let _ = tx.send(());
    srv.abort();
}

#[derive(Default)]
struct InMemoryCluster {
    nodes: Mutex<Vec<ClusterNode>>,
    pods: Mutex<Vec<ClusterPod>>,
}

impl ClusterStateClient for InMemoryCluster {
    fn list_nodes<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ClusterNode>, AutoscalerError>> {
        Box::pin(async move { Ok(self.nodes.lock().clone()) })
    }
    fn list_pods<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ClusterPod>, AutoscalerError>> {
        Box::pin(async move { Ok(self.pods.lock().clone()) })
    }
    fn cordon_node<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, Result<(), AutoscalerError>> {
        Box::pin(async move { Ok(()) })
    }
    fn evict_pod<'a>(
        &'a self,
        _ns: &'a str,
        _name: &'a str,
    ) -> BoxFuture<'a, Result<(), AutoscalerError>> {
        Box::pin(async move { Ok(()) })
    }
    fn delete_node<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<(), AutoscalerError>> {
        Box::pin(async move {
            self.nodes.lock().retain(|n| n.name != name);
            Ok(())
        })
    }
}

#[tokio::test]
async fn autoscaler_openstack_nova_provider_scales_up_and_down() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let servers: Arc<Mutex<BTreeMap<String, Value>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let last_create_payload: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let seq = Arc::new(AtomicUsize::new(0));

    let srv_servers = Arc::clone(&servers);
    let srv_payload = Arc::clone(&last_create_payload);
    let srv_seq = Arc::clone(&seq);
    let srv_base = base.clone();

    let mock = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let servers = Arc::clone(&srv_servers);
            let payload_cap = Arc::clone(&srv_payload);
            let seq = Arc::clone(&srv_seq);
            let b = srv_base.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: Request<hyper::body::Incoming>| {
                            let servers = Arc::clone(&servers);
                            let payload_cap = Arc::clone(&payload_cap);
                            let seq = Arc::clone(&seq);
                            let b = b.clone();
                            async move {
                                let method = req.method().clone();
                                let path = req.uri().path().to_string();
                                let body_bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|c| c.to_bytes())
                                    .unwrap_or_default();

                                if method == Method::POST && path == "/v3/auth/tokens" {
                                    let body = json!({
                                        "token": {
                                            "expires_at": "2099-01-01T00:00:00Z",
                                            "catalog": [{
                                                "type": "compute",
                                                "endpoints": [{
                                                    "interface": "public",
                                                    "region_id": "RegionOne",
                                                    "url": format!("{b}/compute/v2.1")
                                                }]
                                            }]
                                        }
                                    });
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::CREATED)
                                            .header("X-Subject-Token", "tok-test")
                                            .body(Full::new(Bytes::from(body.to_string())))
                                            .unwrap(),
                                    );
                                }
                                if method == Method::GET && path == "/compute/v2.1/servers/detail" {
                                    let list: Vec<Value> =
                                        servers.lock().values().cloned().collect();
                                    return Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(
                                            json!({ "servers": list }).to_string(),
                                        )))
                                        .unwrap());
                                }
                                if method == Method::POST && path == "/compute/v2.1/servers" {
                                    let p: Value = serde_json::from_slice(&body_bytes).unwrap();
                                    *payload_cap.lock() = Some(p.clone());
                                    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
                                    let id = format!("11111111-1111-1111-1111-{n:012}");
                                    let name = p["server"]["name"].as_str().unwrap().to_string();
                                    let srv_obj = json!({
                                        "id": id,
                                        "name": name,
                                        "status": "ACTIVE",
                                        "metadata": p["server"]["metadata"],
                                        "addresses": {
                                            "private": [{ "addr": format!("10.0.0.{n}"), "version": 4, "OS-EXT-IPS:type": "fixed" }]
                                        }
                                    });
                                    servers.lock().insert(id.clone(), srv_obj);
                                    return Ok(Response::builder()
                                        .status(StatusCode::ACCEPTED)
                                        .body(Full::new(Bytes::from(
                                            json!({ "server": { "id": id } }).to_string(),
                                        )))
                                        .unwrap());
                                }
                                if let Some(id) = path.strip_prefix("/compute/v2.1/servers/") {
                                    if method == Method::GET {
                                        if let Some(s) = servers.lock().get(id).cloned() {
                                            return Ok(Response::builder()
                                                .status(StatusCode::OK)
                                                .body(Full::new(Bytes::from(
                                                    json!({ "server": s }).to_string(),
                                                )))
                                                .unwrap());
                                        }
                                        return Ok(Response::builder()
                                            .status(StatusCode::NOT_FOUND)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                    if method == Method::DELETE {
                                        servers.lock().remove(id);
                                        return Ok(Response::builder()
                                            .status(StatusCode::NO_CONTENT)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap());
                                    }
                                }
                                Ok(Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap())
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    let os_cfg = OpenStackConfig {
        auth_url: format!("{base}/v3"),
        auth: OpenStackAuth::ApplicationCredentialId {
            id: "ac".to_string(),
            secret: "sec".to_string(),
        },
        region_name: Some("RegionOne".to_string()),
        interface: "public".to_string(),
        cacert: None,
        verify: true,
        request_timeout: Duration::from_secs(5),
    };
    let keystone = Arc::new(KeystoneClient::new(os_cfg).unwrap());
    let nova = Arc::new(
        NovaClient::new(keystone)
            .with_build_timings(Duration::from_millis(10), Duration::from_secs(5)),
    );
    let provider: Arc<dyn CloudNodeProvider> = Arc::new(OpenStackNovaProvider::new(nova));

    let yaml = r#"
pools:
  - name: os-workers
    provider: openstack
    min_nodes: 0
    max_nodes: 3
    server_type: 22222222-2222-2222-2222-222222222222
    location: nova
    image: 33333333-3333-3333-3333-333333333333
    network_id: 44444444-4444-4444-4444-444444444444
    security_groups:
      - default
    server_group_id: 55555555-5555-5555-5555-555555555555
    join_url: 10.0.0.10:7443
    scale_down_cooldown_secs: 0
    node_cpu_millis: 2000
    node_memory_mib: 4096
"#;
    let cfg = AutoscalerConfig::from_yaml_str(yaml).unwrap();
    let cluster = Arc::new(InMemoryCluster::default());
    cluster.pods.lock().push(ClusterPod {
        namespace: "default".to_string(),
        name: "pending-app".to_string(),
        phase: "Pending".to_string(),
        node_name: None,
        unschedulable: true,
        is_daemonset: false,
        is_mirror_or_static: false,
        cpu_request_millis: 1500,
        memory_request_mib: 1024,
        node_selector: BTreeMap::new(),
    });

    let mut providers = HashMap::new();
    providers.insert("os-workers".to_string(), provider);
    let mut autoscaler =
        NodeAutoscaler::new(cfg.pools, providers, Arc::clone(&cluster) as _, false).unwrap();

    let rep1 = autoscaler.reconcile_once().await;
    assert!(rep1.errors.is_empty(), "errors: {:?}", rep1.errors);
    assert_eq!(rep1.scaled_up.len(), 1);
    assert_eq!(servers.lock().len(), 1);

    let payload = last_create_payload.lock().clone().unwrap();
    assert_eq!(
        payload["os:scheduler_hints"]["group"].as_str(),
        Some("55555555-5555-5555-5555-555555555555")
    );
    assert_eq!(
        payload["server"]["networks"][0]["uuid"].as_str(),
        Some("44444444-4444-4444-4444-444444444444")
    );
    let ud_b64 = payload["server"]["user_data"].as_str().unwrap();
    let ud = String::from_utf8(BASE64_STANDARD.decode(ud_b64).unwrap()).unwrap();
    assert!(ud.contains("--cloud-provider openstack"));

    let node_name = rep1.scaled_up[0].clone();
    cluster.pods.lock().clear();
    cluster.nodes.lock().push(ClusterNode {
        name: node_name.clone(),
        ready: true,
        unschedulable: false,
        cpu_millis: 2_000,
        memory_mib: 2_048,
        labels: BTreeMap::from([(NODE_POOL_LABEL.to_string(), "os-workers".to_string())]),
    });

    let rep2 = autoscaler.reconcile_once().await;
    assert!(rep2.errors.is_empty(), "errors: {:?}", rep2.errors);
    assert_eq!(rep2.scaled_down, vec![node_name]);
    assert!(servers.lock().is_empty());

    mock.abort();
}

async fn serve_k8s_http_shim<F>(
    bind_addr: std::net::SocketAddr,
    store: std::sync::Arc<tachyk_store::Store>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    let config = tachyk_compat::http_shim::HttpShimConfig {
        auth: None,
        ..tachyk_compat::http_shim::HttpShimConfig::default()
    };
    tachyk_compat::http_shim::serve_k8s_http_shim_with_config(bind_addr, store, config, shutdown)
        .await
}
