use std::fs;
use std::sync::Arc;
use std::time::Duration;
use tachyk_api::{ApiError, Client, Endpoint, Server, ServerSecurity};
use tachyk_compat::{K8sResource, parse_k8s_yaml};
use tachyk_net::Service;
use tachyk_scheduler::{
    DeploymentReconciler, Node, Pod, PodPhase, ReconcilerConfig, Scheduler, SchedulerConfig,
    node_key,
};
use tachyk_security::{
    AuditLogger, PolicyRule, RbacEngine, Role, RoleBinding, Verb, build_client_tls_config,
    build_server_tls_config, init_cluster_certs, issue_client_cert,
};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::sync::oneshot;

#[tokio::test]
async fn mtls_tls13_handshake_accepts_valid_and_rejects_untrusted() {
    let ca1 = TempDir::new().unwrap();
    let ca2 = TempDir::new().unwrap();
    init_cluster_certs(ca1.path()).unwrap();
    init_cluster_certs(ca2.path()).unwrap();

    let data_dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(data_dir.path(), StoreConfig::default()).unwrap());
    let server_tls = build_server_tls_config(
        &ca1.path().join("server.crt"),
        &ca1.path().join("server.key"),
        &ca1.path().join("ca.crt"),
    )
    .unwrap();

    let server = Server::bind_with_options(
        &Endpoint::parse("127.0.0.1:0").unwrap(),
        Arc::clone(&store),
        None,
        Some(ServerSecurity {
            tls_config: Some(server_tls),
            rbac: None,
            audit: None,
            ..ServerSecurity::default()
        }),
    )
    .await
    .unwrap();
    let ep = server.local_endpoint().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    // 1. Valid CA1-signed admin cert succeeds over TLS 1.3
    let valid_tls = build_client_tls_config(
        &ca1.path().join("ca.crt"),
        &ca1.path().join("admin.crt"),
        &ca1.path().join("admin.key"),
    )
    .unwrap();
    let mut client = Client::connect_tls(&ep, valid_tls, "localhost")
        .await
        .unwrap();
    client.ping().await.unwrap();
    client
        .put(b"pods/default/tls-ok", b"yes", true)
        .await
        .unwrap();
    let got = client.get(b"pods/default/tls-ok").await.unwrap().unwrap();
    assert_eq!(got.value.as_ref(), b"yes");

    // 2. Rogue client cert signed by untrusted CA2 (even trusting CA1 for server) MUST be rejected
    let rogue_tls = build_client_tls_config(
        &ca1.path().join("ca.crt"),
        &ca2.path().join("admin.crt"),
        &ca2.path().join("admin.key"),
    )
    .unwrap();
    let rogue_res = match Client::connect_tls(&ep, rogue_tls, "localhost").await {
        Err(e) => Err(e),
        Ok(mut c) => c.ping().await,
    };
    assert!(
        rogue_res.is_err(),
        "untrusted CA client cert must be rejected by mTLS server"
    );

    // 3. Plaintext TCP client MUST also fail cleanly against mTLS server
    let mut plain = Client::connect(&ep).await.unwrap();
    assert!(
        plain.ping().await.is_err(),
        "plaintext client must be rejected by mTLS server"
    );

    let _ = tx.send(());
    srv.await.unwrap();
}

#[tokio::test]
async fn rbac_enforcement_matrix_and_audit_log() {
    let certs = TempDir::new().unwrap();
    init_cluster_certs(certs.path()).unwrap();
    issue_client_cert(certs.path(), "team-a-dev", Some("team-a"), certs.path()).unwrap();

    let rbac = RbacEngine::with_default_roles();
    rbac.upsert_role(Role {
        name: "team-a-role".to_string(),
        rules: vec![PolicyRule {
            verbs: vec![Verb::Get, Verb::List, Verb::Watch, Verb::Put, Verb::Delete],
            resource_prefixes: vec!["pods/".to_string(), "services/".to_string()],
            namespaces: vec!["team-a".to_string()],
        }],
    });
    rbac.bind(RoleBinding {
        subject: "team-a-dev".to_string(),
        role: "team-a-role".to_string(),
    });

    let audit_dir = TempDir::new().unwrap();
    let audit_path = audit_dir.path().join("audit.jsonl");
    let audit = AuditLogger::open(&audit_path).unwrap();

    let data_dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(data_dir.path(), StoreConfig::default()).unwrap());
    let server_tls = build_server_tls_config(
        &certs.path().join("server.crt"),
        &certs.path().join("server.key"),
        &certs.path().join("ca.crt"),
    )
    .unwrap();

    let server = Server::bind_with_options(
        &Endpoint::parse("127.0.0.1:0").unwrap(),
        Arc::clone(&store),
        None,
        Some(ServerSecurity {
            tls_config: Some(server_tls),
            rbac: Some(rbac),
            audit: Some(Arc::clone(&audit)),
            ..ServerSecurity::default()
        }),
    )
    .await
    .unwrap();
    let ep = server.local_endpoint().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    // Admin client: allowed everywhere
    let admin_tls = build_client_tls_config(
        &certs.path().join("ca.crt"),
        &certs.path().join("admin.crt"),
        &certs.path().join("admin.key"),
    )
    .unwrap();
    let mut admin = Client::connect_tls(&ep, admin_tls, "localhost")
        .await
        .unwrap();
    admin
        .put(b"pods/team-b/secret-pod", b"top-secret", false)
        .await
        .unwrap();
    admin
        .put(b"pods/team-a/shared-pod", b"hello-a", false)
        .await
        .unwrap();

    // Viewer client: Get/List/Watch allowed, Put/Delete denied
    let viewer_tls = build_client_tls_config(
        &certs.path().join("ca.crt"),
        &certs.path().join("viewer.crt"),
        &certs.path().join("viewer.key"),
    )
    .unwrap();
    let mut viewer = Client::connect_tls(&ep, viewer_tls.clone(), "localhost")
        .await
        .unwrap();
    assert!(
        viewer
            .get(b"pods/team-a/shared-pod")
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(viewer.list_prefix(b"pods/").await.unwrap().len(), 2);
    let viewer_put = viewer.put(b"pods/team-a/bad", b"x", false).await;
    assert!(
        matches!(viewer_put, Err(ApiError::Server(ref m)) if m.contains("permission denied")),
        "viewer Put must be denied, got: {viewer_put:?}"
    );
    let viewer_del = viewer.delete(b"pods/team-a/shared-pod", false).await;
    assert!(
        matches!(viewer_del, Err(ApiError::Server(ref m)) if m.contains("permission denied")),
        "viewer Delete must be denied, got: {viewer_del:?}"
    );
    let viewer_watch = Client::connect_tls(&ep, viewer_tls, "localhost")
        .await
        .unwrap()
        .watch(b"pods/team-a/")
        .await;
    assert!(viewer_watch.is_ok(), "viewer Watch must be allowed");
    drop(viewer_watch);

    // Namespace-scoped team-a-dev: allowed in team-a, denied in team-b
    let dev_tls = build_client_tls_config(
        &certs.path().join("ca.crt"),
        &certs.path().join("team-a-dev.crt"),
        &certs.path().join("team-a-dev.key"),
    )
    .unwrap();
    let mut dev = Client::connect_tls(&ep, dev_tls, "localhost")
        .await
        .unwrap();
    dev.put(b"pods/team-a/dev-pod", b"ok", false).await.unwrap();
    assert!(dev.get(b"pods/team-a/dev-pod").await.unwrap().is_some());

    let cross_ns_put = dev.put(b"pods/team-b/intrude", b"no", false).await;
    assert!(
        matches!(cross_ns_put, Err(ApiError::Server(ref m)) if m.contains("permission denied")),
        "team-a-dev Put in team-b must be denied, got: {cross_ns_put:?}"
    );
    let cross_ns_get = dev.get(b"pods/team-b/secret-pod").await;
    assert!(
        matches!(cross_ns_get, Err(ApiError::Server(ref m)) if m.contains("permission denied")),
        "team-a-dev Get in team-b must be denied, got: {cross_ns_get:?}"
    );

    drop(admin);
    drop(viewer);
    drop(dev);
    let _ = tx.send(());
    srv.await.unwrap();
    audit.flush();

    // Verify JSONL audit log recorded both allow and deny entries
    let audit_text = fs::read_to_string(&audit_path).unwrap();
    assert!(audit_text.contains(r#""subject":"admin""#));
    assert!(audit_text.contains(r#""subject":"viewer","verb":"put""#));
    assert!(audit_text.contains(r#""decision":"deny""#));
    assert!(audit_text.contains(r#""decision":"allow""#));
    assert!(audit_text.contains(r#""subject":"team-a-dev""#));
}

#[tokio::test]
async fn k8s_yaml_multi_doc_apply_and_live_scheduler() {
    let yaml = r#"
apiVersion: v1
kind: Pod
metadata:
  name: standalone-web
  namespace: prod
  labels:
    app: web
spec:
  restartPolicy: OnFailure
  containers:
    - name: web
      command: ["/bin/echo"]
      args: ["hello"]
      env:
        - name: ENV
          value: prod
      ports:
        - containerPort: 8080
      resources:
        requests:
          cpu: "100m"
          memory: "64Mi"
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
  namespace: prod
spec:
  clusterIP: 10.96.0.10
  selector:
    app: web
  ports:
    - port: 80
      targetPort: 8080
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api-deploy
  namespace: prod
spec:
  replicas: 3
  template:
    spec:
      containers:
        - name: api
          resources:
            requests:
              cpu: "150m"
              memory: "128Mi"
"#;

    let resources = parse_k8s_yaml(yaml).unwrap();
    assert_eq!(resources.len(), 3);
    assert!(matches!(resources[0], K8sResource::Pod(_)));
    assert!(matches!(resources[1], K8sResource::Service(_)));
    assert!(matches!(resources[2], K8sResource::Deployment(_)));

    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());

    // Register 2 ready nodes
    for i in 1..=2 {
        let name = format!("node-{i}");
        let node = Node {
            name: name.clone(),
            cpu_capacity_millis: 4_000,
            mem_capacity_mib: 4_096,
            cpu_allocatable_millis: 4_000,
            mem_allocatable_mib: 4_096,
            labels: std::collections::BTreeMap::new(),
            taints: Vec::new(),
            ready: true,
            extended_allocatable: Default::default(),
        };
        store.put(node_key(&name), node.encode()).unwrap();
    }

    let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);
    let mut rx1 = stop_tx.subscribe();
    let sched_h = tokio::spawn(
        Scheduler::new(Arc::clone(&store), SchedulerConfig::default()).run(async move {
            let _ = rx1.recv().await;
        }),
    );
    let mut rx2 = stop_tx.subscribe();
    let rec_h = tokio::spawn(
        DeploymentReconciler::new(Arc::clone(&store), ReconcilerConfig::default()).run(
            async move {
                let _ = rx2.recv().await;
            },
        ),
    );

    let server = Server::bind(&Endpoint::parse("127.0.0.1:0").unwrap(), Arc::clone(&store))
        .await
        .unwrap();
    let ep = server.local_endpoint().unwrap();
    let mut rx3 = stop_tx.subscribe();
    let srv_h = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = rx3.recv().await;
            })
            .await;
    });

    // Apply all 3 K8s manifests twice to prove idempotent upsert
    let mut client = Client::connect(&ep).await.unwrap();
    for _pass in 0..2 {
        for r in &resources {
            client
                .put(r.store_key().as_bytes(), &r.encode(), false)
                .await
                .unwrap();
        }
    }

    // Wait for DeploymentReconciler (3 replicas) + Scheduler (4 total pods) to bind all pods
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let pods = client.list_prefix(b"pods/prod/").await.unwrap();
        let scheduled = pods
            .iter()
            .filter_map(|e| Pod::decode(&e.value).ok())
            .filter(|p| p.phase == PodPhase::Scheduled && p.node_name.is_some())
            .count();
        if scheduled == 4 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected 4 scheduled pods (1 standalone + 3 deployment replicas), got {scheduled} of {}",
            pods.len()
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Verify Service was stored with exact parsed fields
    let svc_entry = client.get(b"services/prod/web-svc").await.unwrap().unwrap();
    let svc = Service::decode(&svc_entry.value).unwrap();
    assert_eq!(svc.port, 80);
    assert_eq!(svc.target_port, 8080);
    assert_eq!(svc.selector.get("app").map(String::as_str), Some("web"));

    let _ = stop_tx.send(());
    let _ = srv_h.await;
    let _ = sched_h.await;
    let _ = rec_h.await;
}
