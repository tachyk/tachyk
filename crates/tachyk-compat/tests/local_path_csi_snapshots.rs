use serde_json::{Value, json};
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use tachyk_agent::runtime::{PodVolumeSpec, materialize_pod_volumes};
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_shim_with_config};
use tachyk_compat::storage::{LocalStorageConfig, SNAPSHOT_SHA256_ANNOTATION};
use tachyk_store::{Store, StoreConfig};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

async fn http_req(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect shim");
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

async fn start_shim(
    store_dir: &std::path::Path,
    storage_cfg: LocalStorageConfig,
) -> (SocketAddr, Arc<Store>, oneshot::Sender<()>) {
    let store = Arc::new(Store::open(store_dir, StoreConfig::default()).expect("open store"));
    let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let addr = probe.local_addr().expect("local addr");
    drop(probe);
    let (tx, rx) = oneshot::channel::<()>();
    let cfg = HttpShimConfig {
        local_storage: storage_cfg,
        auth: None,
        ..HttpShimConfig::default()
    };
    let st_clone = Arc::clone(&store);
    tokio::spawn(async move {
        let _ = serve_k8s_http_shim_with_config(addr, st_clone, cfg, async move {
            let _ = rx.await;
        })
        .await;
    });
    for _ in 0..80 {
        if TcpStream::connect(addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }
    (addr, store, tx)
}

#[tokio::test]
async fn default_storage_class_and_snapshot_class_auto_created_and_toggleable() {
    let tmp = tempdir().unwrap();
    let storage_root = tmp.path().join("csi-root");
    let (addr, _store, stop) = start_shim(
        &tmp.path().join("store"),
        LocalStorageConfig {
            enabled: true,
            root_dir: storage_root.clone(),
            ..LocalStorageConfig::default()
        },
    )
    .await;

    // Default StorageClass exists and is marked default.
    let (st, body) = http_req(
        addr,
        "GET",
        "/apis/storage.k8s.io/v1/storageclasses/tachyk-local-path",
        None,
    )
    .await;
    assert_eq!(st, 200, "body={body}");
    let sc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(sc["provisioner"], "local-path.csi.tachyk.io");
    assert_eq!(sc["reclaimPolicy"], "Delete");
    assert_eq!(sc["volumeBindingMode"], "WaitForFirstConsumer");
    assert_eq!(sc["allowVolumeExpansion"], true);
    assert_eq!(
        sc["metadata"]["annotations"]["storageclass.kubernetes.io/is-default-class"],
        "true"
    );

    // CSIDriver exists.
    let (st, _) = http_req(
        addr,
        "GET",
        "/apis/storage.k8s.io/v1/csidrivers/local-path.csi.tachyk.io",
        None,
    )
    .await;
    assert_eq!(st, 200);

    // snapshot.storage.k8s.io/v1 discovery + default VolumeSnapshotClass.
    let (st, body) = http_req(addr, "GET", "/apis/snapshot.storage.k8s.io/v1", None).await;
    assert_eq!(st, 200, "body={body}");
    assert!(body.contains("volumesnapshots"));
    assert!(body.contains("volumesnapshotclasses"));
    assert!(body.contains("volumesnapshotcontents"));

    let (st, body) = http_req(
        addr,
        "GET",
        "/apis/snapshot.storage.k8s.io/v1/volumesnapshotclasses/tachyk-local-path-snapclass",
        None,
    )
    .await;
    assert_eq!(st, 200, "body={body}");
    let vsc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(vsc["driver"], "local-path.csi.tachyk.io");
    assert_eq!(vsc["deletionPolicy"], "Delete");
    assert_eq!(
        vsc["metadata"]["annotations"]["snapshot.storage.kubernetes.io/is-default-class"],
        "true"
    );

    let _ = stop.send(());

    // Disabled toggle skips seeding default classes and does not create root_dir.
    let disabled_root = tmp.path().join("disabled-csi");
    let (addr2, _store2, stop2) = start_shim(
        &tmp.path().join("store2"),
        LocalStorageConfig {
            enabled: false,
            root_dir: disabled_root.clone(),
            ..LocalStorageConfig::default()
        },
    )
    .await;
    let (st, _) = http_req(
        addr2,
        "GET",
        "/apis/storage.k8s.io/v1/storageclasses/tachyk-local-path",
        None,
    )
    .await;
    assert_eq!(st, 404);
    assert!(!disabled_root.exists());
    let _ = stop2.send(());
}

#[tokio::test]
async fn pvc_dynamic_provisioning_pod_write_expansion_and_reclaim_policies() {
    let tmp = tempdir().unwrap();
    let storage_root = tmp.path().join("csi-root");
    let (addr, store, stop) = start_shim(
        &tmp.path().join("store"),
        LocalStorageConfig {
            enabled: true,
            root_dir: storage_root.clone(),
            node_name: Some("worker-01".to_string()),
            ..LocalStorageConfig::default()
        },
    )
    .await;

    // 1. Create WaitForFirstConsumer PVC using default StorageClass.
    let pvc_body = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": { "name": "app-data" },
        "spec": {
            "accessModes": ["ReadWriteOnce"],
            "resources": { "requests": { "storage": "1Gi" } }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/persistentvolumeclaims",
        Some(&pvc_body),
    )
    .await;
    assert_eq!(st, 201);

    // Must stay Pending until a Pod consumes it.
    let (st, body) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/persistentvolumeclaims/app-data",
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pvc_pending: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pvc_pending["status"]["phase"], "Pending");

    // 2. Create Pod referencing app-data -> triggers dynamic PV provisioning.
    let pod_body = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": { "name": "writer-pod" },
        "spec": {
            "nodeName": "worker-01",
            "containers": [{
                "name": "writer",
                "image": "busybox:1.36",
                "volumeMounts": [{ "name": "data", "mountPath": "/data" }]
            }],
            "volumes": [{
                "name": "data",
                "persistentVolumeClaim": { "claimName": "app-data" }
            }]
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/pods",
        Some(&pod_body),
    )
    .await;
    assert_eq!(st, 201);

    let (st, body) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/persistentvolumeclaims/app-data",
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pvc_bound: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pvc_bound["status"]["phase"], "Bound");
    let pv_name = pvc_bound["spec"]["volumeName"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(pv_name.starts_with("pvc-"));

    // Inspect PV node affinity and local backing path.
    let (st, body) = http_req(
        addr,
        "GET",
        &format!("/api/v1/persistentvolumes/{pv_name}"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pv: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        pv["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"][0]["matchExpressions"][0]["values"]
            [0],
        "worker-01"
    );
    let backing_path = pv["spec"]["local"]["path"].as_str().unwrap().to_string();
    assert!(std::path::Path::new(&backing_path).is_dir());

    // 3. Verify bridged native Pod carries the PVC volume host_path and materialize_pod_volumes writes through to PV.
    let native_entry = store
        .get(b"pods/default/writer-pod")
        .expect("bridged native pod");
    let native_pod = tachyk_scheduler::Pod::decode(&native_entry.value).expect("decode pod");
    let vols_json = native_pod
        .runtime_spec
        .env
        .get("TACHYK_VOLUMES_JSON")
        .expect("TACHYK_VOLUMES_JSON");
    let vols: Vec<PodVolumeSpec> = serde_json::from_str(vols_json).expect("parse pod volumes");
    let data_vol = vols
        .iter()
        .find(|v| v.name == "data")
        .expect("data volume present");
    assert_eq!(data_vol.kind, "persistentVolumeClaim");
    assert_eq!(data_vol.host_path.as_deref(), Some(backing_path.as_str()));

    let pod_vol_root = tmp.path().join("pod-workdir/volumes");
    materialize_pod_volumes(&pod_vol_root, &vols).unwrap();
    fs::write(pod_vol_root.join("data/hello.txt"), b"written-by-pod").unwrap();
    assert_eq!(
        fs::read(std::path::Path::new(&backing_path).join("hello.txt")).unwrap(),
        b"written-by-pod"
    );

    // 4. Online volume expansion 1Gi -> 2Gi.
    let mut expanded_pvc = pvc_bound.clone();
    expanded_pvc["spec"]["resources"]["requests"]["storage"] = json!("2Gi");
    let (st, _) = http_req(
        addr,
        "PUT",
        "/api/v1/namespaces/default/persistentvolumeclaims/app-data",
        Some(&expanded_pvc.to_string()),
    )
    .await;
    assert_eq!(st, 200);
    let (st, body) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/persistentvolumeclaims/app-data",
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pvc_after_exp: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pvc_after_exp["status"]["capacity"]["storage"], "2Gi");
    let (st, body) = http_req(
        addr,
        "GET",
        &format!("/api/v1/persistentvolumes/{pv_name}"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pv_after_exp: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pv_after_exp["spec"]["capacity"]["storage"], "2Gi");

    // 5. Delete PVC -> Delete reclaim policy removes PV and backing directory.
    let (st, _) = http_req(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/persistentvolumeclaims/app-data",
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = http_req(
        addr,
        "GET",
        &format!("/api/v1/persistentvolumes/{pv_name}"),
        None,
    )
    .await;
    assert_eq!(st, 404);
    assert!(!std::path::Path::new(&backing_path).exists());

    // 6. Test Retain reclaim policy + Immediate binding mode.
    let sc_retain = json!({
        "apiVersion": "storage.k8s.io/v1",
        "kind": "StorageClass",
        "metadata": { "name": "local-retain" },
        "provisioner": "local-path.csi.tachyk.io",
        "reclaimPolicy": "Retain",
        "volumeBindingMode": "Immediate"
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/storage.k8s.io/v1/storageclasses",
        Some(&sc_retain),
    )
    .await;
    assert_eq!(st, 201);

    let pvc_retain = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": { "name": "archive-data" },
        "spec": {
            "storageClassName": "local-retain",
            "accessModes": ["ReadWriteOnce"],
            "resources": { "requests": { "storage": "512Mi" } }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/persistentvolumeclaims",
        Some(&pvc_retain),
    )
    .await;
    assert_eq!(st, 201);
    let (st, body) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/persistentvolumeclaims/archive-data",
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pvc_r: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pvc_r["status"]["phase"], "Bound");
    let pv_r_name = pvc_r["spec"]["volumeName"].as_str().unwrap().to_string();
    let (_, pv_r_body) = http_req(
        addr,
        "GET",
        &format!("/api/v1/persistentvolumes/{pv_r_name}"),
        None,
    )
    .await;
    let pv_r: Value = serde_json::from_str(&pv_r_body).unwrap();
    let r_path = pv_r["spec"]["local"]["path"].as_str().unwrap().to_string();
    fs::write(std::path::Path::new(&r_path).join("keep.dat"), b"retained").unwrap();

    let (st, _) = http_req(
        addr,
        "DELETE",
        "/api/v1/namespaces/default/persistentvolumeclaims/archive-data",
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, pv_r_after_body) = http_req(
        addr,
        "GET",
        &format!("/api/v1/persistentvolumes/{pv_r_name}"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let pv_r_after: Value = serde_json::from_str(&pv_r_after_body).unwrap();
    assert_eq!(pv_r_after["status"]["phase"], "Released");
    assert_eq!(
        fs::read(std::path::Path::new(&r_path).join("keep.dat")).unwrap(),
        b"retained"
    );

    let _ = stop.send(());
}

#[tokio::test]
async fn volume_snapshot_create_mutate_restore_metrics_and_gc() {
    let tmp = tempdir().unwrap();
    let storage_root = tmp.path().join("csi-root");
    let (addr, _store, stop) = start_shim(
        &tmp.path().join("store"),
        LocalStorageConfig {
            enabled: true,
            root_dir: storage_root.clone(),
            node_name: Some("node-a".to_string()),
            ..LocalStorageConfig::default()
        },
    )
    .await;

    // Immediate StorageClass for direct provisioning without waiting for a Pod.
    let sc_imm = json!({
        "apiVersion": "storage.k8s.io/v1",
        "kind": "StorageClass",
        "metadata": { "name": "local-immediate" },
        "provisioner": "local-path.csi.tachyk.io",
        "reclaimPolicy": "Delete",
        "volumeBindingMode": "Immediate"
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/storage.k8s.io/v1/storageclasses",
        Some(&sc_imm),
    )
    .await;
    assert_eq!(st, 201);

    // Provision source PVC and write data.
    let src_pvc = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": { "name": "db-primary" },
        "spec": {
            "storageClassName": "local-immediate",
            "accessModes": ["ReadWriteOnce"],
            "resources": { "requests": { "storage": "1Gi" } }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/persistentvolumeclaims",
        Some(&src_pvc),
    )
    .await;
    assert_eq!(st, 201);
    let (_, body) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/persistentvolumeclaims/db-primary",
        None,
    )
    .await;
    let pvc_val: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pvc_val["status"]["phase"], "Bound");
    let src_pv_name = pvc_val["spec"]["volumeName"].as_str().unwrap();
    let (_, pv_body) = http_req(
        addr,
        "GET",
        &format!("/api/v1/persistentvolumes/{src_pv_name}"),
        None,
    )
    .await;
    let src_pv: Value = serde_json::from_str(&pv_body).unwrap();
    let src_dir = std::path::PathBuf::from(src_pv["spec"]["local"]["path"].as_str().unwrap());

    fs::create_dir_all(src_dir.join("wal")).unwrap();
    fs::write(src_dir.join("wal/0001.log"), b"tx-100-committed").unwrap();
    fs::write(src_dir.join("meta.json"), br#"{"epoch":1}"#).unwrap();

    // Create VolumeSnapshot.
    let vs_body = json!({
        "apiVersion": "snapshot.storage.k8s.io/v1",
        "kind": "VolumeSnapshot",
        "metadata": { "name": "db-snap-1" },
        "spec": {
            "source": { "persistentVolumeClaimName": "db-primary" }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/snapshot.storage.k8s.io/v1/namespaces/default/volumesnapshots",
        Some(&vs_body),
    )
    .await;
    assert_eq!(st, 201);

    let (st, body) = http_req(
        addr,
        "GET",
        "/apis/snapshot.storage.k8s.io/v1/namespaces/default/volumesnapshots/db-snap-1",
        None,
    )
    .await;
    assert_eq!(st, 200);
    let vs: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(vs["status"]["readyToUse"], true);
    let content_name = vs["status"]["boundVolumeSnapshotContentName"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        vs["metadata"]["annotations"][SNAPSHOT_SHA256_ANNOTATION]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );

    let (st, vsc_body) = http_req(
        addr,
        "GET",
        &format!("/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents/{content_name}"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let vsc: Value = serde_json::from_str(&vsc_body).unwrap();
    assert_eq!(vsc["status"]["readyToUse"], true);
    let snap_handle = vsc["status"]["snapshotHandle"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        storage_root
            .join("snapshots")
            .join(&snap_handle)
            .join("manifest.json")
            .is_file()
    );

    // Mutate source volume after snapshot.
    fs::write(src_dir.join("wal/0001.log"), b"CORRUPTED-AFTER-SNAP").unwrap();
    fs::remove_file(src_dir.join("meta.json")).unwrap();
    fs::write(
        src_dir.join("post-snap.tmp"),
        b"should-not-exist-in-restore",
    )
    .unwrap();

    // Restore a new PVC from the VolumeSnapshot via spec.dataSource.
    let restore_pvc = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": { "name": "db-restored" },
        "spec": {
            "storageClassName": "local-immediate",
            "accessModes": ["ReadWriteOnce"],
            "resources": { "requests": { "storage": "1Gi" } },
            "dataSource": {
                "apiGroup": "snapshot.storage.k8s.io",
                "kind": "VolumeSnapshot",
                "name": "db-snap-1"
            }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/persistentvolumeclaims",
        Some(&restore_pvc),
    )
    .await;
    assert_eq!(st, 201);

    let (st, body) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/persistentvolumeclaims/db-restored",
        None,
    )
    .await;
    assert_eq!(st, 200);
    let restored_pvc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(restored_pvc["status"]["phase"], "Bound");
    let restored_pv_name = restored_pvc["spec"]["volumeName"].as_str().unwrap();
    let (_, rpv_body) = http_req(
        addr,
        "GET",
        &format!("/api/v1/persistentvolumes/{restored_pv_name}"),
        None,
    )
    .await;
    let rpv: Value = serde_json::from_str(&rpv_body).unwrap();
    let restored_dir = std::path::PathBuf::from(rpv["spec"]["local"]["path"].as_str().unwrap());

    assert_eq!(
        fs::read(restored_dir.join("wal/0001.log")).unwrap(),
        b"tx-100-committed"
    );
    assert_eq!(
        fs::read(restored_dir.join("meta.json")).unwrap(),
        br#"{"epoch":1}"#
    );
    assert!(!restored_dir.join("post-snap.tmp").exists());

    // Verify Prometheus /metrics exposes CSI volume and snapshot gauges.
    let (st, metrics_body) = http_req(addr, "GET", "/metrics", None).await;
    assert_eq!(st, 200);
    assert!(
        metrics_body.contains("tachyk_csi_volumes_total 2"),
        "metrics={metrics_body}"
    );
    assert!(
        metrics_body.contains("tachyk_csi_snapshots_total 1"),
        "metrics={metrics_body}"
    );
    assert!(
        metrics_body.contains("tachyk_csi_volume_bytes 2147483648"),
        "metrics={metrics_body}"
    );
    assert!(
        metrics_body.contains(
            "tachyk_csi_operations_total{operation=\"snapshot_restore\",result=\"ok\"} 1"
        )
    );

    // Delete VolumeSnapshot (Delete policy) -> removes VolumeSnapshotContent and on-disk snapshot.
    let (st, _) = http_req(
        addr,
        "DELETE",
        "/apis/snapshot.storage.k8s.io/v1/namespaces/default/volumesnapshots/db-snap-1",
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = http_req(
        addr,
        "GET",
        &format!("/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents/{content_name}"),
        None,
    )
    .await;
    assert_eq!(st, 404);
    assert!(!storage_root.join("snapshots").join(&snap_handle).exists());

    // Verify Retain deletionPolicy preserves VolumeSnapshotContent and snapshot files.
    let retain_sc = json!({
        "apiVersion": "snapshot.storage.k8s.io/v1",
        "kind": "VolumeSnapshotClass",
        "metadata": { "name": "snap-retain" },
        "driver": "local-path.csi.tachyk.io",
        "deletionPolicy": "Retain"
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/snapshot.storage.k8s.io/v1/volumesnapshotclasses",
        Some(&retain_sc),
    )
    .await;
    assert_eq!(st, 201);
    let vs_retain = json!({
        "apiVersion": "snapshot.storage.k8s.io/v1",
        "kind": "VolumeSnapshot",
        "metadata": { "name": "db-snap-retain" },
        "spec": {
            "volumeSnapshotClassName": "snap-retain",
            "source": { "persistentVolumeClaimName": "db-restored" }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/snapshot.storage.k8s.io/v1/namespaces/default/volumesnapshots",
        Some(&vs_retain),
    )
    .await;
    assert_eq!(st, 201);
    let (_, vs_r_body) = http_req(
        addr,
        "GET",
        "/apis/snapshot.storage.k8s.io/v1/namespaces/default/volumesnapshots/db-snap-retain",
        None,
    )
    .await;
    let vs_r: Value = serde_json::from_str(&vs_r_body).unwrap();
    let retain_content = vs_r["status"]["boundVolumeSnapshotContentName"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, rc_body) = http_req(
        addr,
        "GET",
        &format!("/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents/{retain_content}"),
        None,
    )
    .await;
    let rc: Value = serde_json::from_str(&rc_body).unwrap();
    let retain_handle = rc["status"]["snapshotHandle"].as_str().unwrap().to_string();

    let (st, _) = http_req(
        addr,
        "DELETE",
        "/apis/snapshot.storage.k8s.io/v1/namespaces/default/volumesnapshots/db-snap-retain",
        None,
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = http_req(
        addr,
        "GET",
        &format!("/apis/snapshot.storage.k8s.io/v1/volumesnapshotcontents/{retain_content}"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        storage_root
            .join("snapshots")
            .join(&retain_handle)
            .join("manifest.json")
            .is_file()
    );

    let _ = stop.send(());
}

#[tokio::test]
async fn local_path_quota_enforcement_blocks_over_capacity_claims() {
    let tmp = tempdir().unwrap();
    let (addr, _store, stop) = start_shim(
        &tmp.path().join("store"),
        LocalStorageConfig {
            enabled: true,
            root_dir: tmp.path().join("csi-root"),
            max_total_capacity_bytes: Some(1024 * 1024 * 1024),
            ..LocalStorageConfig::default()
        },
    )
    .await;

    let sc_imm = json!({
        "apiVersion": "storage.k8s.io/v1",
        "kind": "StorageClass",
        "metadata": { "name": "local-imm" },
        "provisioner": "local-path.csi.tachyk.io",
        "reclaimPolicy": "Delete",
        "volumeBindingMode": "Immediate"
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/apis/storage.k8s.io/v1/storageclasses",
        Some(&sc_imm),
    )
    .await;
    assert_eq!(st, 201);

    let pvc1 = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": { "name": "claim-1" },
        "spec": {
            "storageClassName": "local-imm",
            "accessModes": ["ReadWriteOnce"],
            "resources": { "requests": { "storage": "1Gi" } }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/persistentvolumeclaims",
        Some(&pvc1),
    )
    .await;
    assert_eq!(st, 201);
    let (_, b1) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/persistentvolumeclaims/claim-1",
        None,
    )
    .await;
    let v1: Value = serde_json::from_str(&b1).unwrap();
    assert_eq!(v1["status"]["phase"], "Bound");

    let pvc2 = json!({
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": { "name": "claim-2" },
        "spec": {
            "storageClassName": "local-imm",
            "accessModes": ["ReadWriteOnce"],
            "resources": { "requests": { "storage": "512Mi" } }
        }
    })
    .to_string();
    let (st, _) = http_req(
        addr,
        "POST",
        "/api/v1/namespaces/default/persistentvolumeclaims",
        Some(&pvc2),
    )
    .await;
    assert_eq!(st, 201);
    let (_, b2) = http_req(
        addr,
        "GET",
        "/api/v1/namespaces/default/persistentvolumeclaims/claim-2",
        None,
    )
    .await;
    let v2: Value = serde_json::from_str(&b2).unwrap();
    assert_eq!(v2["status"]["phase"], "Pending");
    assert_eq!(v2["status"]["conditions"][0]["reason"], "QuotaExceeded");

    let (_, metrics_body) = http_req(addr, "GET", "/metrics", None).await;
    assert!(metrics_body.contains("tachyk_csi_operation_errors_total{operation=\"provision\"} 1"));

    let _ = stop.send(());
}
