use bytes::Bytes;
use std::process::Command;
use std::sync::Arc;
use tachyk_api::{Client, Endpoint, Server};
use tachyk_store::{
    NamedSnapshotMeta, ROLLBACK_SNAPSHOT_PREFIX, RollbackApplyResult, RollbackDiff, Store,
    StoreConfig, WatchEventKind,
};
use tempfile::TempDir;
use tokio::sync::oneshot;

fn tachyk_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tachyk")
}

async fn run_cli(args: &[&str]) -> std::process::Output {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    tokio::task::spawn_blocking(move || {
        Command::new(tachyk_bin())
            .args(&owned)
            .output()
            .expect("spawn tachyk cli")
    })
    .await
    .expect("join cli task")
}

#[tokio::test]
async fn live_server_cli_snapshot_inspect_diff_rollback_watch_and_undo() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let server = Server::bind(
        &Endpoint::Tcp("127.0.0.1:0".parse().unwrap()),
        Arc::clone(&store),
    )
    .await
    .unwrap();
    let actual = server.local_endpoint().unwrap();
    let addr = match &actual {
        Endpoint::Tcp(a) => a.to_string(),
        Endpoint::Unix(p) => format!("unix://{}", p.display()),
    };

    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        server
            .serve(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    // Seed initial live cluster state via binary API client.
    let mut client = Client::connect(&actual).await.unwrap();
    client.put(b"pods/web-1", b"v1", true).await.unwrap();
    client.put(b"pods/api-1", b"v1", true).await.unwrap();
    client.put(b"config/app", b"stable", true).await.unwrap();

    // 1. Save named snapshot via CLI.
    let out = run_cli(&[
        "--addr",
        &addr,
        "rollback",
        "save",
        "pre-release",
        "--note",
        "known good v1",
        "--json",
    ])
    .await;
    assert!(
        out.status.success(),
        "save failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let saved: NamedSnapshotMeta = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(saved.name, "pre-release");
    assert_eq!(saved.key_count, 3);
    assert_eq!(saved.sha256.len(), 64);
    assert_ne!(saved.crc32, 0);

    // 2. List & Inspect via CLI.
    let list_out = run_cli(&["--addr", &addr, "rollback", "list", "--json"]).await;
    assert!(list_out.status.success());
    let listed: Vec<NamedSnapshotMeta> = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "pre-release");

    let insp_out = run_cli(&[
        "--addr",
        &addr,
        "rollback",
        "inspect",
        "pre-release",
        "--json",
    ])
    .await;
    assert!(insp_out.status.success());
    let inspected: NamedSnapshotMeta = serde_json::from_slice(&insp_out.stdout).unwrap();
    assert_eq!(inspected.sha256, saved.sha256);
    assert_eq!(inspected.crc32, saved.crc32);

    // 3. Mutate cluster state (broken v2 rollout).
    client.put(b"pods/web-1", b"v2-broken", true).await.unwrap();
    client.delete(b"pods/api-1", true).await.unwrap();
    client
        .put(b"pods/bad-canary", b"crash", true)
        .await
        .unwrap();

    // 4. Diff live state against snapshot via CLI.
    let diff_out = run_cli(&["--addr", &addr, "rollback", "diff", "pre-release", "--json"]).await;
    assert!(diff_out.status.success());
    let diff: RollbackDiff = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(diff.added, vec!["pods/bad-canary"]);
    assert_eq!(diff.modified, vec!["pods/web-1"]);
    assert_eq!(diff.deleted, vec!["pods/api-1"]);
    assert_eq!(diff.unchanged_count, 1);

    // 5. Dry-run apply leaves live state and revision untouched.
    let rev_before_dry = store.current_revision();
    let dry_out = run_cli(&[
        "--addr",
        &addr,
        "rollback",
        "apply",
        "pre-release",
        "--dry-run",
        "--json",
    ])
    .await;
    assert!(dry_out.status.success());
    let dry_res: RollbackApplyResult = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert!(dry_res.dry_run);
    assert_eq!(dry_res.restored_puts, 2);
    assert_eq!(dry_res.restored_deletes, 1);
    assert_eq!(store.current_revision(), rev_before_dry);

    // 6. Attach remote watch stream before atomic rollback.
    let watcher_client = Client::connect(&actual).await.unwrap();
    let mut watch = watcher_client.watch(b"pods/").await.unwrap();

    let apply_out = run_cli(&[
        "--addr",
        &addr,
        "rollback",
        "apply",
        "pre-release",
        "-y",
        "--json",
    ])
    .await;
    assert!(
        apply_out.status.success(),
        "apply failed: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_res: RollbackApplyResult = serde_json::from_slice(&apply_out.stdout).unwrap();
    assert!(!apply_res.dry_run);
    assert!(apply_res.revision_after > apply_res.revision_before);
    assert_eq!(apply_res.restored_puts, 2);
    assert_eq!(apply_res.restored_deletes, 1);
    let safety = apply_res
        .backup_snapshot
        .clone()
        .expect("automatic safety snapshot created");

    // Verify watch events arrived over the binary API with strictly monotonic revisions.
    let mut events = Vec::new();
    for _ in 0..3 {
        let ev = tokio::time::timeout(std::time::Duration::from_secs(5), watch.recv())
            .await
            .expect("watch timeout")
            .expect("watch event");
        events.push(ev);
    }
    for w in events.windows(2) {
        assert!(w[1].revision > w[0].revision);
    }
    assert!(
        events
            .iter()
            .any(|e| e.key == Bytes::from_static(b"pods/web-1") && e.kind == WatchEventKind::Put)
    );
    assert!(
        events
            .iter()
            .any(|e| e.key == Bytes::from_static(b"pods/api-1") && e.kind == WatchEventKind::Put)
    );
    assert!(events.iter().any(
        |e| e.key == Bytes::from_static(b"pods/bad-canary") && e.kind == WatchEventKind::Delete
    ));

    // Verify restored state via client.
    assert_eq!(
        client.get(b"pods/web-1").await.unwrap().unwrap().value,
        Bytes::from_static(b"v1")
    );
    assert_eq!(
        client.get(b"pods/api-1").await.unwrap().unwrap().value,
        Bytes::from_static(b"v1")
    );
    assert!(client.get(b"pods/bad-canary").await.unwrap().is_none());

    // 7. Rollback of a rollback using the `restore` alias and automatic safety snapshot.
    let undo_out = run_cli(&[
        "--addr",
        &addr,
        "rollback",
        "restore",
        &safety,
        "--no-backup",
        "-y",
        "--json",
    ])
    .await;
    assert!(undo_out.status.success());
    let undo_res: RollbackApplyResult = serde_json::from_slice(&undo_out.stdout).unwrap();
    assert!(undo_res.revision_after > apply_res.revision_after);
    assert_eq!(
        client.get(b"pods/web-1").await.unwrap().unwrap().value,
        Bytes::from_static(b"v2-broken")
    );

    // 8. Delete safety snapshot via CLI.
    let del_out = run_cli(&["--addr", &addr, "rollback", "delete", &safety]).await;
    assert!(del_out.status.success());

    let _ = tx.send(());
    let _ = srv.await;
}

#[tokio::test]
async fn live_server_namespace_scoped_rollback_and_corrupt_snapshot_rejection() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let server = Server::bind(
        &Endpoint::Tcp("127.0.0.1:0".parse().unwrap()),
        Arc::clone(&store),
    )
    .await
    .unwrap();
    let actual = server.local_endpoint().unwrap();
    let addr = match &actual {
        Endpoint::Tcp(a) => a.to_string(),
        Endpoint::Unix(p) => format!("unix://{}", p.display()),
    };

    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        server
            .serve(async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    let mut client = Client::connect(&actual).await.unwrap();
    client
        .put(b"k8s/v1/pods/payments/checkout-1", b"v1", true)
        .await
        .unwrap();
    client
        .put(b"k8s/apps/v1/deployments/payments/checkout", b"rep=2", true)
        .await
        .unwrap();
    client
        .put(b"k8s/v1/pods/analytics/worker-1", b"v1", true)
        .await
        .unwrap();

    // Save namespace-scoped snapshot.
    let save_out = run_cli(&[
        "--addr",
        &addr,
        "rollback",
        "save",
        "payments-v1",
        "--namespace",
        "payments",
        "--json",
    ])
    .await;
    assert!(save_out.status.success());
    let meta: NamedSnapshotMeta = serde_json::from_slice(&save_out.stdout).unwrap();
    assert_eq!(meta.namespace, "payments");
    assert_eq!(meta.key_count, 2);

    // Mutate both namespaces.
    client
        .put(b"k8s/v1/pods/payments/checkout-1", b"v2-bad", true)
        .await
        .unwrap();
    client
        .put(b"k8s/v1/pods/analytics/worker-1", b"v2-keep", true)
        .await
        .unwrap();

    // Apply payments-v1 rollback.
    let apply_out = run_cli(&[
        "--addr",
        &addr,
        "rollback",
        "apply",
        "payments-v1",
        "--no-backup",
        "-y",
    ])
    .await;
    assert!(apply_out.status.success());

    // Payments rolled back; analytics untouched.
    assert_eq!(
        client
            .get(b"k8s/v1/pods/payments/checkout-1")
            .await
            .unwrap()
            .unwrap()
            .value,
        Bytes::from_static(b"v1")
    );
    assert_eq!(
        client
            .get(b"k8s/v1/pods/analytics/worker-1")
            .await
            .unwrap()
            .unwrap()
            .value,
        Bytes::from_static(b"v2-keep")
    );

    // Corrupt the stored snapshot payload directly in the store and verify rejection.
    let mut snap_key = ROLLBACK_SNAPSHOT_PREFIX.to_vec();
    snap_key.extend_from_slice(b"payments-v1");
    let mut raw = store.get(&snap_key).unwrap().value.to_vec();
    raw[12] ^= 0x5A;
    store.put(Bytes::from(snap_key), Bytes::from(raw)).unwrap();

    let corrupt_inspect = run_cli(&["--addr", &addr, "rollback", "inspect", "payments-v1"]).await;
    assert!(!corrupt_inspect.status.success());
    let stderr = String::from_utf8_lossy(&corrupt_inspect.stderr);
    assert!(
        stderr.contains("corrupt snapshot") || stderr.contains("CRC32 mismatch"),
        "expected corrupt snapshot error, got: {stderr}"
    );

    let corrupt_apply = run_cli(&[
        "--addr",
        &addr,
        "rollback",
        "apply",
        "payments-v1",
        "--no-backup",
        "-y",
    ])
    .await;
    assert!(!corrupt_apply.status.success());

    let _ = tx.send(());
    let _ = srv.await;
}

#[tokio::test]
async fn local_data_dir_cli_snapshot_diff_apply_and_prometheus_metrics() {
    let dir = TempDir::new().unwrap();
    let dir_str = dir.path().to_str().unwrap();

    // Seed keys directly via Store.
    {
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let r1 = store
            .put(
                Bytes::from_static(b"cfg/feature"),
                Bytes::from_static(b"off"),
            )
            .unwrap();
        store.wait_durable_blocking(r1.revision).unwrap();
    }

    let save_out = run_cli(&[
        "--data-dir",
        dir_str,
        "rollback",
        "save",
        "local-snap",
        "--prefix",
        "cfg/",
        "--note",
        "offline test",
    ])
    .await;
    assert!(
        save_out.status.success(),
        "local save failed: {}",
        String::from_utf8_lossy(&save_out.stderr)
    );
    let save_stdout = String::from_utf8_lossy(&save_out.stdout);
    assert!(save_stdout.contains("SAVED snapshot=local-snap"));
    assert!(save_stdout.contains("sha256="));

    // Mutate key directly.
    {
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let r2 = store
            .put(
                Bytes::from_static(b"cfg/feature"),
                Bytes::from_static(b"on"),
            )
            .unwrap();
        store.wait_durable_blocking(r2.revision).unwrap();
    }

    let diff_out = run_cli(&["--data-dir", dir_str, "rollback", "diff", "local-snap"]).await;
    assert!(diff_out.status.success());
    let diff_stdout = String::from_utf8_lossy(&diff_out.stdout);
    assert!(diff_stdout.contains("modified=1"));

    let apply_out = run_cli(&[
        "--data-dir",
        dir_str,
        "rollback",
        "apply",
        "local-snap",
        "-y",
    ])
    .await;
    assert!(apply_out.status.success());
    let apply_stdout = String::from_utf8_lossy(&apply_out.stdout);
    assert!(apply_stdout.contains("APPLIED rollback snapshot=local-snap"));
    assert!(apply_stdout.contains("safety_backup=pre-rollback-"));

    // Verify restored value in Store.
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    assert_eq!(
        store.get(b"cfg/feature").unwrap().value,
        Bytes::from_static(b"off")
    );
    let prom = store.render_rollback_prometheus_metrics();
    assert!(prom.contains("tachyk_rollback_snapshots_stored 2"));
}
