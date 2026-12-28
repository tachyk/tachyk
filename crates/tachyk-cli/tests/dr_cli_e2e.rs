use bytes::Bytes;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tachyk_api::{Endpoint, Server};
use tachyk_store::{Store, StoreConfig};
use tempfile::tempdir;
use tokio::net::TcpListener;

fn tachyk_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tachyk")
}

#[tokio::test]
async fn dr_cli_two_live_clusters_direct_and_stream_e2e() {
    let dir_primary = tempdir().expect("primary dir");
    let dir_standby = tempdir().expect("standby dir");
    let dir_stream = tempdir().expect("stream dir");

    // 1. Initialize Primary and Standby via CLI.
    let out = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            dir_primary.path().to_str().unwrap(),
            "dr",
            "init",
            "--role",
            "primary",
            "--cluster-id",
            "cluster-eu-west",
            "--federation-id",
            "prod-dr",
            "--format",
            "json",
        ])
        .output()
        .expect("run dr init primary");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let init_p: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(init_p["role"], "primary");
    assert_eq!(init_p["epoch"], 1);

    let out = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            dir_standby.path().to_str().unwrap(),
            "dr",
            "init",
            "--role",
            "standby",
            "--cluster-id",
            "cluster-eu-central",
            "--federation-id",
            "prod-dr",
            "--format",
            "json",
        ])
        .output()
        .expect("run dr init standby");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Start a live tachyk_api::Server for the Primary cluster and write workload state.
    let primary_store =
        Arc::new(Store::open(dir_primary.path(), StoreConfig::default()).expect("open p"));
    primary_store
        .put(
            Bytes::from_static(b"/registry/pods/default/web-0"),
            Bytes::from_static(b"running"),
        )
        .expect("put");
    primary_store.flush().expect("flush");

    let probe_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let primary_addr = probe_listener.local_addr().expect("addr");
    drop(probe_listener);

    let ep = Endpoint::Tcp(primary_addr);
    let server = Server::bind(&ep, Arc::clone(&primary_store))
        .await
        .expect("bind server");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server_task = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 3. Standby replicates DIRECTLY from the live Primary API server via CLI.
    let primary_addr_str = primary_addr.to_string();
    let standby_path = dir_standby.path().to_str().unwrap().to_string();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(tachyk_bin())
            .args([
                "--data-dir",
                &standby_path,
                "dr",
                "replicate",
                "--source",
                &primary_addr_str,
                "--once",
                "--format",
                "json",
            ])
            .output()
            .expect("run direct replicate")
    })
    .await
    .expect("join");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rep_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(rep_json["epoch"], 1);
    assert_eq!(rep_json["applied_puts"], 1);

    // 4. Standby checks `tachyk dr status --peer <primary_addr> --format json`.
    let primary_addr_str2 = primary_addr.to_string();
    let standby_path2 = dir_standby.path().to_str().unwrap().to_string();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(tachyk_bin())
            .args([
                "--data-dir",
                &standby_path2,
                "dr",
                "status",
                "--peer",
                &primary_addr_str2,
                "--format",
                "json",
            ])
            .output()
            .expect("run status")
    })
    .await
    .expect("join");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(status_json["role"], "standby");
    assert_eq!(status_json["primary_reachable"], true);
    assert_eq!(status_json["revision_lag"], 0);
    assert_eq!(status_json["healthy"], true);

    // 5. Stop primary server (simulate primary outage), then run dry-run and real failover.
    let _ = shutdown_tx.send(());
    let _ = server_task.await;
    drop(primary_store);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let out = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            dir_standby.path().to_str().unwrap(),
            "dr",
            "failover",
            "--peer",
            dir_stream.path().to_str().unwrap(),
            "--dry-run",
            "--format",
            "json",
        ])
        .output()
        .expect("run dry-run failover");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(dry_json["applied"], false);
    assert_eq!(dry_json["new_epoch"], 2);

    let out = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            dir_standby.path().to_str().unwrap(),
            "dr",
            "failover",
            "--peer",
            dir_stream.path().to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run real failover");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let fo_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(fo_json["applied"], true);
    assert_eq!(fo_json["new_role"], "primary");
    assert_eq!(fo_json["new_epoch"], 2);

    // 6. Promoted standby publishes its state to the shared stream, then old primary runs failback.
    let out = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            dir_standby.path().to_str().unwrap(),
            "dr",
            "replicate",
            "--target",
            dir_stream.path().to_str().unwrap(),
            "--full-snapshot",
            "--once",
            "--format",
            "json",
        ])
        .output()
        .expect("publish from promoted standby");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new(tachyk_bin())
        .args([
            "--data-dir",
            dir_primary.path().to_str().unwrap(),
            "dr",
            "failback",
            "--primary",
            dir_stream.path().to_str().unwrap(),
            "--switchback",
            "--format",
            "json",
        ])
        .output()
        .expect("run failback");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let fb_json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(fb_json["applied"], true);
    assert_eq!(fb_json["final_role"], "primary");
    assert_eq!(fb_json["final_epoch"], 3);
}
