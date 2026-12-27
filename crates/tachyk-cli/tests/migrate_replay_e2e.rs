//! End-to-end integration tests for `tachyk replay` and `tachyk migrate`
//! against real WAL segments, PITR archives, and live `tachyk serve` daemons.

use bytes::Bytes;
use std::fs::{self, File};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tachyk_api::{Client, Endpoint};
use tachyk_scheduler::{Node, Pod, PodPhase, TaintEffect, node_key, pod_key};
use tachyk_wal::format::decode_snapshot;
use tempfile::TempDir;

struct ServerGuard {
    child: Child,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn spawn_serve(data_dir: &Path, sock_path: &Path, scheduler: bool) -> (ServerGuard, String) {
    let bin = env!("CARGO_BIN_EXE_tachyk");
    let listen = format!("unix://{}", sock_path.display());
    let mut cmd = Command::new(bin);
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("serve")
        .arg("--listen")
        .arg(&listen)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if scheduler {
        cmd.arg("--scheduler");
    }
    let child = cmd.spawn().expect("spawn tachyk serve");
    let guard = ServerGuard { child };

    let ep = Endpoint::parse(&listen).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(mut client) = Client::connect(&ep).await
            && client.ping().await.is_ok()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for tachyk serve at {listen}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    (guard, listen)
}

#[test]
fn cli_replay_real_wal_and_pitr_archive_read_only() {
    let data_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();
    let export_dir = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_tachyk");

    let run = |args: &[&str]| {
        Command::new(bin)
            .arg("--data-dir")
            .arg(data_dir.path())
            .args(args)
            .output()
            .expect("run tachyk")
    };

    assert!(run(&["put", "pods/default/web-1", "v1"]).status.success());
    assert!(run(&["put", "pods/prod/api-1", "v1"]).status.success());
    assert!(run(&["put", "nodes/node-1", "ready"]).status.success());
    assert!(run(&["put", "pods/default/web-1", "v2"]).status.success());
    assert!(run(&["delete", "pods/prod/api-1"]).status.success());

    // Capture wal.log bytes before replay to prove zero mutation.
    let wal_path = data_dir.path().join("wal.log");
    let wal_bytes_before = fs::read(&wal_path).unwrap();

    // 1. Replay with revision bounds, prefix filter, JSON output, and snapshot export.
    let export_snap = export_dir.path().join("incident-rev4.snap");
    let out = Command::new(bin)
        .args([
            "replay",
            "--wal-dir",
            data_dir.path().to_str().unwrap(),
            "--from-rev",
            "1",
            "--to-rev",
            "4",
            "--filter-prefix",
            "pods/",
            "--format",
            "json",
            "--export-snapshot",
            export_snap.to_str().unwrap(),
        ])
        .output()
        .expect("run tachyk replay");
    assert!(
        out.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json");
    assert_eq!(report["source_kind"], "data-dir");
    assert_eq!(report["matched_events"], 3);
    assert_eq!(report["put_events"], 3);
    assert_eq!(report["delete_events"], 0);
    assert_eq!(report["reconstructed_revision"], 4);
    assert_eq!(report["reconstructed_live_keys"], 2);
    assert!(report["exported_snapshot_crc32"].as_u64().is_some());

    // Verify source wal.log is completely unchanged.
    assert_eq!(fs::read(&wal_path).unwrap(), wal_bytes_before);

    // Verify exported binary snapshot decodes cleanly.
    let snap = decode_snapshot(File::open(&export_snap).unwrap()).unwrap();
    assert_eq!(snap.snapshot_rev, 4);
    assert_eq!(snap.entries.len(), 2);
    let web = snap
        .entries
        .iter()
        .find(|e| e.key.as_ref() == b"pods/default/web-1")
        .expect("web-1 in snapshot");
    assert_eq!(web.value.as_ref(), b"v2");

    // 2. Table format output check.
    let table_out = Command::new(bin)
        .args([
            "replay",
            "--wal-dir",
            data_dir.path().to_str().unwrap(),
            "--format",
            "table",
        ])
        .output()
        .expect("run tachyk replay table");
    assert!(table_out.status.success());
    let table_str = String::from_utf8_lossy(&table_out.stdout);
    assert!(table_str.contains("WAL Replay (data-dir)"));
    assert!(table_str.contains("pods/default/web-1"));
    assert!(table_str.contains("DELETE"));

    // 3. Archive via `tachyk backup` and replay the PITR archive with time bounds.
    let backup_uri = format!("file://{}", backup_dir.path().display());
    assert!(run(&["backup", "--dest", &backup_uri]).status.success());

    let pitr_out = Command::new(bin)
        .args([
            "replay",
            "--wal-dir",
            backup_dir.path().to_str().unwrap(),
            "--from-time",
            "2020-01-01T00:00:00Z",
            "--to-time",
            "2099-01-01T00:00:00Z",
            "--format",
            "json",
        ])
        .output()
        .expect("run tachyk replay on pitr archive");
    assert!(
        pitr_out.status.success(),
        "pitr replay failed: {}",
        String::from_utf8_lossy(&pitr_out.stderr)
    );
    let pitr_report: serde_json::Value = serde_json::from_slice(&pitr_out.stdout).unwrap();
    assert_eq!(pitr_report["source_kind"], "pitr-archive");
    assert_eq!(pitr_report["matched_events"], 5);
    assert_eq!(pitr_report["reconstructed_live_keys"], 2);
}

#[tokio::test]
async fn cli_migrate_node_live_scheduler_reschedule_and_rollback() {
    let data_dir = TempDir::new().unwrap();
    let sock_path = data_dir.path().join("cluster.sock");
    let (_guard, addr) = spawn_serve(data_dir.path(), &sock_path, true).await;
    let bin = env!("CARGO_BIN_EXE_tachyk");

    // Seed two nodes and two pods bound to node-a via binary API.
    let ep = Endpoint::parse(&addr).unwrap();
    let mut client = Client::connect(&ep).await.unwrap();
    for name in ["node-a", "node-b"] {
        let node = Node {
            name: name.to_string(),
            cpu_capacity_millis: 4000,
            mem_capacity_mib: 4096,
            cpu_allocatable_millis: 4000,
            mem_allocatable_mib: 4096,
            ready: true,
            ..Default::default()
        };
        client
            .put(node_key(name).as_bytes(), &node.encode(), true)
            .await
            .unwrap();
    }
    for pod_name in ["web-1", "web-2"] {
        let pod = Pod {
            namespace: "default".to_string(),
            name: pod_name.to_string(),
            cpu_millis: 500,
            mem_mib: 256,
            phase: PodPhase::Running,
            node_name: Some("node-a".to_string()),
            ..Default::default()
        };
        client
            .put(pod_key("default", pod_name).as_bytes(), &pod.encode(), true)
            .await
            .unwrap();
    }

    // 1. Dry-run should plan both pods without cordoning node-a.
    let dry_out = Command::new(bin)
        .args([
            "--addr",
            &addr,
            "migrate",
            "node",
            "--from",
            "node-a",
            "--dry-run",
            "--format",
            "json",
        ])
        .output()
        .expect("run migrate node dry-run");
    assert!(
        dry_out.status.success(),
        "{}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["migrated_pods"], 2);
    assert_eq!(dry_json["cordoned"], false);

    // 2. Rollback on readiness timeout (--require-running when no agent is running).
    let fail_out = Command::new(bin)
        .args([
            "--addr",
            &addr,
            "migrate",
            "node",
            "--from",
            "node-a",
            "--to",
            "node-b",
            "--require-running",
            "--timeout-secs",
            "1",
        ])
        .output()
        .expect("run migrate node failing readiness");
    assert!(!fail_out.status.success());
    let stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(
        stderr.contains("rollback restored 2 pod(s) and uncordoned node 'node-a'"),
        "unexpected stderr: {stderr}"
    );

    // Confirm pods are still on node-a and node-a is uncordoned.
    let node_a = Node::decode(
        &client
            .get(node_key("node-a").as_bytes())
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    assert!(!node_a.taints.iter().any(
        |t| t.key == "node.kubernetes.io/unschedulable" && t.effect == TaintEffect::NoSchedule
    ));
    let web1 = Pod::decode(
        &client
            .get(pod_key("default", "web-1").as_bytes())
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    assert_eq!(web1.node_name.as_deref(), Some("node-a"));

    // 3. Live migration without --to: cordons node-a, marks pods Pending, and live scheduler places them on node-b!
    let live_out = Command::new(bin)
        .args([
            "--addr",
            &addr,
            "migrate",
            "node",
            "--from",
            "node-a",
            "--timeout-secs",
            "10",
            "--format",
            "json",
        ])
        .output()
        .expect("run live migrate node");
    assert!(
        live_out.status.success(),
        "live migrate node failed: {}",
        String::from_utf8_lossy(&live_out.stderr)
    );
    let live_json: serde_json::Value = serde_json::from_slice(&live_out.stdout).unwrap();
    assert_eq!(live_json["dry_run"], false);
    assert_eq!(live_json["cordoned"], true);
    assert_eq!(live_json["migrated_pods"], 2);
    for item in live_json["pods"].as_array().unwrap() {
        assert_eq!(item["to_node"], "node-b");
    }

    // Verify node-a is now cordoned and both pods are bound to node-b.
    let node_a_after = Node::decode(
        &client
            .get(node_key("node-a").as_bytes())
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    assert!(node_a_after.taints.iter().any(
        |t| t.key == "node.kubernetes.io/unschedulable" && t.effect == TaintEffect::NoSchedule
    ));
    for pod_name in ["web-1", "web-2"] {
        let p = Pod::decode(
            &client
                .get(pod_key("default", pod_name).as_bytes())
                .await
                .unwrap()
                .unwrap()
                .value,
        )
        .unwrap();
        assert_eq!(p.node_name.as_deref(), Some("node-b"));
        assert_eq!(p.phase, PodPhase::Scheduled);
    }
}

#[tokio::test]
async fn cli_migrate_cluster_live_daemons_checksum_and_atomic_cutover() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let bundle_dir = TempDir::new().unwrap();

    let sock_a = dir_a.path().join("cluster-a.sock");
    let sock_b = dir_b.path().join("cluster-b.sock");
    let (_guard_a, addr_a) = spawn_serve(dir_a.path(), &sock_a, false).await;
    let (_guard_b, addr_b) = spawn_serve(dir_b.path(), &sock_b, false).await;

    let mut client_a = Client::connect(&Endpoint::parse(&addr_a).unwrap())
        .await
        .unwrap();
    let mut client_b = Client::connect(&Endpoint::parse(&addr_b).unwrap())
        .await
        .unwrap();

    client_a
        .put(b"pods/prod/api-1", b"api-payload-1", true)
        .await
        .unwrap();
    client_a
        .put(b"configmaps/prod/app", b"mode=prod", true)
        .await
        .unwrap();
    client_a
        .put(b"pods/staging/web-1", b"staging-only", true)
        .await
        .unwrap();

    let bin = env!("CARGO_BIN_EXE_tachyk");

    // 1. Dry-run against live clusters leaves cluster B empty.
    let dry_out = Command::new(bin)
        .args([
            "migrate",
            "cluster",
            "--from",
            &addr_a,
            "--to",
            &addr_b,
            "--namespace",
            "prod",
            "--dry-run",
            "--format",
            "json",
        ])
        .output()
        .expect("run migrate cluster dry-run");
    assert!(
        dry_out.status.success(),
        "{}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["total_keys"], 2);
    assert_eq!(dry_json["new_keys"], 2);
    assert!(client_b.get(b"pods/prod/api-1").await.unwrap().is_none());

    // 2. Live atomic cutover with checksum verification, source drain, and bundle export.
    let bundle_path = bundle_dir.path().join("prod-cutover.json");
    let live_out = Command::new(bin)
        .args([
            "migrate",
            "cluster",
            "--from",
            &addr_a,
            "--to",
            &addr_b,
            "--namespace",
            "prod",
            "--atomic-cutover",
            "--cutover-drain-source",
            "--export-bundle",
            bundle_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run live migrate cluster");
    assert!(
        live_out.status.success(),
        "live migrate cluster failed: {}",
        String::from_utf8_lossy(&live_out.stderr)
    );
    let live_json: serde_json::Value = serde_json::from_slice(&live_out.stdout).unwrap();
    assert_eq!(live_json["dry_run"], false);
    assert_eq!(live_json["atomic_cutover"], true);
    assert_eq!(live_json["total_keys"], 2);
    assert_eq!(live_json["checksums_verified"], 2);
    assert_eq!(live_json["source_keys_drained"], 2);
    let marker_key = live_json["cutover_marker_key"]
        .as_str()
        .expect("cutover marker");

    // Verify destination cluster B state + cutover marker.
    assert_eq!(
        client_b
            .get(b"pods/prod/api-1")
            .await
            .unwrap()
            .unwrap()
            .value,
        Bytes::from_static(b"api-payload-1")
    );
    assert_eq!(
        client_b
            .get(b"configmaps/prod/app")
            .await
            .unwrap()
            .unwrap()
            .value,
        Bytes::from_static(b"mode=prod")
    );
    assert!(client_b.get(b"pods/staging/web-1").await.unwrap().is_none());
    assert!(client_b.get(marker_key.as_bytes()).await.unwrap().is_some());

    // Verify source cluster A drained prod keys but preserved staging.
    assert!(client_a.get(b"pods/prod/api-1").await.unwrap().is_none());
    assert_eq!(
        client_a
            .get(b"pods/staging/web-1")
            .await
            .unwrap()
            .unwrap()
            .value,
        Bytes::from_static(b"staging-only")
    );

    // Verify exported audit bundle JSON.
    let bundle_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&bundle_path).unwrap()).unwrap();
    assert_eq!(
        bundle_json["aggregate_sha256"],
        live_json["aggregate_sha256"]
    );
    assert_eq!(bundle_json["keys"].as_array().unwrap().len(), 2);
}
