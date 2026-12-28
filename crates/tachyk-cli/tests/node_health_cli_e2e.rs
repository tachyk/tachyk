//! CLI end-to-end tests for tachyk node health, node remediate, and node remediation status.

use serde_json::{Value, json};
use std::process::Command;
use tachyk_agent::node_problem_detector::{
    MockProblemProbeSource, NodeProblemDetector, NodeProblemDetectorConfig,
};
use tachyk_compat::node_remediation::ingest_node_problem_report;
use tachyk_store::{Store, StoreConfig};

#[test]
fn cli_node_health_remediate_dry_run_and_status() {
    let dir = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_tachyk");

    // Seed an unhealthy node + NPD report directly in the data dir
    {
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": "worker-cli-1" },
            "spec": { "unschedulable": false },
            "status": {
                "conditions": [{
                    "type": "Ready",
                    "status": "True",
                    "reason": "KubeletReady"
                }]
            }
        });
        store
            .put(
                "k8s/v1/nodes/_cluster/worker-cli-1",
                serde_json::to_vec(&node).unwrap(),
            )
            .unwrap();

        let mut det =
            NodeProblemDetector::new("worker-cli-1", NodeProblemDetectorConfig::default());
        let mut src = MockProblemProbeSource::healthy();
        src.proc_mounts = Some("/dev/vda1 / ext4 ro,relatime 0 0\n".to_string());
        let report = det.evaluate_at(&src, 1_000);
        let r = ingest_node_problem_report(&store, &report, "2026-12-28T02:00:00Z");
        assert!(r.is_ok());
        // Flush WAL before reopening from child process
        let rev = store
            .put("tachyk/test/flush", b"1".to_vec())
            .unwrap()
            .revision;
        store.wait_durable_blocking(rev).unwrap();
    }

    // 1. tachyk node health --json
    let health_out = Command::new(bin)
        .args([
            "--data-dir",
            dir.path().to_str().unwrap(),
            "node",
            "health",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        health_out.status.success(),
        "node health failed: {}",
        String::from_utf8_lossy(&health_out.stderr)
    );
    let reports: Value = serde_json::from_slice(&health_out.stdout).unwrap();
    assert_eq!(reports.as_array().unwrap().len(), 1);
    assert_eq!(reports[0]["node_name"], "worker-cli-1");
    assert_eq!(reports[0]["healthy"], false);

    // 2. tachyk node remediate worker-cli-1 --dry-run --json
    let dry_out = Command::new(bin)
        .args([
            "--data-dir",
            dir.path().to_str().unwrap(),
            "node",
            "remediate",
            "worker-cli-1",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        dry_out.status.success(),
        "node remediate --dry-run failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_val: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_val[0]["dry_run"], true);
    assert_eq!(dry_val[0]["current_stage"], "healthy");

    // 3. tachyk node remediate worker-cli-1 --max-stage cordon --json
    let cordon_out = Command::new(bin)
        .args([
            "--data-dir",
            dir.path().to_str().unwrap(),
            "node",
            "remediate",
            "worker-cli-1",
            "--max-stage",
            "cordon",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cordon_out.status.success(),
        "node remediate cordon failed: {}",
        String::from_utf8_lossy(&cordon_out.stderr)
    );
    let cordon_val: Value = serde_json::from_slice(&cordon_out.stdout).unwrap();
    assert_eq!(cordon_val[0]["current_stage"], "cordoned");

    // 4. tachyk node remediation status --json
    let status_out = Command::new(bin)
        .args([
            "--data-dir",
            dir.path().to_str().unwrap(),
            "node",
            "remediation",
            "status",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        status_out.status.success(),
        "node remediation status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_val: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_val["nodes"][0]["node_name"], "worker-cli-1");
    assert_eq!(status_val["nodes"][0]["stage"], "cordoned");
}
