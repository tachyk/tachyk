//! End-to-end HTTP integration tests for the built-in Node Problem Detector
//! and Automatic Node Remediation / Replacement controller.

use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tachyk_agent::node_problem_detector::{
    DiskUsageSample, MockProblemProbeSource, NodeProblemDetector, NodeProblemDetectorConfig,
};
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_on_listener_with_config};
use tachyk_compat::node_remediation::{
    MaxUnavailable, NodeRemediationConfig, RemediationProviderKind,
};
use tachyk_store::{Store, StoreConfig};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[tokio::test]
async fn http_npd_conditions_events_remediation_pipeline_and_prometheus_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let shim_cfg = HttpShimConfig {
        node_remediation: NodeRemediationConfig {
            enabled: false, // trigger deterministically via API
            reconcile_interval: Duration::from_secs(60),
            max_unavailable: MaxUnavailable::Count(1),
            cooldown: Duration::ZERO,
            heartbeat_timeout: Duration::from_secs(60),
            drain_grace_period_secs: 5,
            provider: RemediationProviderKind::Scaleway,
            webhook_url: Some("http://127.0.0.1:1/unused-dry-run".to_string()),
            dry_run: false,
            auto_uncordon_on_recovery: true,
            ..NodeRemediationConfig::default()
        },
        auth: None,
        ..HttpShimConfig::default()
    };

    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let srv_store = Arc::clone(&store);
    let srv = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, srv_store, shim_cfg, async move {
            let _ = stop_rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();

    // Wait for /healthz
    for _ in 0..40 {
        if client
            .get(format!("{base_url}/healthz"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Create two worker nodes via K8s API
    for name in ["node-a", "node-b"] {
        let node = json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": name },
            "spec": { "unschedulable": false },
            "status": {
                "conditions": [{
                    "type": "Ready",
                    "status": "True",
                    "reason": "KubeletReady"
                }]
            }
        });
        let resp = client
            .post(format!("{base_url}/api/v1/nodes"))
            .json(&node)
            .send()
            .await
            .unwrap();
        assert!(
            resp.status().is_success(),
            "create node failed: {}",
            resp.status()
        );
    }

    // 2. Seed a pod on node-a
    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "api-0",
            "namespace": "default",
            "labels": { "app": "api" }
        },
        "spec": {
            "nodeName": "node-a",
            "containers": [{ "name": "c", "image": "busybox" }]
        },
        "status": { "phase": "Running" }
    });
    let resp = client
        .post(format!("{base_url}/api/v1/namespaces/default/pods"))
        .json(&pod)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    // 3. Run NodeProblemDetector with DiskPressure + ContainerRuntimeUnhealthy and POST report
    let mut det = NodeProblemDetector::new("node-a", NodeProblemDetectorConfig::default());
    let mut src = MockProblemProbeSource::healthy();
    src.disk_usage.insert(
        std::path::PathBuf::from("/"),
        DiskUsageSample {
            total_bytes: 1000,
            available_bytes: 50, // 95% used -> DiskPressure
        },
    );
    src.runtime_health = Err("containerd socket timeout".to_string());
    let report = det.evaluate_at(&src, 10_000);
    assert!(!report.healthy);

    let post_rep = client
        .post(format!("{base_url}/tachyk/v1/node-health/node-a"))
        .json(&report)
        .send()
        .await
        .unwrap();
    assert_eq!(post_rep.status().as_u16(), 200);

    // Verify GET /tachyk/v1/node-health/node-a
    let health_resp: Value = client
        .get(format!("{base_url}/tachyk/v1/node-health/node-a"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        health_resp.get("healthy").and_then(Value::as_bool),
        Some(false)
    );

    // Verify K8s Node has DiskPressure=True & ContainerRuntimeUnhealthy=True & Ready=False
    let k8s_node: Value = client
        .get(format!("{base_url}/api/v1/nodes/node-a"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conds = k8s_node
        .pointer("/status/conditions")
        .unwrap()
        .as_array()
        .unwrap();
    assert!(conds.iter().any(|c| {
        c.get("type").and_then(Value::as_str) == Some("DiskPressure")
            && c.get("status").and_then(Value::as_str) == Some("True")
    }));
    assert!(conds.iter().any(|c| {
        c.get("type").and_then(Value::as_str) == Some("ContainerRuntimeUnhealthy")
            && c.get("status").and_then(Value::as_str) == Some("True")
    }));
    assert!(conds.iter().any(|c| {
        c.get("type").and_then(Value::as_str) == Some("Ready")
            && c.get("status").and_then(Value::as_str) == Some("False")
    }));

    // Verify K8s Events exist for node-a
    let events: Value = client
        .get(format!("{base_url}/api/v1/namespaces/default/events"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let items = events.get("items").unwrap().as_array().unwrap();
    assert!(
        items.iter().any(|e| {
            e.pointer("/involvedObject/kind").and_then(Value::as_str) == Some("Node")
                && e.pointer("/involvedObject/name").and_then(Value::as_str) == Some("node-a")
                && e.get("type").and_then(Value::as_str) == Some("Warning")
        }),
        "expected Warning Node Event"
    );

    // 4. Dry-run remediation via HTTP API -> must not cordon node-a
    let dry_res: Value = client
        .post(format!("{base_url}/tachyk/v1/remediation/trigger"))
        .json(&json!({ "node": "node-a", "dryRun": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dry_res.get("dryRun").and_then(Value::as_bool), Some(true));
    assert_eq!(
        dry_res
            .pointer("/outcomes/0/current_stage")
            .and_then(Value::as_str),
        Some("healthy")
    );

    // 5. Real remediation: Stage 1 (Cordon) -> Stage 2 (Drain) -> Stage 3 (Self-Heal)
    for expected_stage in ["cordoned", "drained", "self-healing"] {
        let res: Value = client
            .post(format!("{base_url}/tachyk/v1/remediation/trigger"))
            .json(&json!({ "node": "node-a", "dryRun": false }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            res.pointer("/outcomes/0/current_stage")
                .and_then(Value::as_str),
            Some(expected_stage),
            "unexpected stage response: {res}"
        );
    }

    // Verify remediation status endpoint reports node-a at self-heal + audit trail
    let status: Value = client
        .get(format!("{base_url}/tachyk/v1/remediation/status"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        status.pointer("/nodes/0/stage").and_then(Value::as_str),
        Some("self-healing")
    );
    assert!(
        status
            .get("audit")
            .and_then(Value::as_array)
            .is_some_and(|a| a.len() >= 3)
    );

    // 6. Verify Prometheus /metrics exposes all three required node problem/remediation metrics
    let metrics_text = client
        .get(format!("{base_url}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        metrics_text.contains("tachyk_node_problems_total"),
        "missing tachyk_node_problems_total in /metrics"
    );
    assert!(
        metrics_text.contains("tachyk_node_remediations_total"),
        "missing tachyk_node_remediations_total in /metrics"
    );
    assert!(
        metrics_text.contains("tachyk_node_remediation_blocked_total"),
        "missing tachyk_node_remediation_blocked_total in /metrics"
    );

    // 7. Recovery clears conditions and uncordons node-a
    let healed_src = MockProblemProbeSource::healthy();
    let healed_report = det.evaluate_at(&healed_src, 20_000);
    assert!(healed_report.healthy);
    let _ = client
        .post(format!("{base_url}/tachyk/v1/node-health/node-a"))
        .json(&healed_report)
        .send()
        .await
        .unwrap();
    let rec_res: Value = client
        .post(format!("{base_url}/tachyk/v1/remediation/trigger"))
        .json(&json!({ "node": "node-a", "dryRun": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        rec_res
            .pointer("/outcomes/0/current_stage")
            .and_then(Value::as_str),
        Some("healthy")
    );

    let _ = stop_tx.send(());
    let _ = srv.await;
}
