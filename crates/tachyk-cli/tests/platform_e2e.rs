use std::fs;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::tempdir;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn platform_rendered_manifests_apply_to_live_tachyk_api() {
    let bin = env!("CARGO_BIN_EXE_tachyk");
    let dir = tempdir().unwrap();
    let cfg = dir.path().join("tachyk-platform.yaml");
    let out = dir.path().join("gitops");
    let data = dir.path().join("data");

    // 1. Init, validate, render, and drift-check via the compiled CLI binary.
    assert!(
        Command::new(bin)
            .args([
                "platform",
                "init",
                "--output",
                cfg.to_str().unwrap(),
                "--name",
                "live-e2e",
                "--engine",
                "argocd",
                "--cluster",
                "production",
                "--with-cell",
                "staging",
                "--with-backups",
                "--package-version",
                "1.1.0",
                "--repo-url",
                "https://github.com/acme/live-e2e.git",
            ])
            .status()
            .unwrap()
            .success()
    );

    assert!(
        Command::new(bin)
            .args(["platform", "validate", "--config", cfg.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );

    assert!(
        Command::new(bin)
            .args([
                "platform",
                "render",
                "--config",
                cfg.to_str().unwrap(),
                "--output",
                out.to_str().unwrap(),
                "--ci",
                "all",
            ])
            .status()
            .unwrap()
            .success()
    );

    assert!(
        Command::new(bin)
            .args([
                "platform",
                "render",
                "--config",
                cfg.to_str().unwrap(),
                "--output",
                out.to_str().unwrap(),
                "--ci",
                "all",
                "--check",
            ])
            .status()
            .unwrap()
            .success()
    );

    // 2. Start a live tachyk Kubernetes HTTP API server and apply the rendered manifests.
    let api_port = free_port();
    let k8s_port = free_port();
    let mut child = Command::new(bin)
        .args([
            "--data-dir",
            data.to_str().unwrap(),
            "serve",
            "--listen",
            &format!("127.0.0.1:{api_port}"),
            "--k8s-http",
            &format!("127.0.0.1:{k8s_port}"),
            // Isolated loopback test server without TLS or authentication.
            "--insecure-cleartext-http",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let client = reqwest::Client::new();
    let base = format!("http://127.0.0.1:{k8s_port}");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(resp) = client.get(format!("{base}/healthz")).send().await
            && resp.status().is_success()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "tachyk serve did not become ready"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let post_yaml = |path: String, file: std::path::PathBuf| {
        let client = client.clone();
        let base = base.clone();
        async move {
            let raw = fs::read_to_string(&file).unwrap();
            let val: serde_json::Value = serde_saphyr::from_str(&raw)
                .unwrap_or_else(|e| panic!("invalid YAML in {}: {e}", file.display()));
            let resp = client
                .post(format!("{base}{path}"))
                .json(&val)
                .send()
                .await
                .unwrap();
            let status = resp.status();
            let body = resp.text().await.unwrap();
            assert!(
                status.is_success(),
                "POST {path} ({}) failed with {status}: {body}",
                file.display()
            );
        }
    };

    let manifests = out.join("targets/production/manifests");
    post_yaml(
        "/api/v1/namespaces".into(),
        manifests.join("dashboards/namespace.yaml"),
    )
    .await;
    post_yaml(
        "/api/v1/namespaces".into(),
        manifests.join("gateway/namespace.yaml"),
    )
    .await;

    let mut dash_files: Vec<_> = fs::read_dir(manifests.join("dashboards"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("dashboard-"))
        })
        .collect();
    dash_files.sort();
    assert_eq!(dash_files.len(), 5);
    for f in dash_files {
        post_yaml("/api/v1/namespaces/monitoring/configmaps".into(), f).await;
    }

    post_yaml(
        "/apis/gateway.networking.k8s.io/v1/gatewayclasses".into(),
        manifests.join("gateway/gatewayclass.yaml"),
    )
    .await;
    post_yaml(
        "/apis/gateway.networking.k8s.io/v1/namespaces/tachyk-system/gateways".into(),
        manifests.join("gateway/gateway.yaml"),
    )
    .await;
    post_yaml(
        "/apis/gateway.networking.k8s.io/v1/namespaces/monitoring/httproutes".into(),
        manifests.join("gateway/httproute-grafana.yaml"),
    )
    .await;
    post_yaml(
        "/apis/gateway.networking.k8s.io/v1/namespaces/kube-system/httproutes".into(),
        manifests.join("gateway/httproute-tachyk-ui.yaml"),
    )
    .await;

    // 3. Read back and assert every persisted object.
    let cms: serde_json::Value = client
        .get(format!("{base}/api/v1/namespaces/monitoring/configmaps"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let dash_cms = cms["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|cm| cm["metadata"]["labels"]["grafana_dashboard"] == "1")
        .count();
    assert_eq!(dash_cms, 5);

    let gwcs: serde_json::Value = client
        .get(format!(
            "{base}/apis/gateway.networking.k8s.io/v1/gatewayclasses"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gwcs["items"].as_array().unwrap().len(), 1);

    let gws: serde_json::Value = client
        .get(format!(
            "{base}/apis/gateway.networking.k8s.io/v1/namespaces/tachyk-system/gateways"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(gws["items"].as_array().unwrap().len(), 1);

    let hrs_mon: serde_json::Value = client
        .get(format!(
            "{base}/apis/gateway.networking.k8s.io/v1/namespaces/monitoring/httproutes"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hrs_ks: serde_json::Value = client
        .get(format!(
            "{base}/apis/gateway.networking.k8s.io/v1/namespaces/kube-system/httproutes"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hrs_mon["items"].as_array().unwrap().len(), 1);
    assert_eq!(hrs_ks["items"].as_array().unwrap().len(), 1);

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn platform_catalog_latest_prints_plain_version() {
    let bin = env!("CARGO_BIN_EXE_tachyk");
    let out = Command::new(bin)
        .args(["platform", "catalog", "--latest"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text, "1.1.0\n");

    let json = Command::new(bin)
        .args(["platform", "catalog", "--json"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(v["latest"].as_str().unwrap(), text.trim());

    let bad = Command::new(bin)
        .args(["platform", "catalog", "--latest", "--json"])
        .output()
        .unwrap();
    assert!(!bad.status.success());
}
