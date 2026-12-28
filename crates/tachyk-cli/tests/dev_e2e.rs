use base64::Engine as _;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn tachyk_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tachyk")
}

fn build_client_from_kubeconfig(kubeconfig_yaml: &str) -> (reqwest::Client, String) {
    let doc: Value = serde_saphyr::from_str(kubeconfig_yaml).expect("parse kubeconfig YAML");
    let cluster = &doc["clusters"][0]["cluster"];
    let server = cluster["server"]
        .as_str()
        .expect("kubeconfig server")
        .to_string();
    let ca_b64 = cluster["certificate-authority-data"]
        .as_str()
        .expect("kubeconfig ca data");
    let ca_pem = base64::engine::general_purpose::STANDARD
        .decode(ca_b64)
        .expect("decode ca base64");
    let cert = reqwest::Certificate::from_pem(&ca_pem).expect("parse ca pem");
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(cert)
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build reqwest client");
    (client, server)
}

fn run_dev(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new(tachyk_bin())
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("xdg-data"))
        .env_remove("TACHYK_DATA_DIR")
        .arg("dev")
        .args(args)
        .output()
        .expect("run tachyk dev")
}

#[tokio::test]
async fn dev_subsecond_boot_apply_status_kubeconfig_down_reset() {
    let home = TempDir::new().unwrap();
    let manifests_dir = home.path().join("manifests");
    fs::create_dir_all(&manifests_dir).unwrap();
    fs::write(
        manifests_dir.join("01-ns.yaml"),
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: dev-demo\n",
    )
    .unwrap();
    fs::write(
        manifests_dir.join("02-cm.yaml"),
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-config\n  namespace: dev-demo\ndata:\n  mode: local\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: web-svc\n  namespace: dev-demo\nspec:\n  ports:\n    - port: 80\n      targetPort: 8080\n",
    )
    .unwrap();

    // Pre-populate an existing ~/.kube/config to prove merge + restore preserves other contexts
    let kube_dir = home.path().join(".kube");
    fs::create_dir_all(&kube_dir).unwrap();
    let user_kc = kube_dir.join("config");
    fs::write(
        &user_kc,
        "apiVersion: v1\nkind: Config\nclusters:\n  - name: existing\n    cluster:\n      server: https://10.0.0.1:6443\nusers:\n  - name: existing-user\n    user:\n      token: abc\ncontexts:\n  - name: existing\n    context:\n      cluster: existing\n      user: existing-user\ncurrent-context: existing\n",
    )
    .unwrap();

    let t0 = Instant::now();
    let up = run_dev(
        home.path(),
        &[
            "up",
            "--name",
            "smoke",
            "--port",
            "0",
            "--detach",
            "--wait-ready",
            "--apply",
            manifests_dir.to_str().unwrap(),
        ],
    );
    let boot_elapsed = t0.elapsed();
    assert!(
        up.status.success(),
        "dev up failed: stdout={} stderr={}",
        String::from_utf8_lossy(&up.stdout),
        String::from_utf8_lossy(&up.stderr)
    );
    assert!(
        boot_elapsed < Duration::from_secs(5),
        "dev boot took too long: {boot_elapsed:?}"
    );

    // Verify status --output json
    let st = run_dev(
        home.path(),
        &["status", "--name", "smoke", "--output", "json"],
    );
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_json: Value = serde_json::from_slice(&st.stdout).expect("parse status json");
    assert_eq!(st_json["name"], "smoke");
    assert_eq!(st_json["running"], true);
    assert_eq!(st_json["ready"], true);
    assert_eq!(st_json["context"], "tachyk-dev-smoke");
    assert!(st_json["pid"].as_u64().unwrap_or(0) > 0);

    // Verify ~/.kube/config was merged and current-context switched
    let merged_kc: Value = serde_saphyr::from_str(&fs::read_to_string(&user_kc).unwrap()).unwrap();
    assert_eq!(merged_kc["current-context"], "tachyk-dev-smoke");
    assert_eq!(merged_kc["contexts"].as_array().unwrap().len(), 2);

    // Verify kubeconfig stdout piping
    let kc_out = run_dev(home.path(), &["kubeconfig", "--name", "smoke"]);
    assert!(
        kc_out.status.success(),
        "{}",
        String::from_utf8_lossy(&kc_out.stderr)
    );
    let kc_yaml = String::from_utf8(kc_out.stdout).unwrap();
    let (client, endpoint) = build_client_from_kubeconfig(&kc_yaml);

    // Verify live HTTPS /readyz
    let ready_resp = client
        .get(format!("{endpoint}/readyz"))
        .send()
        .await
        .expect("GET /readyz");
    assert!(ready_resp.status().is_success());

    // Verify live /api/v1/namespaces contains default and applied dev-demo
    let ns_resp = client
        .get(format!("{endpoint}/api/v1/namespaces"))
        .send()
        .await
        .expect("GET /api/v1/namespaces");
    assert!(ns_resp.status().is_success());
    let ns_body: Value = ns_resp.json().await.expect("parse namespaces json");
    let ns_names: Vec<&str> = ns_body["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["metadata"]["name"].as_str())
        .collect();
    assert!(
        ns_names.contains(&"default"),
        "missing default namespace: {ns_names:?}"
    );
    assert!(
        ns_names.contains(&"dev-demo"),
        "missing applied dev-demo namespace: {ns_names:?}"
    );

    // Verify applied ConfigMap and Service exist
    let cm_resp = client
        .get(format!(
            "{endpoint}/api/v1/namespaces/dev-demo/configmaps/app-config"
        ))
        .send()
        .await
        .expect("GET applied configmap");
    assert!(cm_resp.status().is_success());
    let cm_body: Value = cm_resp.json().await.unwrap();
    assert_eq!(cm_body["data"]["mode"], "local");

    let svc_resp = client
        .get(format!(
            "{endpoint}/api/v1/namespaces/dev-demo/services/web-svc"
        ))
        .send()
        .await
        .expect("GET applied service");
    assert!(svc_resp.status().is_success());

    // Verify down stops the cluster and restores previous kubeconfig context
    let down = run_dev(home.path(), &["down", "--name", "smoke"]);
    assert!(
        down.status.success(),
        "{}",
        String::from_utf8_lossy(&down.stderr)
    );

    let st_after_down = run_dev(
        home.path(),
        &["status", "--name", "smoke", "--output", "json"],
    );
    let st_after_json: Value = serde_json::from_slice(&st_after_down.stdout).unwrap();
    assert_eq!(st_after_json["running"], false);
    assert_eq!(st_after_json["ready"], false);

    let restored_kc: Value =
        serde_saphyr::from_str(&fs::read_to_string(&user_kc).unwrap()).unwrap();
    assert_eq!(restored_kc["current-context"], "existing");
    assert_eq!(restored_kc["contexts"].as_array().unwrap().len(), 1);

    // Verify reset removes all state files completely
    let reset = run_dev(home.path(), &["reset", "--name", "smoke"]);
    assert!(
        reset.status.success(),
        "{}",
        String::from_utf8_lossy(&reset.stderr)
    );
    let state_dir = home.path().join("xdg-data/tachyk/dev/smoke");
    assert!(
        !state_dir.exists(),
        "state dir should be deleted after reset: {}",
        state_dir.display()
    );
}

#[tokio::test]
async fn dev_isolated_multi_cluster_side_by_side() {
    let home = TempDir::new().unwrap();
    let ns_a = home.path().join("ns-a.yaml");
    fs::write(
        &ns_a,
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: only-in-a\n",
    )
    .unwrap();

    let up_a = run_dev(
        home.path(),
        &[
            "--name",
            "alpha",
            "--port",
            "0",
            "--detach",
            "--no-kubeconfig-merge",
            "--apply",
            ns_a.to_str().unwrap(),
        ],
    );
    assert!(
        up_a.status.success(),
        "alpha failed: {}",
        String::from_utf8_lossy(&up_a.stderr)
    );

    let up_b = run_dev(
        home.path(),
        &[
            "--name",
            "beta",
            "--port",
            "0",
            "--detach",
            "--no-kubeconfig-merge",
        ],
    );
    assert!(
        up_b.status.success(),
        "beta failed: {}",
        String::from_utf8_lossy(&up_b.stderr)
    );

    // Neither should have created ~/.kube/config because --no-kubeconfig-merge was passed
    assert!(!home.path().join(".kube/config").exists());

    let kc_a =
        String::from_utf8(run_dev(home.path(), &["kubeconfig", "--name", "alpha"]).stdout).unwrap();
    let kc_b =
        String::from_utf8(run_dev(home.path(), &["kubeconfig", "--name", "beta"]).stdout).unwrap();
    let (client_a, ep_a) = build_client_from_kubeconfig(&kc_a);
    let (client_b, ep_b) = build_client_from_kubeconfig(&kc_b);
    assert_ne!(ep_a, ep_b);

    let resp_a = client_a
        .get(format!("{ep_a}/api/v1/namespaces/only-in-a"))
        .send()
        .await
        .unwrap();
    assert!(resp_a.status().is_success());

    let resp_b = client_b
        .get(format!("{ep_b}/api/v1/namespaces/only-in-a"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_b.status(), reqwest::StatusCode::NOT_FOUND);

    // Clean teardown for both
    assert!(
        run_dev(home.path(), &["reset", "--name", "alpha"])
            .status
            .success()
    );
    assert!(
        run_dev(home.path(), &["reset", "--name", "beta"])
            .status
            .success()
    );
    assert!(!home.path().join("xdg-data/tachyk/dev/alpha").exists());
    assert!(!home.path().join("xdg-data/tachyk/dev/beta").exists());
}

#[tokio::test]
async fn dev_foreground_ephemeral_cleans_up_on_sigterm() {
    let home = TempDir::new().unwrap();
    let mut child = Command::new(tachyk_bin())
        .env("HOME", home.path())
        .env("XDG_DATA_HOME", home.path().join("xdg-data"))
        .env_remove("TACHYK_DATA_DIR")
        .args([
            "dev",
            "--name",
            "eph",
            "--port",
            "0",
            "--ephemeral",
            "--wait-ready",
            "--no-kubeconfig-merge",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn foreground tachyk dev");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut data_dir = None;
    while Instant::now() < deadline {
        let st = run_dev(
            home.path(),
            &["status", "--name", "eph", "--output", "json"],
        );
        if st.status.success()
            && let Ok(v) = serde_json::from_slice::<Value>(&st.stdout)
            && v["running"] == true
            && v["ready"] == true
        {
            data_dir = v["data_dir"].as_str().map(std::path::PathBuf::from);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let eph_dir = data_dir.expect("foreground ephemeral cluster did not become ready");
    assert!(eph_dir.is_dir());

    #[cfg(unix)]
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let status = child.wait().expect("wait for child exit");
    assert!(status.success(), "foreground dev exited with {status}");
    assert!(
        !eph_dir.exists(),
        "ephemeral data dir should be removed on exit: {}",
        eph_dir.display()
    );
}
