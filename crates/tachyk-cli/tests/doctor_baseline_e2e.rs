//! End-to-end tests for `tachyk doctor --baseline` and `tachyk doctor --compare`.

use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use tachyk_compat::http_shim::{HttpShimConfig, serve_k8s_http_on_listener_with_config};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;

fn tachyk_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tachyk")
}

fn run(args: &[&str]) -> Output {
    Command::new(tachyk_bin())
        .args(args)
        .env_remove("TACHYK_DATA_DIR")
        .env_remove("NO_COLOR")
        .output()
        .expect("run tachyk")
}

fn code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

async fn spawn_api() -> (String, TempDir) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(
            listener,
            store,
            HttpShimConfig {
                auth: None,
                ..HttpShimConfig::default()
            },
            std::future::pending(),
        )
        .await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    for _ in 0..50 {
        if client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    (base, dir)
}

async fn create_pod(base: &str, ns: &str, name: &str) {
    let pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": ns},
        "spec": {"containers": [{"name": "c", "image": "example.invalid/app:1"}]}
    });
    let resp = reqwest::Client::new()
        .post(format!("{base}/api/v1/namespaces/{ns}/pods"))
        .json(&pod)
        .send()
        .await
        .expect("create pod");
    assert!(resp.status().is_success(), "create pod {ns}/{name}");
}

async fn delete_pod(base: &str, ns: &str, name: &str) {
    let resp = reqwest::Client::new()
        .delete(format!("{base}/api/v1/namespaces/{ns}/pods/{name}"))
        .send()
        .await
        .expect("delete pod");
    assert!(resp.status().is_success(), "delete pod {ns}/{name}");
    for _ in 0..50 {
        let list: Value = reqwest::Client::new()
            .get(format!("{base}/api/v1/pods"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let present = list["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["metadata"]["namespace"] == ns && p["metadata"]["name"] == name);
        if !present {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("pod {ns}/{name} still present after deletion");
}

async fn doctor(args: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&refs)
    })
    .await
    .unwrap()
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn continuity_status<'a>(report: &'a Value, pod: &str) -> &'a str {
    report["pod_continuity"]["pods"]
        .as_array()
        .expect("continuity pods")
        .iter()
        .find(|p| p["pod"] == pod)
        .unwrap_or_else(|| panic!("pod {pod} missing in continuity report"))["status"]
        .as_str()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn baseline_capture_writes_deterministic_snapshot_atomically() {
    let (base, _dir) = spawn_api().await;
    create_pod(&base, "default", "web-0").await;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("baseline.json");
    let data = TempDir::new().unwrap();
    fs::create_dir_all(data.path().join("cells/tenant-a")).unwrap();
    fs::write(
        data.path().join("cells/tenant-a/cell.json"),
        r#"{"name":"tenant-a","host_namespace":"tachyk-cell-tenant-a"}"#,
    )
    .unwrap();

    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--data-dir".into(),
        s(data.path()),
        "--baseline".into(),
        s(&path),
    ])
    .await;
    assert_eq!(code(&out), 0, "{} {}", stdout(&out), stderr(&out));
    assert!(stdout(&out).contains("baseline written to"));
    let snap: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(snap["kind"], "tachyk.doctor.baseline");
    assert_eq!(snap["schema_version"], 1);
    let ts = snap["captured_at"].as_str().unwrap();
    assert!(ts.ends_with('Z') && ts.contains('T'), "RFC 3339 UTC: {ts}");
    assert!(snap["tachyk_version"].is_string());
    assert_eq!(snap["control_plane"]["healthz"], 200);
    assert!(snap["control_plane"]["raft"].is_string());
    assert!(snap["nodes"].is_array());
    assert!(snap["volumes"].is_array());
    assert!(snap["checks"].as_array().unwrap().len() > 5);
    let pods = snap["pods"].as_array().unwrap();
    let web = pods
        .iter()
        .find(|p| p["pod"] == "default/web-0")
        .expect("web-0");
    assert!(web["uid"].is_string());
    assert!(web["start_time"].is_string());
    assert!(web["phase"].is_string());
    assert!(web["restart_count"].is_number());
    assert_eq!(snap["cells"][0]["name"], "tenant-a");
    assert_eq!(snap["cells"][0]["state"], "stopped");
    for f in snap["findings"].as_array().unwrap() {
        for key in ["id", "section", "severity", "message"] {
            assert!(f[key].is_string(), "finding missing {key}: {f}");
        }
    }
    let ids: Vec<&str> = snap["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(ids, sorted, "findings are sorted for determinism");
    let leftovers = fs::read_dir(tmp.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .count();
    assert_eq!(leftovers, 0, "no temporary files left behind");

    // Existing doctor output is unchanged when no baseline flags are given.
    let plain = doctor(vec!["doctor".into(), "--format".into(), "json".into()]).await;
    let report: Value = serde_json::from_str(&stdout(&plain)).unwrap();
    assert!(report["checks"].is_array());
    assert_eq!(report["schema_version"], 1);
}

// These comparison tests cover cluster state, pod continuity, and allowlists.
// Host checks and the local DNS probe observe the shared machine, whose ports,
// resources, and DNS can change between two captures. Only those environment
// findings are allowed here; cluster, pod, API, and query findings remain strict.
const ENVIRONMENT_RULES: [&str; 2] = [
    r"^check/host\.[^:]+:(Warn|Fail)$",
    r"^check/network\.cluster_dns:(Warn|Fail)$",
];

fn is_environment_finding(id: &str) -> bool {
    id.starts_with("check/host.") || id.starts_with("check/network.cluster_dns:")
}

fn environment_allowlist(dir: &Path, name: &str, additional: &[&str]) -> String {
    let path = dir.join(name);
    let mut content = String::new();
    for rule in ENVIRONMENT_RULES.iter().chain(additional.iter()) {
        content.push_str(rule);
        content.push('\n');
    }
    fs::write(&path, content).unwrap();
    s(&path)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compare_without_changes_reports_ok_and_kept_pods() {
    let (base, _dir) = spawn_api().await;
    create_pod(&base, "default", "web-0").await;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("baseline.json");
    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--baseline".into(),
        s(&path),
    ])
    .await;
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    let environment = environment_allowlist(tmp.path(), "environment-allowlist.txt", &[]);
    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--compare".into(),
        s(&path),
        "--allowlist".into(),
        environment.clone(),
    ])
    .await;
    let text = stdout(&out);
    assert_eq!(code(&out), 0, "{text} {}", stderr(&out));
    assert!(text.contains("Result: OK"), "{text}");
    assert!(
        text.contains("Pod Continuity Report: 1 kept, 0 replaced, 0 added, 0 removed"),
        "{text}"
    );
    assert!(text.contains("namespace default: 1 kept"), "{text}");

    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--compare".into(),
        s(&path),
        "--allowlist".into(),
        environment,
        "--output".into(),
        "json".into(),
    ])
    .await;
    assert_eq!(code(&out), 0, "{} {}", stdout(&out), stderr(&out));
    let report: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(report["ok"], true);
    assert!(
        report["findings"]["new_regression"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        report["current"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["id"] == "host.port_6443_tcp"),
        "the comparison must still collect host checks: {report}"
    );
    for allowed in report["findings"]["allowed_preexisting"]
        .as_array()
        .unwrap()
    {
        if allowed["allowed_by"] == "allowlist" {
            let id = allowed["id"].as_str().unwrap();
            assert!(
                is_environment_finding(id),
                "unexpected allowed finding: {allowed}"
            );
        }
    }
    assert_eq!(continuity_status(&report, "default/web-0"), "kept");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_regression_fails_unless_allowlisted_and_invalid_regex_is_rejected() {
    let (base, _dir) = spawn_api().await;
    create_pod(&base, "default", "web-0").await;
    create_pod(&base, "kube-system", "dns-0").await;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("baseline.json");
    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--baseline".into(),
        s(&path),
    ])
    .await;
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    create_pod(&base, "default", "web-1").await;
    delete_pod(&base, "default", "web-0").await;
    create_pod(&base, "default", "web-0").await;
    delete_pod(&base, "kube-system", "dns-0").await;

    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--compare".into(),
        s(&path),
        "--output".into(),
        "json".into(),
    ])
    .await;
    let report: Value =
        serde_json::from_str(&stdout(&out)).unwrap_or_else(|e| panic!("{e}: {}", stdout(&out)));
    let initial_exit = code(&out);
    let regressions = report["findings"]["new_regression"].as_array().unwrap();
    assert!(
        regressions.iter().any(|f| f["id"]
            .as_str()
            .unwrap_or("")
            .starts_with("pod/default/web-1:")),
        "new pending pod must be a regression: {regressions:?}"
    );
    let new_id = regressions
        .iter()
        .filter_map(|f| f["id"].as_str())
        .find(|id| id.starts_with("pod/default/web-1:"))
        .unwrap()
        .to_string();

    // Allowing environment findings must not hide a new pod regression.
    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--compare".into(),
        s(&path),
        "--allowlist".into(),
        environment_allowlist(tmp.path(), "environment-allowlist.txt", &[]),
        "--output".into(),
        "json".into(),
    ])
    .await;
    assert_ne!(code(&out), 0, "{}", stdout(&out));
    let environment_only: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let remaining: Vec<&str> = environment_only["findings"]["new_regression"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    assert_eq!(remaining, vec![new_id.as_str()]);
    {
        assert_ne!(initial_exit, 0, "new regression must exit non-zero");
        assert_eq!(report["ok"], false);

        let allow = tmp.path().join("allow.txt");
        let pod_rule = format!("# known\n\n^{}$\n", new_id);
        fs::write(
            &allow,
            format!("{pod_rule}{}\n", ENVIRONMENT_RULES.join("\n")),
        )
        .unwrap();
        let out = doctor(vec![
            "doctor".into(),
            "--api".into(),
            base.clone(),
            "--compare".into(),
            s(&path),
            "--allowlist".into(),
            s(&allow),
        ])
        .await;
        let text = stdout(&out);
        assert_eq!(code(&out), 0, "{text} {}", stderr(&out));
        assert!(text.contains("Result: OK (allowed pre-existing:"), "{text}");
        assert!(text.contains("allowed by allowlist"), "{text}");
    }
    assert_eq!(continuity_status(&report, "default/web-0"), "replaced");
    assert_eq!(continuity_status(&report, "default/web-1"), "added");
    assert_eq!(continuity_status(&report, "kube-system/dns-0"), "removed");
    let summary = &report["pod_continuity"]["summary"];
    assert_eq!(summary["replaced"], 1);
    assert_eq!(summary["added"], 1);
    assert_eq!(summary["removed"], 1);

    let bad = tmp.path().join("bad.txt");
    fs::write(&bad, "^pod/.*\n(unclosed\n").unwrap();
    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--compare".into(),
        s(&path),
        "--allowlist".into(),
        s(&bad),
    ])
    .await;
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("invalid allowlist regular expression on line 2"),
        "{}",
        stderr(&out)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_query_failure_fails_even_with_catch_all_allowlist() {
    let (base, _dir) = spawn_api().await;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("baseline.json");
    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--baseline".into(),
        s(&path),
    ])
    .await;
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    let allow = tmp.path().join("all.txt");
    fs::write(&allow, ".*\n").unwrap();
    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        "http://127.0.0.1:1".into(),
        "--compare".into(),
        s(&path),
        "--allowlist".into(),
        s(&allow),
        "--output".into(),
        "json".into(),
    ])
    .await;
    assert_ne!(code(&out), 0, "unreachable API must fail");
    let report: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(report["ok"], false);
    let qf = report["query_failures"].as_array().unwrap();
    assert!(qf.iter().any(|f| f["id"] == "query/pods:Failed"), "{qf:?}");

    // Baseline capture against an unreachable API records the failure and exits non-zero.
    let bad_base = tmp.path().join("bad-baseline.json");
    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        "http://127.0.0.1:1".into(),
        "--baseline".into(),
        s(&bad_base),
    ])
    .await;
    assert_ne!(code(&out), 0);
    assert!(bad_base.exists());

    // Comparing a baseline captured with --api without passing --api is a query failure.
    let out = doctor(vec!["doctor".into(), "--compare".into(), s(&path)]).await;
    assert_ne!(code(&out), 0);
    assert!(
        stdout(&out).contains("query/api:Failed"),
        "{}",
        stdout(&out)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compare_fails_when_kept_pod_port_becomes_unreachable() {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let store_srv = Arc::clone(&store);
    tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(
            listener,
            store_srv,
            HttpShimConfig {
                auth: None,
                ..HttpShimConfig::default()
            },
            std::future::pending(),
        )
        .await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    for _ in 0..50 {
        if client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    // Bind a real ephemeral listener to simulate a healthy Running pod port.
    let pod_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pod_port = pod_listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        loop {
            if pod_listener.accept().await.is_err() {
                break;
            }
        }
    });

    let pod_json = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "web-0",
            "namespace": "default",
            "uid": "uid-web-0",
            "creationTimestamp": "2026-12-29T00:00:00Z"
        },
        "spec": {
            "nodeName": "worker-1",
            "containers": [{
                "name": "web",
                "image": "example.invalid/web:1",
                "ports": [{"containerPort": pod_port, "protocol": "TCP"}]
            }]
        },
        "status": {
            "phase": "Running",
            "podIP": "127.0.0.1",
            "startTime": "2026-12-29T00:00:00Z",
            "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [{"name": "web", "ready": true, "restartCount": 0}]
        }
    });
    store
        .put(
            "k8s/v1/pods/default/web-0",
            serde_json::to_vec(&pod_json).unwrap(),
        )
        .unwrap();

    let tmp = TempDir::new().unwrap();
    let baseline = tmp.path().join("baseline.json");
    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--baseline".into(),
        s(&baseline),
    ])
    .await;
    assert_eq!(code(&out), 0, "baseline capture failed: {}", stderr(&out));

    // Drop the listener while keeping the K8s pod record Running with the same UID.
    accept_task.abort();
    let _ = accept_task.await;

    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--compare".into(),
        s(&baseline),
        "--allowlist".into(),
        environment_allowlist(tmp.path(), "environment-allowlist.txt", &[]),
        "--output".into(),
        "json".into(),
    ])
    .await;
    assert_ne!(
        code(&out),
        0,
        "compare must fail when a kept pod port is unreachable; stdout={}",
        stdout(&out)
    );
    let report: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(report["ok"], false);
    let remaining: Vec<&str> = report["findings"]["new_regression"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    assert_eq!(remaining, vec!["pod/default/web-0:Unreachable"]);
    assert_eq!(continuity_status(&report, "default/web-0"), "unreachable");
    assert_eq!(report["pod_continuity"]["summary"]["kept"], 0);
    assert_eq!(report["pod_continuity"]["summary"]["unreachable"], 1);
}

// Default comparisons, without an allowlist, still report new host regressions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compare_reports_new_host_port_warning_unless_host_checks_are_allowed() {
    let (base, _dir) = spawn_api().await;
    create_pod(&base, "default", "web-0").await;
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("baseline.json");
    let out = doctor(vec![
        "doctor".into(),
        "--api".into(),
        base.clone(),
        "--baseline".into(),
        s(&path),
    ])
    .await;
    assert_eq!(code(&out), 0, "{}", stderr(&out));

    // A bound TCP socket that is not listening is absent from the listener list,
    // but makes the subsequent bind probe fail with AddrInUse. This reproduces
    // the warning deterministically. Prefer the reserved port to limit
    // interference with processes that use the Kubernetes API port.
    let mut reserved = None;
    for port in [2379u16, 6443u16] {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        if socket
            .bind(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
            .is_ok()
        {
            reserved = Some((socket, port));
            break;
        }
    }
    let (_socket, port) = reserved.expect("reserve a host port checked by doctor");
    let id = format!("check/host.port_{port}_tcp:Warn");

    // Make the starting point independent of any earlier host warning.
    let mut baseline: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    baseline["findings"]
        .as_array_mut()
        .unwrap()
        .retain(|f| f["id"] != id.as_str());
    fs::write(&path, serde_json::to_vec_pretty(&baseline).unwrap()).unwrap();

    let compare = |allow: Option<String>| {
        let mut args: Vec<String> = vec![
            "doctor".into(),
            "--api".into(),
            base.clone(),
            "--compare".into(),
            s(&path),
            "--output".into(),
            "json".into(),
        ];
        if let Some(allow) = allow {
            args.extend(["--allowlist".into(), allow]);
        }
        doctor(args)
    };

    let out = compare(None).await;
    let report: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(code(&out), 1, "{report}");
    assert_eq!(report["ok"], false);
    let warning = report["findings"]["new_regression"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == id.as_str())
        .unwrap_or_else(|| panic!("missing host port regression: {report}"));
    assert!(
        warning["message"]
            .as_str()
            .unwrap()
            .contains("is in use on a specific address"),
        "{warning}"
    );

    let allow = environment_allowlist(tmp.path(), "environment-allowlist.txt", &[]);
    let out = compare(Some(allow)).await;
    let report: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(code(&out), 0, "{report}");
    assert_eq!(report["ok"], true);
    assert!(
        report["findings"]["allowed_preexisting"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["id"] == id.as_str() && f["allowed_by"] == "allowlist"),
        "{report}"
    );
    assert_eq!(continuity_status(&report, "default/web-0"), "kept");
}
