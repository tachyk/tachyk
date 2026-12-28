//! Real integration tests for the browser playground (`tachyk playground serve`).
//!
//! Verifies:
//! 1. Session creation starts a real isolated `tachyk cell` and serves the embedded UI.
//! 2. Allowlisted `kubectl`-compatible commands create and read back workloads through the
//!    session Cell API, while shell syntax and unknown commands are rejected.
//! 3. Two concurrent sessions are fully isolated from each other.
//! 4. Per-IP session creation limits and the concurrent session cap are enforced.
//! 5. Expired sessions and their Cells (including clones and snapshots) are reaped.
//! 6. The kubeconfig proxy requires the session bearer token and reaches the session Cell.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server {
    child: Child,
    base: String,
    data_dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn start(extra: &[&str]) -> Self {
        let data_dir = tempfile::tempdir().expect("tempdir");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tachyk"));
        cmd.arg("--data-dir")
            .arg(data_dir.path())
            .args(["playground", "serve", "--listen", "127.0.0.1:0"])
            .args(extra)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = cmd.spawn().expect("spawn playground");
        let stdout = child.stdout.take().expect("stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read listen line");
        let addr = line
            .split("listening on http://")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_else(|| panic!("unexpected playground output: {line}"))
            .to_string();
        // Keep draining stdout so the child never blocks on a full pipe.
        std::thread::spawn(move || {
            let mut sink = String::new();
            let _ = reader.read_to_string(&mut sink);
        });
        Self {
            child,
            base: format!("http://{addr}"),
            data_dir,
        }
    }

    fn cell_dirs(&self) -> usize {
        let dir = self.data_dir.path().join("playground").join("cells");
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                    .count()
            })
            .unwrap_or(0)
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .expect("client")
}

async fn create_session(c: &reqwest::Client, base: &str) -> (u16, Value) {
    let resp = c
        .post(format!("{base}/api/sessions"))
        .send()
        .await
        .expect("create session");
    let status = resp.status().as_u16();
    (status, resp.json::<Value>().await.unwrap_or(Value::Null))
}

async fn exec(c: &reqwest::Client, base: &str, id: &str, body: Value) -> (u16, Value) {
    let resp = c
        .post(format!("{base}/api/sessions/{id}/exec"))
        .json(&body)
        .send()
        .await
        .expect("exec");
    let status = resp.status().as_u16();
    (status, resp.json::<Value>().await.unwrap_or(Value::Null))
}

async fn run(c: &reqwest::Client, base: &str, id: &str, command: &str) -> String {
    let (status, v) = exec(c, base, id, json!({ "command": command })).await;
    assert_eq!(status, 200, "exec {command}: {v}");
    assert_eq!(v["ok"], true, "command failed: {command}\n{}", v["output"]);
    v["output"].as_str().unwrap_or("").to_string()
}

const NGINX: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: nginx\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: nginx\n  template:\n    metadata:\n      labels:\n        app: nginx\n    spec:\n      containers:\n      - name: nginx\n        image: nginx:1.27\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: nginx\nspec:\n  selector:\n    app: nginx\n  ports:\n  - port: 80\n    targetPort: 80\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn playground_sessions_isolation_commands_and_proxy() {
    let srv = Server::start(&["--ttl", "10m"]);
    let c = client();

    // UI and health endpoints.
    let root = c.get(format!("{}/", srv.base)).send().await.expect("GET /");
    assert_eq!(root.status().as_u16(), 200);
    assert!(
        root.headers().get("content-security-policy").is_some(),
        "UI must be served with a Content-Security-Policy"
    );
    let html = root.text().await.expect("html");
    assert!(html.contains("Terminal 1"));
    assert!(html.contains("Click to execute"));
    assert!(html.contains("scenario-select"));
    assert!(html.contains("YAML Editor"));
    assert!(html.contains("Continue"));
    assert!(!html.to_lowercase().contains("console"));

    // 1. Two concurrent sessions, each backed by its own real Cell.
    let t0 = Instant::now();
    let (s1, a) = create_session(&c, &srv.base).await;
    let (s2, b) = create_session(&c, &srv.base).await;
    assert_eq!(s1, 201, "{a}");
    assert_eq!(s2, 201, "{b}");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "session startup took {:?}",
        t0.elapsed()
    );
    let id_a = a["session_id"].as_str().expect("id a").to_string();
    let id_b = b["session_id"].as_str().expect("id b").to_string();
    assert_ne!(id_a, id_b);
    assert_ne!(a["cell_name"], b["cell_name"]);
    assert!(a["expires_at"].as_str().unwrap_or("").ends_with('Z'));
    assert_eq!(srv.cell_dirs(), 2);

    // 2. Create a workload in session A and read it back.
    let (status, applied) = exec(
        &c,
        &srv.base,
        &id_a,
        json!({ "command": "kubectl apply -f -", "manifest": NGINX }),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(applied["ok"], true, "{applied}");
    assert!(
        applied["output"]
            .as_str()
            .unwrap_or("")
            .contains("deployment/nginx created"),
        "{applied}"
    );

    let mut pods = String::new();
    for _ in 0..40 {
        pods = run(&c, &srv.base, &id_a, "kubectl get pods").await;
        if pods.contains("nginx-") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(pods.contains("nginx-"), "deployment pods missing: {pods}");
    let scaled = run(
        &c,
        &srv.base,
        &id_a,
        "kubectl scale deployment/nginx --replicas=3",
    )
    .await;
    assert!(scaled.contains("scaled"), "{scaled}");
    let deploy = run(&c, &srv.base, &id_a, "kubectl get deploy").await;
    assert!(deploy.contains("3/3"), "{deploy}");
    let svc = run(&c, &srv.base, &id_a, "kubectl get svc").await;
    assert!(svc.contains("nginx"), "{svc}");
    let multi = run(&c, &srv.base, &id_a, "kubectl get deploy,svc").await;
    assert!(
        multi.contains("deployment") || multi.contains("nginx"),
        "{multi}"
    );

    let state: Value = c
        .get(format!("{}/api/sessions/{id_a}/state", srv.base))
        .send()
        .await
        .expect("state")
        .json()
        .await
        .expect("state json");
    assert_eq!(state["deployments"][0]["name"], "nginx");
    assert_eq!(state["pods"].as_array().map(Vec::len), Some(3));
    assert_eq!(
        state["services"]
            .as_array()
            .map(|s| s.iter().any(|x| x["name"] == "nginx")),
        Some(true)
    );

    // 3. Session B must not see session A's objects.
    let pods_b = run(&c, &srv.base, &id_b, "kubectl get pods -A").await;
    assert!(
        !pods_b.contains("nginx-"),
        "session B leaked session A pods: {pods_b}"
    );
    let deploy_b = run(&c, &srv.base, &id_b, "kubectl get deploy -A").await;
    assert!(
        !deploy_b.contains("nginx"),
        "session B leaked session A deployment: {deploy_b}"
    );

    // Snapshot and clone stay inside the session.
    let snap = run(&c, &srv.base, &id_a, "tachyk cell snapshot before-change").await;
    assert!(snap.contains("before-change"), "{snap}");
    let clone = run(&c, &srv.base, &id_a, "tachyk cell clone").await;
    assert!(clone.contains("cloned"), "{clone}");
    assert!(clone.contains("3 pod(s) copied"), "{clone}");
    let ls_b = run(&c, &srv.base, &id_b, "tachyk cell ls").await;
    assert!(!ls_b.contains(a["cell_name"].as_str().unwrap()), "{ls_b}");

    // Shell syntax and unknown commands are rejected without execution.
    for bad in [
        "sh -c id",
        "kubectl get pods; id",
        "kubectl get pods | cat",
        "cat /etc/passwd",
        "tachyk cell rm x",
    ] {
        let (status, v) = exec(&c, &srv.base, &id_a, json!({ "command": bad })).await;
        assert_eq!(status, 200);
        assert_eq!(v["ok"], false, "command should be rejected: {bad} -> {v}");
    }

    // Replica quota.
    let (_, over) = exec(
        &c,
        &srv.base,
        &id_a,
        json!({ "command": "kubectl scale deployment/nginx --replicas=50" }),
    )
    .await;
    assert_eq!(over["ok"], false);
    assert!(
        over["output"].as_str().unwrap_or("").contains("quota"),
        "{over}"
    );

    // 6. Kubeconfig proxy.
    let kc = c
        .get(format!("{}/api/sessions/{id_a}/kubeconfig", srv.base))
        .send()
        .await
        .expect("kubeconfig");
    assert_eq!(kc.status().as_u16(), 200);
    let kc_text = kc.text().await.expect("kubeconfig text");
    assert!(kc_text.contains(&format!("/api/sessions/{id_a}/k8s")));
    assert!(kc_text.contains(&format!("token: {id_a}")));
    let no_auth = c
        .get(format!("{}/api/sessions/{id_a}/k8s/api/v1/pods", srv.base))
        .send()
        .await
        .expect("proxy");
    assert_eq!(no_auth.status().as_u16(), 401);
    let proxied: Value = c
        .get(format!(
            "{}/api/sessions/{id_a}/k8s/apis/apps/v1/namespaces/default/deployments/nginx",
            srv.base
        ))
        .bearer_auth(&id_a)
        .send()
        .await
        .expect("proxy")
        .json()
        .await
        .expect("proxy json");
    assert_eq!(proxied["spec"]["replicas"], 3);
    let wrong = c
        .get(format!("{}/api/sessions/{id_a}/k8s/api/v1/pods", srv.base))
        .bearer_auth(&id_b)
        .send()
        .await
        .expect("proxy");
    assert_eq!(wrong.status().as_u16(), 401);

    // Explicit deletion removes the session Cells and clones.
    let del = c
        .delete(format!("{}/api/sessions/{id_a}", srv.base))
        .send()
        .await
        .expect("delete");
    assert_eq!(del.status().as_u16(), 200);
    let gone = c
        .get(format!("{}/api/sessions/{id_a}/state", srv.base))
        .send()
        .await
        .expect("state");
    assert_eq!(gone.status().as_u16(), 404);
    assert_eq!(srv.cell_dirs(), 1, "only session B's Cell should remain");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn playground_enforces_rate_limits_and_session_caps() {
    let srv = Server::start(&[
        "--ttl",
        "10m",
        "--creates-per-minute",
        "2",
        "--max-sessions-per-ip",
        "5",
    ]);
    let c = client();
    assert_eq!(create_session(&c, &srv.base).await.0, 201);
    assert_eq!(create_session(&c, &srv.base).await.0, 201);
    let (status, body) = create_session(&c, &srv.base).await;
    assert_eq!(status, 429, "{body}");
    assert!(body["error"].as_str().unwrap_or("").contains("rate limit"));

    let capped = Server::start(&["--ttl", "10m", "--max-sessions", "1"]);
    assert_eq!(create_session(&c, &capped.base).await.0, 201);
    let (status, body) = create_session(&c, &capped.base).await;
    assert_eq!(status, 503, "{body}");

    let per_ip = Server::start(&["--ttl", "10m", "--max-sessions-per-ip", "1"]);
    assert_eq!(create_session(&c, &per_ip.base).await.0, 201);
    let (status, body) = create_session(&c, &per_ip.base).await;
    assert_eq!(status, 429, "{body}");
    assert!(body["error"].as_str().unwrap_or("").contains("concurrent"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn playground_reaps_expired_sessions_and_cells() {
    let srv = Server::start(&["--ttl", "3s"]);
    let c = client();
    let (status, s) = create_session(&c, &srv.base).await;
    assert_eq!(status, 201);
    let id = s["session_id"].as_str().unwrap().to_string();
    run(&c, &srv.base, &id, "tachyk cell snapshot ttl-snap").await;
    run(&c, &srv.base, &id, "tachyk cell clone").await;
    assert_eq!(srv.cell_dirs(), 2);

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let st = c
            .get(format!("{}/api/sessions/{id}/state", srv.base))
            .send()
            .await
            .expect("state")
            .status()
            .as_u16();
        if st == 404 && srv.cell_dirs() == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "expired session was not reaped (state {st}, cells {})",
            srv.cell_dirs()
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let health: Value = c
        .get(format!("{}/healthz", srv.base))
        .send()
        .await
        .expect("health")
        .json()
        .await
        .expect("health json");
    assert_eq!(health["active_sessions"], 0);
    assert_eq!(health["sessions_reaped_total"], 1);
    let snaps = srv
        .data_dir
        .path()
        .join("playground")
        .join("cells")
        .join(".snapshots");
    let leftover = std::fs::read_dir(&snaps).map(|rd| rd.count()).unwrap_or(0);
    assert_eq!(
        leftover, 0,
        "snapshot directories must be removed with the session"
    );
}

#[test]
fn playground_help_lists_serve_flags() {
    let out = Command::new(env!("CARGO_BIN_EXE_tachyk"))
        .args(["playground", "serve", "--help"])
        .output()
        .expect("help");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--ttl"), "{text}");
    assert!(text.contains("--max-sessions"), "{text}");
    let _ = TcpStream::connect("127.0.0.1:9");
}
