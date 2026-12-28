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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn playground_five_scenarios_end_to_end() {
    let srv = Server::start(&["--ttl", "10m", "--requests-per-minute", "1000"]);
    let c = client();

    // Verify embedded UI lists all 5 scenarios.
    let html = c
        .get(format!("{}/", srv.base))
        .send()
        .await
        .expect("GET /")
        .text()
        .await
        .expect("ui html");
    for needle in [
        "multi-tenant-cells",
        "time-travel-recovery",
        "live-benchmark",
        "security-hardening",
        "sre-breakfix",
    ] {
        assert!(html.contains(needle), "UI missing scenario id {needle}");
    }

    let (st, s) = create_session(&c, &srv.base).await;
    assert_eq!(st, 201, "{s}");
    let id = s["session_id"].as_str().expect("session_id").to_string();

    // Scenario 1: Multi-Tenant SaaS & Ephemeral PR Previews
    let out = run(&c, &srv.base, &id, "tachyk cell create tenant-a").await;
    assert!(
        out.contains("tenant-a") && out.contains("created in"),
        "{out}"
    );
    let out = run(&c, &srv.base, &id, "tachyk cell create tenant-b").await;
    assert!(
        out.contains("tenant-b") && out.contains("created in"),
        "{out}"
    );
    let out = run(&c, &srv.base, &id, "tachyk cell create pr-142").await;
    assert!(
        out.contains("pr-142") && out.contains("created in"),
        "{out}"
    );
    let ls = run(&c, &srv.base, &id, "tachyk cell ls").await;
    assert!(
        ls.contains("tenant-a") && ls.contains("tenant-b") && ls.contains("pr-142"),
        "{ls}"
    );

    let tenant_a_manifest = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: tenant-a-db\ntype: Opaque\nstringData:\n  DATABASE_URL: postgres://tenant-a@db.internal/billing\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: billing-api\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: billing-api\n  template:\n    metadata:\n      labels:\n        app: billing-api\n    spec:\n      containers:\n      - name: billing-api\n        image: nginx:1.27\n";
    let (code, v) = exec(
        &c,
        &srv.base,
        &id,
        json!({ "command": "kubectl --cell tenant-a apply -f -", "manifest": tenant_a_manifest }),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(v["ok"], true, "tenant-a apply failed: {v}");

    let ta_sec = run(&c, &srv.base, &id, "kubectl --cell tenant-a get secrets").await;
    assert!(ta_sec.contains("tenant-a-db"), "{ta_sec}");
    let tb_sec = run(&c, &srv.base, &id, "kubectl --cell tenant-b get secrets").await;
    assert!(
        !tb_sec.contains("tenant-a-db"),
        "tenant-b leaked tenant-a secret: {tb_sec}"
    );

    let _ = run(&c, &srv.base, &id, "tachyk cell rm pr-142").await;
    let _ = run(&c, &srv.base, &id, "tachyk cell rm tenant-a").await;
    let _ = run(&c, &srv.base, &id, "tachyk cell rm tenant-b").await;

    // Scenario 2: Production Incident & Instant Time-Travel Recovery
    let _ = run(&c, &srv.base, &id, "kubectl create namespace prod").await;
    let prod_manifest = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: checkout-config\n  namespace: prod\ndata:\n  CURRENCY: EUR\n---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: stripe-keys\n  namespace: prod\ntype: Opaque\nstringData:\n  WEBHOOK_SECRET: whsec_live_demo_key\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: checkout-api\n  namespace: prod\nspec:\n  replicas: 2\n  selector:\n    matchLabels:\n      app: checkout-api\n  template:\n    metadata:\n      labels:\n        app: checkout-api\n    spec:\n      containers:\n      - name: checkout-api\n        image: nginx:1.27\n";
    let (_, v) = exec(
        &c,
        &srv.base,
        &id,
        json!({ "command": "kubectl apply -f -", "manifest": prod_manifest }),
    )
    .await;
    assert_eq!(v["ok"], true, "prod apply failed: {v}");
    let _ = run(&c, &srv.base, &id, "tachyk cell snapshot pre-incident").await;
    let _ = run(
        &c,
        &srv.base,
        &id,
        "kubectl delete deployment checkout-api -n prod",
    )
    .await;
    let _ = run(
        &c,
        &srv.base,
        &id,
        "kubectl delete secret stripe-keys -n prod",
    )
    .await;
    let after_del = run(
        &c,
        &srv.base,
        &id,
        "kubectl get deployments,secrets -n prod",
    )
    .await;
    assert!(
        !after_del.contains("checkout-api") && !after_del.contains("stripe-keys"),
        "{after_del}"
    );

    let _ = run(
        &c,
        &srv.base,
        &id,
        "tachyk cell clone forensics --from-snapshot=pre-incident",
    )
    .await;
    let forensics = run(
        &c,
        &srv.base,
        &id,
        "kubectl --cell forensics get deployments,secrets -n prod",
    )
    .await;
    assert!(
        forensics.contains("checkout-api") && forensics.contains("stripe-keys"),
        "{forensics}"
    );

    let restored = run(&c, &srv.base, &id, "tachyk cell restore pre-incident").await;
    assert!(
        restored.contains("restored from snapshot 'pre-incident'"),
        "{restored}"
    );
    let after_restore = run(
        &c,
        &srv.base,
        &id,
        "kubectl get deployments,secrets -n prod",
    )
    .await;
    assert!(
        after_restore.contains("checkout-api") && after_restore.contains("stripe-keys"),
        "{after_restore}"
    );
    let _ = run(&c, &srv.base, &id, "tachyk cell rm forensics").await;

    // Scenario 3: Live Control-Plane Speed & OpenMetrics Inspection
    let bench = run(&c, &srv.base, &id, "tachyk bench 10").await;
    assert!(
        bench.contains("40 real HTTP API calls")
            && bench.contains("ops/s")
            && bench.contains("P99"),
        "{bench}"
    );
    let metrics_resp = c
        .get(format!("{}/api/sessions/{id}/k8s/metrics", srv.base))
        .header("authorization", format!("Bearer {id}"))
        .send()
        .await
        .expect("metrics");
    assert_eq!(metrics_resp.status().as_u16(), 200);

    // Scenario 4: Live Security Hardening (PodSecurity: restricted + RBAC + ResourceQuota)
    let _ = run(&c, &srv.base, &id, "kubectl create namespace secure-app").await;
    let labeled = run(
        &c,
        &srv.base,
        &id,
        "kubectl label namespace secure-app pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/enforce-version=latest",
    )
    .await;
    assert!(
        labeled.contains("namespace/secure-app labeled"),
        "{labeled}"
    );

    let policy_manifest = "apiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: secure-app-quota\n  namespace: secure-app\nspec:\n  hard:\n    pods: \"4\"\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: pod-reader\n  namespace: secure-app\nrules:\n- apiGroups: [\"\"]\n  resources: [\"pods\"]\n  verbs: [\"get\", \"list\"]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: read-pods-binding\n  namespace: secure-app\nsubjects:\n- kind: User\n  name: app-auditor\n  apiGroup: rbac.authorization.k8s.io\nroleRef:\n  kind: Role\n  name: pod-reader\n  apiGroup: rbac.authorization.k8s.io\n";
    let (_, v) = exec(
        &c,
        &srv.base,
        &id,
        json!({ "command": "kubectl apply -f -", "manifest": policy_manifest }),
    )
    .await;
    assert_eq!(v["ok"], true, "policy apply failed: {v}");
    let pol_list = run(
        &c,
        &srv.base,
        &id,
        "kubectl get resourcequotas,roles,rolebindings -n secure-app",
    )
    .await;
    assert!(
        pol_list.contains("secure-app-quota")
            && pol_list.contains("pod-reader")
            && pol_list.contains("read-pods-binding"),
        "{pol_list}"
    );

    let insecure_pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: insecure-debug\n  namespace: secure-app\nspec:\n  containers:\n  - name: root-shell\n    image: nginx:1.27\n    securityContext:\n      privileged: true\n      runAsUser: 0\n";
    let (_, v) = exec(
        &c,
        &srv.base,
        &id,
        json!({ "command": "kubectl apply -f -", "manifest": insecure_pod }),
    )
    .await;
    assert_eq!(
        v["ok"], false,
        "insecure pod should have been rejected by PodSecurity Admission: {v}"
    );

    let hardened_pod = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: hardened-api\n  namespace: secure-app\nspec:\n  securityContext:\n    runAsNonRoot: true\n    runAsUser: 1000\n    seccompProfile:\n      type: RuntimeDefault\n  containers:\n  - name: api\n    image: nginx:1.27\n    securityContext:\n      allowPrivilegeEscalation: false\n      capabilities:\n        drop:\n        - ALL\n";
    let (_, v) = exec(
        &c,
        &srv.base,
        &id,
        json!({ "command": "kubectl apply -f -", "manifest": hardened_pod }),
    )
    .await;
    assert_eq!(v["ok"], true, "hardened pod should be accepted: {v}");

    // Scenario 5: SRE Break-Fix Challenge (with Live Verify)
    let _ = run(&c, &srv.base, &id, "kubectl create namespace incident").await;
    let broken_sre = "apiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: incident-quota\n  namespace: incident\nspec:\n  hard:\n    pods: \"2\"\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: payments-api\n  namespace: incident\nspec:\n  replicas: 4\n  selector:\n    matchLabels:\n      app: payments-api\n  template:\n    metadata:\n      labels:\n        app: payments-api\n    spec:\n      containers:\n      - name: payments-api\n        image: nginx:1.27\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: payments-api\n  namespace: incident\nspec:\n  selector:\n    app: payment-api\n  ports:\n  - port: 80\n    targetPort: 8080\n";
    let (_, v) = exec(
        &c,
        &srv.base,
        &id,
        json!({ "command": "kubectl apply -f -", "manifest": broken_sre }),
    )
    .await;
    assert_eq!(v["ok"], true, "broken sre apply failed: {v}");

    let (_, v) = exec(
        &c,
        &srv.base,
        &id,
        json!({ "command": "tachyk verify sre-breakfix" }),
    )
    .await;
    assert_eq!(v["ok"], false, "verify should fail before fix: {v}");
    assert!(
        v["output"].as_str().unwrap_or("").contains("RESULT: FAIL"),
        "{v}"
    );

    let fixed_sre = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: payments-db-secret\n  namespace: incident\ntype: Opaque\nstringData:\n  DB_URL: postgres://payments@db.internal/ledger\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: payments-api\n  namespace: incident\nspec:\n  replicas: 2\n  selector:\n    matchLabels:\n      app: payments-api\n  template:\n    metadata:\n      labels:\n        app: payments-api\n    spec:\n      containers:\n      - name: payments-api\n        image: nginx:1.27\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: payments-api\n  namespace: incident\nspec:\n  selector:\n    app: payments-api\n  ports:\n  - port: 80\n    targetPort: 8080\n";
    let (_, v) = exec(
        &c,
        &srv.base,
        &id,
        json!({ "command": "kubectl apply -f -", "manifest": fixed_sre }),
    )
    .await;
    assert_eq!(v["ok"], true, "fixed sre apply failed: {v}");

    let verify_ok = run(&c, &srv.base, &id, "tachyk verify sre-breakfix").await;
    assert!(
        verify_ok.contains("RESULT: PASS (4/4 checks succeeded"),
        "{verify_ok}"
    );

    // Clean up session
    let del = c
        .delete(format!("{}/api/sessions/{id}", srv.base))
        .send()
        .await
        .expect("delete");
    assert_eq!(del.status().as_u16(), 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn playground_v2_ai_sandbox_crd_isolation_kubeconfig_and_funnel() {
    let srv = Server::start(&[
        "--ttl",
        "10m",
        "--requests-per-minute",
        "1000",
        "--public-url",
        "https://play.tachyk.dev",
    ]);
    let c = client();

    // 1. UI serves Free Sandbox, AI Agent Sandbox, deep-link support, isolation badge, and conversion links.
    let html = c
        .get(format!("{}/", srv.base))
        .send()
        .await
        .expect("GET /")
        .text()
        .await
        .expect("html");
    for needle in [
        "free-sandbox",
        "ai-agent-sandbox",
        "Free Sandbox (Kubernetes 1.38)",
        "Isolated Ephemeral Sandbox",
        "Copy Kubeconfig",
        "hashchange",
        "/api/events/install-copy",
        "https://github.com/tachyk/tachyk",
        "https://github.com/tachyk/terraform-null-tachyk",
    ] {
        assert!(
            html.contains(needle),
            "UI missing expected marker: {needle}"
        );
    }

    // 2. Start session A with scenario tag + session B for cross-session auth checks.
    let resp_a = c
        .post(format!("{}/api/sessions", srv.base))
        .json(&json!({ "scenario": "ai-agent-sandbox" }))
        .send()
        .await
        .expect("create session a");
    assert_eq!(resp_a.status().as_u16(), 201);
    let sa: Value = resp_a.json().await.expect("session a json");
    let id_a = sa["session_id"].as_str().expect("id_a").to_string();
    let cell_a = sa["cell_name"].as_str().expect("cell_a").to_string();

    let (st_b, sb) = create_session(&c, &srv.base).await;
    assert_eq!(st_b, 201);
    let id_b = sb["session_id"].as_str().expect("id_b").to_string();

    // 3. Provision hardened AI Agent Sandbox Cell.
    let out = run(&c, &srv.base, &id_a, "tachyk cell create ai-agent-sandbox").await;
    assert!(
        out.contains("ai-agent-sandbox") && out.contains("created in"),
        "{out}"
    );

    let sandbox_yaml = "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: agent-work\n  labels:\n    pod-security.kubernetes.io/enforce: restricted\n    pod-security.kubernetes.io/enforce-version: latest\n---\napiVersion: v1\nkind: ResourceQuota\nmetadata:\n  name: agent-quota\n  namespace: agent-work\nspec:\n  hard:\n    pods: \"4\"\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata:\n  name: agent-readonly\n  namespace: agent-work\nrules:\n- apiGroups: [\"\"]\n  resources: [\"pods\", \"configmaps\"]\n  verbs: [\"get\", \"list\", \"watch\"]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: agent-readonly-binding\n  namespace: agent-work\nsubjects:\n- kind: ServiceAccount\n  name: coding-agent\n  namespace: agent-work\nroleRef:\n  kind: Role\n  name: agent-readonly\n  apiGroup: rbac.authorization.k8s.io\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: coding-agent-0\n  namespace: agent-work\nspec:\n  securityContext:\n    runAsNonRoot: true\n    runAsUser: 65532\n    seccompProfile:\n      type: RuntimeDefault\n  containers:\n  - name: agent\n    image: alpine:3.21\n    securityContext:\n      allowPrivilegeEscalation: false\n      readOnlyRootFilesystem: true\n      capabilities:\n        drop: [\"ALL\"]\n";
    let (code, v) = exec(
        &c,
        &srv.base,
        &id_a,
        json!({
            "command": "kubectl --cell ai-agent-sandbox apply -f -",
            "manifest": sandbox_yaml,
            "scenario": "ai-agent-sandbox"
        }),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(v["ok"], true, "sandbox apply failed: {v}");

    // 4. Tenant CRD Isolation: conflicting versions of widgets.demo.tachyk.dev in tenant-a (v1alpha1) vs tenant-b (v1beta1).
    run(&c, &srv.base, &id_a, "tachyk cell create tenant-a").await;
    run(&c, &srv.base, &id_a, "tachyk cell create tenant-b").await;

    let crd_a = "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: widgets.demo.tachyk.dev\nspec:\n  group: demo.tachyk.dev\n  scope: Namespaced\n  names:\n    plural: widgets\n    singular: widget\n    kind: Widget\n  versions:\n  - name: v1alpha1\n    served: true\n    storage: true\n    schema:\n      openAPIV3Schema:\n        type: object\n";
    let widget_a = "apiVersion: demo.tachyk.dev/v1alpha1\nkind: Widget\nmetadata:\n  name: alpha-widget\n  namespace: default\nspec:\n  tier: standard\n";
    let crd_b = "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: widgets.demo.tachyk.dev\nspec:\n  group: demo.tachyk.dev\n  scope: Namespaced\n  names:\n    plural: widgets\n    singular: widget\n    kind: Widget\n  versions:\n  - name: v1beta1\n    served: true\n    storage: true\n    schema:\n      openAPIV3Schema:\n        type: object\n";
    let widget_b = "apiVersion: demo.tachyk.dev/v1beta1\nkind: Widget\nmetadata:\n  name: beta-widget\n  namespace: default\nspec:\n  plan: enterprise\n";

    for (cell, manifest) in [
        ("tenant-a", crd_a),
        ("tenant-a", widget_a),
        ("tenant-b", crd_b),
        ("tenant-b", widget_b),
    ] {
        let (_, res) = exec(
            &c,
            &srv.base,
            &id_a,
            json!({
                "command": format!("kubectl --cell {cell} apply -f -"),
                "manifest": manifest
            }),
        )
        .await;
        assert_eq!(res["ok"], true, "apply in {cell} failed: {res}");
    }

    let crds_a = run(&c, &srv.base, &id_a, "kubectl --cell tenant-a get crds").await;
    assert!(
        crds_a.contains("widgets.demo.tachyk.dev")
            && crds_a.contains("v1alpha1")
            && !crds_a.contains("v1beta1"),
        "{crds_a}"
    );
    let crds_b = run(&c, &srv.base, &id_a, "kubectl --cell tenant-b get crds").await;
    assert!(
        crds_b.contains("widgets.demo.tachyk.dev")
            && crds_b.contains("v1beta1")
            && !crds_b.contains("v1alpha1"),
        "{crds_b}"
    );

    let widgets_a = run(&c, &srv.base, &id_a, "kubectl --cell tenant-a get widgets").await;
    assert!(
        widgets_a.contains("alpha-widget") && !widgets_a.contains("beta-widget"),
        "{widgets_a}"
    );
    let widgets_b = run(&c, &srv.base, &id_a, "kubectl --cell tenant-b get widgets").await;
    assert!(
        widgets_b.contains("beta-widget") && !widgets_b.contains("alpha-widget"),
        "{widgets_b}"
    );

    let verify_out = run(&c, &srv.base, &id_a, "tachyk verify ai-agent-sandbox").await;
    assert!(
        verify_out.contains("RESULT: PASS (4/4 checks succeeded"),
        "{verify_out}"
    );

    // 5. Kubeconfig CLI + sub-cell kubeconfig HTTP endpoint + scoped sub-cell proxy + cross-session rejection.
    let cli_kc = run(&c, &srv.base, &id_a, "tachyk cell kubeconfig tenant-a").await;
    assert!(
        cli_kc.contains("https://play.tachyk.dev/api/sessions/"),
        "{cli_kc}"
    );
    assert!(cli_kc.contains("/cells/"), "{cli_kc}");
    assert!(cli_kc.contains(&format!("token: {id_a}")), "{cli_kc}");

    let sub_kc_resp = c
        .get(format!(
            "{}/api/sessions/{id_a}/kubeconfig?cell=tenant-a",
            srv.base
        ))
        .send()
        .await
        .expect("sub-cell kubeconfig");
    assert_eq!(sub_kc_resp.status().as_u16(), 200);
    let sub_kc_yaml = sub_kc_resp.text().await.expect("yaml");
    let full_tenant_a = format!("{cell_a}-tenant-a");
    assert!(
        sub_kc_yaml.contains(&format!("/api/sessions/{id_a}/cells/{full_tenant_a}/k8s")),
        "{sub_kc_yaml}"
    );

    // Valid sub-cell K8s API proxy request succeeds.
    let sub_proxy = c
        .get(format!(
            "{}/api/sessions/{id_a}/cells/{full_tenant_a}/k8s/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
            srv.base
        ))
        .bearer_auth(&id_a)
        .send()
        .await
        .expect("sub-cell proxy");
    assert_eq!(sub_proxy.status().as_u16(), 200);
    let sub_proxy_json: Value = sub_proxy.json().await.expect("crd list json");
    assert!(
        sub_proxy_json
            .to_string()
            .contains("widgets.demo.tachyk.dev")
    );

    // Cross-session sub-cell access is rejected with 403 Forbidden.
    let cross_kc = c
        .get(format!(
            "{}/api/sessions/{id_b}/kubeconfig?cell={full_tenant_a}",
            srv.base
        ))
        .send()
        .await
        .expect("cross kubeconfig");
    assert_eq!(cross_kc.status().as_u16(), 403);
    let cross_proxy = c
        .get(format!(
            "{}/api/sessions/{id_b}/cells/{full_tenant_a}/k8s/api/v1/namespaces",
            srv.base
        ))
        .bearer_auth(&id_b)
        .send()
        .await
        .expect("cross proxy");
    assert_eq!(cross_proxy.status().as_u16(), 403);

    // 6. Funnel events + /api/stats + /metrics.
    let f1 = c
        .post(format!("{}/api/funnel", srv.base))
        .json(&json!({ "event": "scenario_completed", "scenario": "ai-agent-sandbox" }))
        .send()
        .await
        .expect("funnel");
    assert_eq!(f1.status().as_u16(), 200);

    let f2 = c
        .post(format!("{}/api/events/install-copy", srv.base))
        .json(&json!({ "scenario": "ai-agent-sandbox" }))
        .send()
        .await
        .expect("install-copy");
    assert_eq!(f2.status().as_u16(), 200);

    let stats: Value = c
        .get(format!("{}/api/stats", srv.base))
        .send()
        .await
        .expect("stats")
        .json()
        .await
        .expect("stats json");
    assert_eq!(stats["funnel"]["sessions_started"], 2);
    assert_eq!(stats["funnel"]["first_command_executed"], 1);
    assert_eq!(stats["funnel"]["scenarios_completed"], 1);
    assert_eq!(stats["funnel"]["install_command_copied"], 1);
    assert_eq!(stats["funnel"]["kubeconfig_exported"], 2);
    assert_eq!(
        stats["funnel"]["by_scenario"]["ai-agent-sandbox"]["scenarios_completed"],
        1
    );

    let metrics = c
        .get(format!("{}/metrics", srv.base))
        .send()
        .await
        .expect("metrics")
        .text()
        .await
        .expect("metrics text");
    assert!(
        metrics.contains("tachyk_playground_funnel_sessions_started_total 2"),
        "{metrics}"
    );
    assert!(
        metrics.contains("tachyk_playground_funnel_first_command_executed_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("tachyk_playground_funnel_scenarios_completed_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("tachyk_playground_funnel_install_command_copied_total 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("tachyk_playground_funnel_kubeconfig_exported_total 2"),
        "{metrics}"
    );
    assert!(
        metrics.contains("scenario=\"ai-agent-sandbox\""),
        "{metrics}"
    );

    // Clean teardown of cells & sessions; expired/deleted session token returns 401.
    run(&c, &srv.base, &id_a, "tachyk cell rm ai-agent-sandbox").await;
    run(&c, &srv.base, &id_a, "tachyk cell rm tenant-a").await;
    run(&c, &srv.base, &id_a, "tachyk cell rm tenant-b").await;
    let del_a = c
        .delete(format!("{}/api/sessions/{id_a}", srv.base))
        .send()
        .await
        .expect("del a");
    assert_eq!(del_a.status().as_u16(), 200);
    let after_del = c
        .get(format!(
            "{}/api/sessions/{id_a}/k8s/api/v1/namespaces",
            srv.base
        ))
        .bearer_auth(&id_a)
        .send()
        .await
        .expect("after del");
    assert_eq!(after_del.status().as_u16(), 401);
}
