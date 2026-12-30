//! Multi-process integration tests for the automatic node remediation safety brake.
//!
//! Starts a real `tachyk serve` control plane (with the Kubernetes API shim) and
//! several real `tachyk agent` processes, then stops agents to simulate node
//! failures.

use serde_json::Value;
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_tachyk")
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Minimal HTTP/1.1 GET returning the response body.
fn http_get(url: &str) -> Option<String> {
    use std::io::{Read, Write};
    let rest = url.strip_prefix("http://")?;
    let (host, path) = rest.split_once('/')?;
    let mut stream = std::net::TcpStream::connect(host).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(
        stream,
        "GET /{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).ok()?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n")?;
    if !head.starts_with("HTTP/1.1 200") {
        return None;
    }
    if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = String::new();
        let mut rest = body;
        loop {
            let (size, tail) = rest.split_once("\r\n")?;
            let n = usize::from_str_radix(size.trim().split(';').next().unwrap_or("0"), 16).ok()?;
            if n == 0 {
                break;
            }
            out.push_str(tail.get(..n)?);
            rest = tail.get(n + 2..)?;
        }
        return Some(out);
    }
    Some(body.to_string())
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Cluster {
    _dir: tempfile::TempDir,
    serve: Proc,
    agents: Vec<(String, Option<Proc>)>,
    api: String,
    serve_addr: String,
    data_dir: std::path::PathBuf,
}

impl Cluster {
    fn start(agent_count: usize, extra_serve_args: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let serve_port = free_port();
        let api_port = free_port();
        let serve_addr = format!("127.0.0.1:{serve_port}");
        let api = format!("http://127.0.0.1:{api_port}");
        let log = std::fs::File::create(dir.path().join("serve.log")).unwrap();
        let mut cmd = Command::new(bin());
        cmd.args([
            "--data-dir",
            data_dir.to_str().unwrap(),
            "serve",
            "--listen",
            &serve_addr,
            "--k8s-http",
            &format!("127.0.0.1:{api_port}"),
            "--insecure-cleartext-http",
            "--scheduler",
            "--auto-remediation",
            "--remediation-heartbeat-timeout",
            "4s",
            "--remediation-cooldown",
            "0s",
            "--remediation-max-unavailable",
            "10",
        ])
        .args(extra_serve_args)
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log));
        let serve = Proc(cmd.spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if http_get(&format!("{api}/healthz")).is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let mut cluster = Self {
            _dir: dir,
            serve,
            agents: Vec::new(),
            api,
            serve_addr,
            data_dir,
        };
        for i in 0..agent_count {
            cluster.start_agent(&format!("brake-worker-{i}"));
        }
        cluster.wait_for_nodes(agent_count);
        cluster
    }

    fn start_agent(&mut self, name: &str) {
        let work = self._dir.path().join(name);
        let child = Command::new(bin())
            .args([
                "--addr",
                &self.serve_addr,
                "agent",
                "--node",
                name,
                "--runtime",
                "sandbox",
                "--work-dir",
                work.to_str().unwrap(),
                "--heartbeat-ms",
                "500",
                // The shared test host reports host-wide OOM bursts; disable the node
                // problem detector so only heartbeat staleness drives remediation here.
                "--node-problem-detector=false",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.agents.push((name.to_string(), Some(Proc(child))));
    }

    fn stop_agents(&mut self, names: &[&str]) {
        for (name, proc) in &mut self.agents {
            if names.contains(&name.as_str())
                && let Some(mut p) = proc.take()
            {
                let _ = p.0.kill();
                let _ = p.0.wait();
            }
        }
    }

    fn nodes(&self) -> Vec<Value> {
        http_get(&format!("{}/api/v1/nodes", self.api))
            .and_then(|b| serde_json::from_str::<Value>(&b).ok())
            .and_then(|v| v["items"].as_array().cloned())
            .unwrap_or_default()
    }

    fn wait_for_nodes(&self, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if self.nodes().len() >= count {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("timed out waiting for {count} nodes");
    }

    fn unschedulable(&self, name: &str) -> bool {
        self.nodes()
            .iter()
            .find(|n| n["metadata"]["name"] == name)
            .and_then(|n| n["spec"]["unschedulable"].as_bool())
            .unwrap_or(false)
    }

    fn remediation_status(&self) -> Value {
        http_get(&format!("{}/tachyk/v1/remediation/status", self.api))
            .and_then(|b| serde_json::from_str::<Value>(&b).ok())
            .unwrap_or(Value::Null)
    }

    fn metrics(&self) -> String {
        http_get(&format!("{}/metrics", self.api)).unwrap_or_default()
    }

    fn events(&self) -> Vec<Value> {
        http_get(&format!("{}/api/v1/namespaces/default/events", self.api))
            .and_then(|b| serde_json::from_str::<Value>(&b).ok())
            .and_then(|v| v["items"].as_array().cloned())
            .unwrap_or_default()
    }
}

#[test]
fn several_agents_stopped_at_once_engage_brake_and_block_remediation() {
    let mut cluster = Cluster::start(4, &[]);
    cluster.stop_agents(&["brake-worker-1", "brake-worker-2", "brake-worker-3"]);

    // Wait until the brake reports paused.
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut status = Value::Null;
    while Instant::now() < deadline {
        status = cluster.remediation_status();
        if status["brake"]["paused"] == Value::Bool(true) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert_eq!(
        status["brake"]["paused"],
        Value::Bool(true),
        "brake did not engage: {status}"
    );
    assert_eq!(status["brake"]["type"], "RemediationPaused");
    assert_eq!(status["brake"]["status"], "True");
    assert_eq!(status["brake"]["reason"], "TooManyUnhealthyNodes");

    // Give the controller several reconcile intervals: no stopped node may be remediated.
    std::thread::sleep(Duration::from_secs(35));
    for n in ["brake-worker-1", "brake-worker-2", "brake-worker-3"] {
        assert!(
            !cluster.unschedulable(n),
            "{n} was cordoned although the safety brake was engaged"
        );
    }
    let status = cluster.remediation_status();
    assert_eq!(status["brake"]["paused"], Value::Bool(true), "{status}");
    for st in status["nodes"].as_array().cloned().unwrap_or_default() {
        assert_eq!(st["stage"], "healthy", "unexpected remediation: {st}");
    }
    assert!(
        cluster
            .events()
            .iter()
            .any(|e| e["reason"] == "RemediationPaused"),
        "missing RemediationPaused event"
    );
    assert!(
        cluster.metrics().contains("tachyk_remediation_paused{"),
        "missing tachyk_remediation_paused metric"
    );

    // tachyk status shows the brake state from the data dir.
    let _ = &cluster.serve;
    let out = Command::new(bin())
        .args(["--data-dir", cluster.data_dir.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("remediation_brake:    paused"),
        "tachyk status output: {stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn single_agent_stopped_is_remediated_without_brake() {
    let mut cluster = Cluster::start(4, &[]);
    cluster.stop_agents(&["brake-worker-2"]);
    let deadline = Instant::now() + Duration::from_secs(90);
    while Instant::now() < deadline {
        if cluster.unschedulable("brake-worker-2") {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        cluster.unschedulable("brake-worker-2"),
        "single failed node was not remediated: {}",
        cluster.remediation_status()
    );
    let status = cluster.remediation_status();
    assert_eq!(status["brake"]["paused"], Value::Bool(false), "{status}");
    for n in ["brake-worker-0", "brake-worker-1", "brake-worker-3"] {
        assert!(!cluster.unschedulable(n), "{n} unexpectedly cordoned");
    }
}
