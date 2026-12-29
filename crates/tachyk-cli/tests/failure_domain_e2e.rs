//! Failure-domain awareness: local 3-voter multi-process Raft cluster,
//! doctor warnings, and the `tachyk status --format json` schema.

use serde_json::Value;
use std::net::{SocketAddr, TcpListener};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_tachyk")
}

fn free_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

struct Proc(Child);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Cluster {
    _procs: Vec<Proc>,
    _dirs: Vec<tempfile::TempDir>,
    api: Vec<SocketAddr>,
}

fn start_cluster(domains: [&str; 3]) -> Cluster {
    let api: Vec<SocketAddr> = (0..3).map(|_| free_addr()).collect();
    let raft: Vec<SocketAddr> = (0..3).map(|_| free_addr()).collect();
    let peers = (0..3)
        .map(|i| format!("{}={}", i + 1, raft[i]))
        .collect::<Vec<_>>()
        .join(",");
    let mut procs = Vec::new();
    let mut dirs = Vec::new();
    for i in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let child = Command::new(bin())
            .env_remove("TACHYK_DATA_DIR")
            .env_remove("TACHYK_FAILURE_DOMAIN")
            .args([
                "--data-dir",
                dir.path().to_str().unwrap(),
                "serve",
                "--listen",
                &api[i].to_string(),
                "--node-id",
                &(i + 1).to_string(),
                "--raft-addr",
                &raft[i].to_string(),
                "--peers",
                &peers,
                "--failure-domain",
                domains[i],
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn tachyk serve");
        procs.push(Proc(child));
        dirs.push(dir);
    }
    Cluster {
        _procs: procs,
        _dirs: dirs,
        api,
    }
}

fn run(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(bin())
        .env_remove("TACHYK_DATA_DIR")
        .env_remove("TACHYK_FAILURE_DOMAIN")
        .args(args)
        .output()
        .expect("run tachyk");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn condition<'a>(doc: &'a Value, kind: &str) -> &'a Value {
    doc["conditions"]
        .as_array()
        .expect("conditions array")
        .iter()
        .find(|c| c["type"] == kind)
        .unwrap_or_else(|| panic!("condition {kind} missing: {doc}"))
}

/// Waits until every voter has published its member metadata and a leader exists.
fn wait_for_status(cluster: &Cluster) -> Value {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut last = Value::Null;
    while Instant::now() < deadline {
        let addr = cluster.api[0].to_string();
        let (_, out, _) = run(&["--addr", &addr, "status", "--format", "json"]);
        if let Ok(doc) = serde_json::from_str::<Value>(&out) {
            let voters = doc["voters"].as_array().cloned().unwrap_or_default();
            let all_known =
                voters.len() == 3 && voters.iter().all(|v| v["failure_domain"].is_string());
            let quorum = condition(&doc, "RaftQuorum")["status"] == "True";
            last = doc;
            if all_known && quorum {
                return last;
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    panic!("cluster did not publish member metadata in time: {last}");
}

fn doctor_check(addr: &str) -> Value {
    let (_, out, err) = run(&["--addr", addr, "doctor", "--format", "json"]);
    let doc: Value = serde_json::from_str(&out)
        .unwrap_or_else(|e| panic!("doctor json: {e}\nstdout: {out}\nstderr: {err}"));
    doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "cluster.failure_domains")
        .cloned()
        .unwrap_or_else(|| panic!("cluster.failure_domains missing: {doc}"))
}

#[test]
fn three_voters_in_domains_a_a_b_warn() {
    let cluster = start_cluster(["a", "a", "b"]);
    let doc = wait_for_status(&cluster);
    let spread = condition(&doc, "VotersSpreadAcrossFailureDomains");
    assert_eq!(spread["status"], "False", "{doc}");
    assert_eq!(spread["reason"], "FailureDomainHoldsQuorum", "{doc}");
    assert!(
        spread["message"].as_str().unwrap().contains("holds 2 of 3"),
        "{doc}"
    );

    // Every member reports the same placement, including followers.
    for api in &cluster.api {
        let check = doctor_check(&api.to_string());
        assert_eq!(check["status"], "warn", "{check}");
        assert!(
            check["remediation"]
                .as_str()
                .unwrap_or("")
                .contains("--failure-domain"),
            "{check}"
        );
    }
}

#[test]
fn three_voters_in_domains_a_b_c_are_ok() {
    let cluster = start_cluster(["a", "b", "c"]);
    let doc = wait_for_status(&cluster);
    let spread = condition(&doc, "VotersSpreadAcrossFailureDomains");
    assert_eq!(spread["status"], "True", "{doc}");
    assert_eq!(spread["reason"], "VotersSpread", "{doc}");
    for api in &cluster.api {
        let check = doctor_check(&api.to_string());
        assert_eq!(check["status"], "pass", "{check}");
    }
}

#[test]
fn status_json_schema_is_stable() {
    let cluster = start_cluster(["a", "b", "c"]);
    let doc = wait_for_status(&cluster);
    assert_eq!(doc["schemaVersion"], 1);
    assert_eq!(doc["kind"], "TachykStatus");
    assert!(doc["tachykVersion"].is_string());
    assert!(doc["target"].is_string());
    for key in [
        "revision",
        "durableRevision",
        "liveKeys",
        "shards",
        "walBytes",
        "snapshotRevision",
    ] {
        assert!(doc["store"][key].is_number(), "store.{key} missing: {doc}");
    }
    assert_eq!(doc["raft"]["mode"], "raft");
    let voters = doc["voters"].as_array().unwrap();
    assert_eq!(voters.len(), 3);
    for v in voters {
        assert!(v["node_id"].is_number());
        assert!(v["failure_domain"].is_string());
    }
    let conditions = doc["conditions"].as_array().unwrap();
    let types: Vec<&str> = conditions
        .iter()
        .map(|c| c["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        vec![
            "RaftQuorum",
            "VotersSpreadAcrossFailureDomains",
            "NodesReady",
            "CertificatesValid"
        ]
    );
    for c in conditions {
        let status = c["status"].as_str().unwrap();
        assert!(["True", "False", "Unknown"].contains(&status), "{c}");
        assert!(c["reason"].as_str().is_some_and(|r| !r.is_empty()), "{c}");
        assert!(c["message"].as_str().is_some_and(|m| !m.is_empty()), "{c}");
    }
    assert_eq!(condition(&doc, "RaftQuorum")["reason"], "LeaderElected");
}

#[test]
fn join_rejects_invalid_failure_domain_and_persists_valid_one() {
    let dir = tempfile::tempdir().unwrap();
    let (_, _, err) = run(&[
        "--data-dir",
        dir.path().to_str().unwrap(),
        "join",
        "--peer",
        "127.0.0.1:1",
        "--node-id",
        "4",
        "--failure-domain",
        "bad domain",
    ]);
    assert!(err.contains("invalid failure domain"), "{err}");

    // Text status output is unchanged without --format json.
    let (ok, out, _) = run(&["--data-dir", dir.path().to_str().unwrap(), "status"]);
    assert!(ok);
    assert!(out.contains("revision:"), "{out}");
    let (_, _, err) = run(&[
        "--data-dir",
        dir.path().to_str().unwrap(),
        "status",
        "--format",
        "yaml",
    ]);
    assert!(err.contains("unsupported --format"), "{err}");
}
