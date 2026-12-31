//! Failure-domain awareness: local 3-voter multi-process Raft cluster,
//! doctor warnings, and the `tachyk status --format json` schema.

use serde_json::Value;
use std::net::{SocketAddr, TcpListener};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_tachyk")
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

impl Drop for Cluster {
    fn drop(&mut self) {
        if std::thread::panicking() {
            for (i, dir) in self._dirs.iter().enumerate() {
                let log =
                    std::fs::read_to_string(dir.path().join("server-test.log")).unwrap_or_default();
                eprintln!("server {} output:\n{log}", i + 1);
            }
        }
    }
}

fn clean_command() -> Command {
    let mut c = Command::new(bin());
    for name in [
        "TACHYK_DATA_DIR",
        "TACHYK_ADDR",
        "TACHYK_FAILURE_DOMAIN",
        "TACHYK_TLS_CA",
        "TACHYK_TLS_CERT",
        "TACHYK_TLS_KEY",
        "TACHYK_INSECURE_RAFT_PLAINTEXT",
        "TACHYK_RAFT_MTLS",
    ] {
        c.env_remove(name);
    }
    c
}

fn start_cluster(domains: [&str; 3]) -> Cluster {
    start_cluster_with_pki(domains, None)
}

/// Selects ports with the same allocator used by the CI test servers.
/// Those ports are outside the default ephemeral range, so outgoing connections
/// cannot take them before every server has bound its listeners.
fn reserve_test_listeners(count: usize) -> Vec<TcpListener> {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/test-server-ports.sh");
    let mut listeners: Vec<TcpListener> = Vec::with_capacity(count);
    for _ in 0..10 {
        let out = Command::new("bash")
            .arg(&script)
            .arg((count - listeners.len()).to_string())
            .output()
            .expect("run shared test server port allocator");
        assert!(
            out.status.success(),
            "test server port allocation failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        for line in text.lines() {
            let port: u16 = line.parse().expect("test server port");
            // Another parallel test may have reserved the port in the meantime.
            if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
                listeners.push(listener);
            }
        }
        if listeners.len() == count {
            return listeners;
        }
    }
    panic!("could not reserve {count} available test server ports");
}

fn pki_arg(pki: &std::path::Path, name: &str) -> String {
    pki.join(name).to_str().unwrap().to_string()
}

fn start_cluster_with_pki(domains: [&str; 3], pki: Option<&std::path::Path>) -> Cluster {
    // As with the CI test servers, another process can take a selected port
    // before a server binds it. Stop only this test's servers and retry with
    // fresh ports and data directories. Report every other startup failure.
    for attempt in 1..=10 {
        let mut cluster = launch_cluster_with_pki(domains, pki);
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut collision = false;
        loop {
            let mut listening = true;
            let mut exited = false;
            for (proc_, dir) in cluster._procs.iter_mut().zip(&cluster._dirs) {
                let exit = proc_.0.try_wait().unwrap();
                let log =
                    std::fs::read_to_string(dir.path().join("server-test.log")).unwrap_or_default();
                if let Some(status) = exit {
                    exited = true;
                    if !status.success()
                        && !log.contains("tachyk serve listening on")
                        && (log.contains("Address already in use")
                            || log.contains("os error 48") && cfg!(target_os = "macos")
                            || log.contains("os error 10048") && cfg!(windows))
                    {
                        collision = true;
                    }
                } else if !log.contains("tachyk serve listening on") {
                    listening = false;
                }
            }
            if collision || exited {
                break;
            }
            if listening || Instant::now() >= deadline {
                return cluster;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if !collision {
            return cluster;
        }
        eprintln!("test cluster port was taken during startup (attempt {attempt}/10)");
        drop(cluster);
    }
    panic!("test cluster could not bind its ports after 10 attempts");
}

fn launch_cluster_with_pki(domains: [&str; 3], pki: Option<&std::path::Path>) -> Cluster {
    // Hold all listeners until every address is chosen so the ports are distinct.
    let listeners = reserve_test_listeners(6);
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    drop(listeners);
    let api = addrs[..3].to_vec();
    let raft = addrs[3..].to_vec();
    let peers = (0..3)
        .map(|i| format!("{}={}", i + 1, raft[i]))
        .collect::<Vec<_>>()
        .join(",");
    let mut procs = Vec::new();
    let mut dirs = Vec::new();
    for i in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let mut cmd = clean_command();
        if let Some(pki) = pki {
            cmd.args([
                "--tls-cert",
                &pki_arg(pki, "server.crt"),
                "--tls-key",
                &pki_arg(pki, "server.key"),
            ]);
        }
        cmd.args([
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
        ]);
        if pki.is_none() {
            // Local test cluster without certificates; opt in to the plaintext peer transport.
            cmd.arg("--insecure-raft-plaintext");
        }
        cmd.args(["--failure-domain", domains[i]]);
        if let Some(pki) = pki {
            cmd.args(["--tls-client-ca", &pki_arg(pki, "ca.crt"), "--rbac"]);
        }
        let log = std::fs::File::create(dir.path().join("server-test.log")).unwrap();
        let child = cmd
            .stdout(log.try_clone().unwrap())
            .stderr(log)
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
    let out = clean_command().args(args).output().expect("run tachyk");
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

fn assert_servers_running(cluster: &mut Cluster) {
    for (i, proc_) in cluster._procs.iter_mut().enumerate() {
        if let Some(status) = proc_.0.try_wait().unwrap() {
            panic!(
                "server {} exited before publishing member metadata: {status}",
                i + 1
            );
        }
    }
}

/// Waits until every voter has published its member metadata and a leader exists.
fn wait_for_status(cluster: &mut Cluster) -> Value {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut last = Value::Null;
    while Instant::now() < deadline {
        assert_servers_running(cluster);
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
    let mut cluster = start_cluster(["a", "a", "b"]);
    let doc = wait_for_status(&mut cluster);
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
    let mut cluster = start_cluster(["a", "b", "c"]);
    let doc = wait_for_status(&mut cluster);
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
    let mut cluster = start_cluster(["a", "b", "c"]);
    let doc = wait_for_status(&mut cluster);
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

#[test]
fn secured_cluster_records_failure_domains_and_reports_them_over_mtls() {
    let pki = tempfile::tempdir().unwrap();
    let out = pki.path().to_str().unwrap();
    let (ok, _, err) = run(&["cert", "init", "--out", out]);
    assert!(ok, "{err}");
    let mut cluster = start_cluster_with_pki(["a", "a", "b"], Some(pki.path()));
    let ca = pki_arg(pki.path(), "ca.crt");
    let cert = pki_arg(pki.path(), "admin.crt");
    let key = pki_arg(pki.path(), "admin.key");

    for api in &cluster.api.clone() {
        let addr = api.to_string();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let (ok, stdout, stderr) = run(&[
                "--addr",
                &addr,
                "--tls-ca",
                &ca,
                "--tls-cert",
                &cert,
                "--tls-key",
                &key,
                "status",
                "--format",
                "json",
            ]);
            if ok && let Ok(doc) = serde_json::from_str::<Value>(&stdout) {
                let spread = condition(&doc, "VotersSpreadAcrossFailureDomains");
                if spread["reason"] == "FailureDomainHoldsQuorum" {
                    break;
                }
            }
            assert_servers_running(&mut cluster);
            assert!(
                Instant::now() < deadline,
                "secured cluster did not report failure domains: {stdout}{stderr}"
            );
            std::thread::sleep(Duration::from_millis(300));
        }
        let (_, stdout, stderr) = run(&[
            "--addr",
            &addr,
            "--tls-ca",
            &ca,
            "--tls-cert",
            &cert,
            "--tls-key",
            &key,
            "doctor",
            "--format",
            "json",
        ]);
        let doc: Value = serde_json::from_str(&stdout)
            .unwrap_or_else(|e| panic!("doctor json: {e}\nstdout: {stdout}\nstderr: {stderr}"));
        let check = doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "cluster.failure_domains")
            .unwrap_or_else(|| panic!("cluster.failure_domains missing: {doc}"));
        assert_eq!(check["status"], "warn", "{check}");
    }
}

#[test]
fn occupied_raft_address_fails_startup() {
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let raft_addr = occupied.local_addr().unwrap();
    let api = reserve_test_listeners(1)[0].local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("server-test.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let mut child = Proc(
        clean_command()
            .args([
                "--data-dir",
                dir.path().to_str().unwrap(),
                "serve",
                "--listen",
                &api.to_string(),
                "--node-id",
                "1",
                "--raft-addr",
                &raft_addr.to_string(),
                "--peers",
                &format!("1={raft_addr}"),
                "--failure-domain",
                "a",
            ])
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .expect("spawn tachyk serve"),
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "server kept running without a Raft listener:\n{}",
            std::fs::read_to_string(&log_path).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(!status.success(), "{log}");
    assert!(
        log.contains(&format!("cannot bind Raft listener on {raft_addr}")),
        "{log}"
    );
    assert!(!log.contains("tachyk serve listening on"), "{log}");
}

#[test]
fn occupied_raft_address_fails_startup_with_mtls() {
    let pki = tempfile::tempdir().unwrap();
    let (ok, _, err) = run(&["cert", "init", "--out", pki.path().to_str().unwrap()]);
    assert!(ok, "{err}");
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let raft_addr = occupied.local_addr().unwrap();
    let reserved = reserve_test_listeners(2);
    let api = reserved[0].local_addr().unwrap();
    let peer = reserved[1].local_addr().unwrap();
    drop(reserved);

    for secure in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("server-test.log");
        let log = std::fs::File::create(&log_path).unwrap();
        let mut cmd = clean_command();
        cmd.args(["--data-dir", dir.path().to_str().unwrap()]);
        if secure {
            cmd.args([
                "--tls-cert",
                &pki_arg(pki.path(), "server.crt"),
                "--tls-key",
                &pki_arg(pki.path(), "server.key"),
                "--tls-ca",
                &pki_arg(pki.path(), "ca.crt"),
            ]);
        }
        cmd.args([
            "serve",
            "--listen",
            &api.to_string(),
            "--node-id",
            "1",
            "--raft-addr",
            &raft_addr.to_string(),
            "--peers",
            &format!("1={raft_addr},2={peer}"),
        ]);
        if secure {
            cmd.args(["--tls-client-ca", &pki_arg(pki.path(), "ca.crt")]);
        }
        let mut child = Proc(
            cmd.stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .expect("spawn tachyk serve"),
        );
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "server kept running after refused Raft startup:\n{}",
                std::fs::read_to_string(&log_path).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        let log = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(!status.success(), "{log}");
        let expected = if secure {
            format!("cannot bind Raft listener on {raft_addr}")
        } else {
            "Raft peer RPCs require mutual TLS".to_string()
        };
        assert!(log.contains(&expected), "{log}");
        assert!(!log.contains("tachyk serve listening on"), "{log}");
        assert!(!log.contains("WARNING: --insecure-raft-plaintext"), "{log}");
    }
}
