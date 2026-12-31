use bytes::Bytes;
use std::collections::{HashMap, HashSet};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tachyk_api::{Client, Endpoint};
use tempfile::TempDir;
use tokio::sync::Mutex;

#[test]
fn cli_end_to_end_put_get_list_delete_status() {
    let dir = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_tachyk");

    let run = |args: &[&str]| {
        Command::new(bin)
            .arg("--data-dir")
            .arg(dir.path())
            .args(args)
            .output()
            .expect("run tachyk")
    };

    let out = run(&["put", "pods/web-1", "running"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("OK key=pods/web-1 rev=1"));

    let out = run(&["put", "pods/api-1", "ready"]);
    assert!(out.status.success());

    let out = run(&["get", "pods/web-1"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("running"));

    let out = run(&["list", "pods/"]);
    assert!(out.status.success());
    let list_out = String::from_utf8_lossy(&out.stdout);
    assert!(list_out.contains("pods/api-1"));
    assert!(list_out.contains("pods/web-1"));
    assert!(list_out.contains("2 entries"));

    let out = run(&["delete", "pods/api-1"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("DELETED"));

    let out = run(&["status"]);
    assert!(out.status.success());
    let st_out = String::from_utf8_lossy(&out.stdout);
    assert!(st_out.contains("live_keys:            1"));
    assert!(st_out.contains("durable_revision:     3"));
}

/// Spawns a real `tachyk serve` child process, drives 4 concurrent clients sending FLAG_DURABLE
/// puts over UDS, sends SIGKILL while writes are in flight, restarts `tachyk serve`, and verifies
/// 0 lost durably acknowledged client writes.
#[tokio::test]
async fn cli_sigkill_serve_under_durable_client_writes_zero_data_loss() {
    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let sock_path = dir.path().join("tachyk.sock");
    let listen_arg = format!("unix://{}", sock_path.display());
    let endpoint = Endpoint::Unix(sock_path.clone());
    let bin = env!("CARGO_BIN_EXE_tachyk");

    let mut srv1 = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["serve", "--listen", &listen_arg])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn tachyk serve");

    // Wait for server socket to accept connections
    let mut ready = false;
    for _ in 0..50 {
        if let Ok(mut c) = Client::connect(&endpoint).await
            && c.ping().await.is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ready, "tachyk serve did not become ready");

    // 4 concurrent clients writing durable entries while recording every server-acked write
    let acked: Arc<Mutex<HashMap<String, (u64, String)>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut tasks = Vec::new();
    for cid in 0..4u32 {
        let ep = endpoint.clone();
        let ack_ref = Arc::clone(&acked);
        tasks.push(tokio::spawn(async move {
            let Ok(mut cli) = Client::connect(&ep).await else {
                return;
            };
            let mut seq = 0u64;
            loop {
                let k = format!("srv/c{cid}/k{:03}", seq % 32);
                let v = format!("val-{cid}-{seq}");
                match cli.put(k.as_bytes(), v.as_bytes(), true).await {
                    Ok((rev, _dur)) => {
                        let mut map = ack_ref.lock().await;
                        let entry = map.entry(k).or_insert((0, String::new()));
                        if rev > entry.0 {
                            *entry = (rev, v);
                        }
                        seq += 1;
                    }
                    Err(_) => break,
                }
            }
        }));
    }

    // Let concurrent durable writes run, then hard-SIGKILL the server mid-load!
    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = srv1.kill();
    let status = srv1.wait().expect("wait killed tachyk serve");
    assert!(!status.success(), "server must exit via SIGKILL");

    for t in tasks {
        let _ = t.await;
    }

    let expected = acked.lock().await.clone();
    assert!(
        !expected.is_empty(),
        "expected durable client writes before SIGKILL"
    );

    // Restart tachyk serve against the same data_dir and verify 0 lost acknowledged writes
    let mut srv2 = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args(["serve", "--listen", &listen_arg])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("restart tachyk serve");

    let mut ready2 = false;
    for _ in 0..50 {
        if let Ok(mut c) = Client::connect(&endpoint).await
            && c.ping().await.is_ok()
        {
            ready2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ready2, "restarted tachyk serve did not become ready");

    let mut verify_cli = Client::connect(&endpoint).await.unwrap();
    for (k, (ack_rev, ack_val)) in &expected {
        let got = verify_cli
            .get(k.as_bytes())
            .await
            .unwrap()
            .unwrap_or_else(|| {
                panic!("durably acked key {k} (rev {ack_rev}) lost after server SIGKILL!")
            });
        assert!(
            got.mod_revision >= *ack_rev,
            "key {k} regressed from {ack_rev} to {}",
            got.mod_revision
        );
        if got.mod_revision == *ack_rev {
            assert_eq!(got.value, Bytes::from(ack_val.clone()));
        }
    }

    // Clean shutdown of restarted test server
    let _ = srv2.kill();
    let _ = srv2.wait();
}

/// Hardening Test 2: Repeated SIGKILL of `tachyk serve --scheduler --durable-bindings`
/// mid-scheduling across 5 crash-restart cycles while Pending Pods stream in.
/// Asserts 0 lost durably acknowledged pods, 0 duplicate pods, 0 resource overcommits,
/// and 100% of remaining Pending Pods finish scheduling cleanly after final restart.
#[tokio::test]
async fn cli_hardening_repeated_sigkill_mid_scheduling_zero_overcommit() {
    use std::collections::{BTreeMap, HashSet};
    use tachyk_scheduler::{Node, Pod, PodPhase, node_key, now_ns, verify_no_overcommit};
    use tachyk_store::{Store, StoreConfig};

    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let sock_path = dir.path().join("sched.sock");
    let listen_arg = format!("unix://{}", sock_path.display());
    let endpoint = Endpoint::Unix(sock_path.clone());
    let bin = env!("CARGO_BIN_EXE_tachyk");

    // Pre-seed 20 Ready Nodes directly in store
    {
        let store = Store::open(&data_dir, StoreConfig::default()).unwrap();
        for i in 0..20u32 {
            let n = Node {
                name: format!("k-node-{i:02}"),
                cpu_capacity_millis: 16_000,
                mem_capacity_mib: 32_768,
                cpu_allocatable_millis: 16_000,
                mem_allocatable_mib: 32_768,
                labels: BTreeMap::new(),
                taints: Vec::new(),
                ready: true,
                extended_allocatable: Default::default(),
            };
            store.put(node_key(&n.name), n.encode()).unwrap();
        }
        store.flush().unwrap();
    }

    let mut acked_pods: HashSet<String> = HashSet::new();
    let mut seq = 0u32;

    for cycle in 0..5u32 {
        let mut srv = Command::new(bin)
            .arg("--data-dir")
            .arg(&data_dir)
            .args([
                "serve",
                "--listen",
                &listen_arg,
                "--scheduler",
                "--durable-bindings",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn tachyk serve --scheduler");

        let mut ready = false;
        for _ in 0..50 {
            if let Ok(mut c) = Client::connect(&endpoint).await
                && c.ping().await.is_ok()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(ready, "cycle {cycle}: server not ready");

        let mut cli = Client::connect(&endpoint).await.unwrap();
        for _ in 0..40 {
            let pod = Pod {
                namespace: "killtest".into(),
                name: format!("p-{seq:04}"),
                owner_deployment: None,
                cpu_millis: 200,
                mem_mib: 256,
                priority: (seq % 5) as i32,
                node_selector: BTreeMap::new(),
                tolerations: Vec::new(),
                phase: PodPhase::Pending,
                node_name: None,
                created_at_ns: now_ns(),
                scheduled_at_ns: 0,
                ..Pod::default()
            };
            let k = pod.key();
            if cli.put(k.as_bytes(), &pod.encode(), true).await.is_ok() {
                acked_pods.insert(k);
                seq += 1;
            }
        }

        // Hard SIGKILL while scheduler is actively binding pods!
        let _ = srv.kill();
        let st = srv.wait().expect("wait killed server");
        assert!(!st.success(), "cycle {cycle}: expected SIGKILL exit");

        // Verify store directly after SIGKILL: 0 lost acked pods & 0 overcommits
        let store = Store::open(&data_dir, StoreConfig::default()).unwrap();
        verify_no_overcommit(&store).unwrap_or_else(|e| panic!("cycle {cycle}: {e}"));
        for k in &acked_pods {
            assert!(
                store.get(k.as_bytes()).is_some(),
                "cycle {cycle}: durably acked pod {k} lost after SIGKILL"
            );
        }
    }

    // Final restart: allow scheduler to finish placing all remaining Pending Pods
    let mut final_srv = Command::new(bin)
        .arg("--data-dir")
        .arg(&data_dir)
        .args([
            "serve",
            "--listen",
            &listen_arg,
            "--scheduler",
            "--durable-bindings",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn final tachyk serve --scheduler");

    let mut ready = false;
    for _ in 0..50 {
        if let Ok(mut c) = Client::connect(&endpoint).await
            && c.ping().await.is_ok()
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ready, "final server not ready");

    let mut cli = Client::connect(&endpoint).await.unwrap();
    let mut all_scheduled = false;
    for _ in 0..100 {
        let entries = cli.list_prefix(b"pods/killtest/").await.unwrap();
        let sched_cnt = entries
            .iter()
            .filter(|e| Pod::decode(&e.value).unwrap().phase == PodPhase::Scheduled)
            .count();
        if entries.len() == acked_pods.len() && sched_cnt == acked_pods.len() {
            all_scheduled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        all_scheduled,
        "expected all {} pods to finish scheduling after recovery",
        acked_pods.len()
    );

    let _ = final_srv.kill();
    let _ = final_srv.wait();

    // Final offline invariant check
    let store = Store::open(&data_dir, StoreConfig::default()).unwrap();
    let summary = verify_no_overcommit(&store).unwrap();
    assert_eq!(summary.scheduled_pods, acked_pods.len());
    assert_eq!(summary.pending_pods, 0);
}

#[test]
fn cli_hardening_agent_sigkill_kills_children_and_recovers_on_restart() {
    use tachyk_scheduler::{Pod, PodPhase, PodRuntimeSpec, RestartPolicy, now_ns};

    let dir = TempDir::new().unwrap();
    let work = TempDir::new().unwrap();
    let sock = dir.path().join("agent-crash.sock");
    let addr = format!("unix://{}", sock.display());

    // Start tachyk serve --scheduler
    let mut server = Command::new(env!("CARGO_BIN_EXE_tachyk"))
        .args([
            "--data-dir",
            dir.path().to_str().unwrap(),
            "serve",
            "--listen",
            &addr,
            "--scheduler",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // Start tachyk agent subprocess
    let mut agent = Command::new(env!("CARGO_BIN_EXE_tachyk"))
        .args([
            "--addr",
            &addr,
            "agent",
            "--node",
            "node-crash",
            "--runtime",
            "sandbox",
            "--work-dir",
            work.path().to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    std::thread::sleep(Duration::from_millis(200));

    let rt = tokio::runtime::Runtime::new().unwrap();
    let ep = tachyk_api::Endpoint::Unix(sock.clone());

    // Submit a long-running sleep pod
    let sleeper = Pod {
        namespace: "default".to_string(),
        name: "crash-sleeper".to_string(),
        cpu_millis: 100,
        mem_mib: 64,
        phase: PodPhase::Pending,
        created_at_ns: now_ns(),
        runtime_spec: PodRuntimeSpec {
            command: vec!["/bin/sleep".to_string()],
            args: vec!["300".to_string()],
            env: std::collections::BTreeMap::new(),
            restart_policy: RestartPolicy::Never,
        },
        ..Pod::default()
    };
    let sleeper_key = sleeper.key();
    let child_pid = rt.block_on(async {
        let mut cli = tachyk_api::Client::connect(&ep).await.unwrap();
        cli.put(sleeper_key.as_bytes(), &sleeper.encode(), false)
            .await
            .unwrap();
        for _ in 0..100 {
            if let Some(e) = cli.get(sleeper_key.as_bytes()).await.unwrap()
                && let Ok(p) = Pod::decode(&e.value)
                && p.phase == PodPhase::Running
                && let Some(pid) = p.runtime_status.pid
            {
                return pid;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("sleeper pod never reached Running");
    });

    // SIGKILL the Node-Agent! PR_SET_PDEATHSIG(SIGKILL) must reap the sleeper child too.
    agent.kill().unwrap();
    let _ = agent.wait();

    let mut child_dead = false;
    for _ in 0..50 {
        let alive = unsafe { libc::kill(child_pid as i32, 0) == 0 };
        if !alive {
            child_dead = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        child_dead,
        "child pid {child_pid} leaked after agent SIGKILL!"
    );

    // Delete sleeper & submit a recovery pod while agent is down, then restart agent
    let recovery_pod = Pod {
        namespace: "default".to_string(),
        name: "post-crash-ok".to_string(),
        cpu_millis: 50,
        mem_mib: 32,
        phase: PodPhase::Pending,
        created_at_ns: now_ns(),
        runtime_spec: PodRuntimeSpec {
            command: vec!["/bin/true".to_string()],
            args: Vec::new(),
            env: std::collections::BTreeMap::new(),
            restart_policy: RestartPolicy::Never,
        },
        ..Pod::default()
    };
    let rec_key = recovery_pod.key();
    rt.block_on(async {
        let mut cli = tachyk_api::Client::connect(&ep).await.unwrap();
        let _ = cli.delete(sleeper_key.as_bytes(), false).await;
        cli.put(rec_key.as_bytes(), &recovery_pod.encode(), false)
            .await
            .unwrap();
    });

    // Restart agent and confirm it reconciles & completes post-crash-ok!
    let mut agent2 = Command::new(env!("CARGO_BIN_EXE_tachyk"))
        .args([
            "--addr",
            &addr,
            "agent",
            "--node",
            "node-crash",
            "--runtime",
            "sandbox",
            "--work-dir",
            work.path().to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let succeeded = rt.block_on(async {
        let mut cli = tachyk_api::Client::connect(&ep).await.unwrap();
        for _ in 0..100 {
            if let Some(e) = cli.get(rec_key.as_bytes()).await.unwrap()
                && let Ok(p) = Pod::decode(&e.value)
                && p.phase == PodPhase::Succeeded
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        false
    });
    assert!(succeeded, "restarted agent did not complete recovery pod");

    agent2.kill().unwrap();
    let _ = agent2.wait();
    server.kill().unwrap();
    let _ = server.wait();
}

// Allocate outside the kernel's ephemeral range on Linux so that outgoing
// connections are less likely to claim a port before the server binds it.
fn allocate_cluster_ports() -> [u16; 6] {
    let ephemeral = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| {
            let mut parts = s.split_whitespace();
            Some((
                parts.next()?.parse::<u16>().ok()?,
                parts.next()?.parse::<u16>().ok()?,
            ))
        });
    let mut listeners = Vec::new();
    if let Some((low, high)) = ephemeral {
        let candidates: Vec<u16> = (10_000..60_000).filter(|p| *p < low || *p > high).collect();
        if !candidates.is_empty() {
            let seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos() as usize)
                .wrapping_add(std::process::id() as usize);
            for offset in 0..candidates.len() {
                let port = candidates[(seed % candidates.len() + offset) % candidates.len()];
                if let Ok(listener) = std::net::TcpListener::bind(("127.0.0.1", port)) {
                    listeners.push(listener);
                }
                if listeners.len() == 6 {
                    break;
                }
            }
        }
    }
    while listeners.len() < 6 {
        listeners.push(std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    }
    // All listeners remain open until every port has been selected, so no two
    // listeners in this cluster can receive the same port.
    std::array::from_fn(|i| listeners[i].local_addr().unwrap().port())
}

struct FailoverProcesses {
    nodes: Vec<Option<std::process::Child>>,
    logs: Vec<std::path::PathBuf>,
}

impl std::ops::Deref for FailoverProcesses {
    type Target = Vec<Option<std::process::Child>>;
    fn deref(&self) -> &Self::Target {
        &self.nodes
    }
}

impl std::ops::DerefMut for FailoverProcesses {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.nodes
    }
}

impl FailoverProcesses {
    fn check_running(&mut self) {
        for (i, node) in self.nodes.iter_mut().enumerate() {
            if let Some(p) = node
                && let Some(status) = p.try_wait().unwrap()
            {
                panic!("node {} exited unexpectedly: {status}", i + 1);
            }
        }
    }
}

impl Drop for FailoverProcesses {
    fn drop(&mut self) {
        let failed = std::thread::panicking();
        for (i, node) in self.nodes.iter_mut().enumerate() {
            if failed {
                if let Some(p) = node {
                    eprintln!("node {} process status: {:?}", i + 1, p.try_wait());
                }
                let log = std::fs::read(&self.logs[i]).unwrap_or_default();
                let log = String::from_utf8_lossy(&log);
                let chars: Vec<char> = log.chars().collect();
                let tail: String = chars[chars.len().saturating_sub(8000)..].iter().collect();
                eprintln!("node {} log:\n{tail}", i + 1);
            }
            if let Some(p) = node {
                let _ = p.kill();
                let _ = p.wait();
            }
        }
    }
}

fn reports_leader(status: &str, idx: usize) -> bool {
    let fields: Vec<&str> = status.split_whitespace().collect();
    fields.contains(&"role=leader") && fields.contains(&format!("node_id={}", idx + 1).as_str())
}

async fn read_node_status(ep: &Endpoint, timeout: Duration) -> Option<String> {
    tokio::time::timeout(timeout, async {
        let mut cli = Client::connect(ep).await.ok()?;
        cli.cluster_status().await.ok()
    })
    .await
    .ok()
    .flatten()
}

async fn wait_for_cluster_leader(
    eps: &[Endpoint],
    procs: &mut FailoverProcesses,
    skip: Option<usize>,
    failure: &str,
) -> usize {
    let deadline = std::time::Instant::now() + Duration::from_secs(45);
    let mut last = vec![String::from("unavailable"); eps.len()];
    loop {
        procs.check_running();
        for (i, ep) in eps.iter().enumerate() {
            if Some(i) == skip {
                continue;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                panic!("{failure}; last status: {last:?}");
            }
            if let Some(st) = read_node_status(ep, remaining.min(Duration::from_secs(1))).await {
                if reports_leader(&st, i) {
                    procs.check_running();
                    return i;
                }
                last[i] = st;
            } else {
                last[i] = String::from("unavailable");
            }
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            panic!("{failure}; last status: {last:?}");
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(50))).await;
    }
}

#[test]
fn cli_hardening_3node_leader_sigkill_under_live_load_zero_data_loss() {
    let dirs = [
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
        TempDir::new().unwrap(),
    ];
    let ports = allocate_cluster_ports();
    let api_ports = [ports[0], ports[1], ports[2]];
    let raft_ports = [ports[3], ports[4], ports[5]];
    let logs: Vec<std::path::PathBuf> = dirs
        .iter()
        .map(|d| d.path().join("failover-test.log"))
        .collect();
    let peers_arg = format!(
        "1=127.0.0.1:{},2=127.0.0.1:{},3=127.0.0.1:{}",
        raft_ports[0], raft_ports[1], raft_ports[2]
    );

    let spawn_node = |idx: usize| {
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&logs[idx])
            .unwrap();
        Command::new(env!("CARGO_BIN_EXE_tachyk"))
            .args([
                "--data-dir",
                dirs[idx].path().to_str().unwrap(),
                "serve",
                "--listen",
                &format!("127.0.0.1:{}", api_ports[idx]),
                "--node-id",
                &(idx + 1).to_string(),
                "--raft-addr",
                &format!("127.0.0.1:{}", raft_ports[idx]),
                "--peers",
                &peers_arg,
                "--insecure-raft-plaintext",
            ])
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap()
    };

    // Declared after the data directories so that every exit path, including
    // panics, stops the servers and reports their logs before removing data.
    let mut procs = FailoverProcesses {
        nodes: vec![None, None, None],
        logs: logs.clone(),
    };
    for i in 0..3 {
        procs[i] = Some(spawn_node(i));
    }
    let eps: Vec<Endpoint> = api_ports
        .iter()
        .map(|p| Endpoint::Tcp(format!("127.0.0.1:{p}").parse().unwrap()))
        .collect();

    let rt = tokio::runtime::Runtime::new().unwrap();

    // Helper: commit a durable write with bounded retry across live nodes so slow CI runners
    // tolerate transient election/forwarding blips without weakening the zero-data-loss oracle.
    async fn put_durable_with_retry(
        eps: &[Endpoint],
        skip_idx: Option<usize>,
        preferred_idx: usize,
        key: &[u8],
        val: &[u8],
    ) {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut last_err = String::new();
        while std::time::Instant::now() < deadline {
            let order: Vec<usize> = std::iter::once(preferred_idx)
                .chain((0..eps.len()).filter(|&i| i != preferred_idx))
                .filter(|&i| Some(i) != skip_idx)
                .collect();
            for idx in order {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let attempt = async {
                    let mut cli = Client::connect(&eps[idx])
                        .await
                        .map_err(|e| format!("node {idx} connect: {e}"))?;
                    cli.put(key, val, true)
                        .await
                        .map(|_| ())
                        .map_err(|e| format!("node {idx} put: {e}"))
                };
                match tokio::time::timeout(remaining.min(Duration::from_secs(3)), attempt).await {
                    Ok(Ok(())) => return,
                    Ok(Err(e)) => last_err = e,
                    Err(_) => last_err = format!("node {idx} durable put timed out"),
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "durable put for key '{}' failed after retries: {last_err}",
            String::from_utf8_lossy(key)
        );
    }

    // Wait for a leader to be elected, allowing for busy CI runners.
    let leader_idx = rt.block_on(wait_for_cluster_leader(
        &eps,
        &mut procs,
        None,
        "3-node cluster failed to elect a leader",
    ));

    // External oracle records every ACKed durable write
    let oracle: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));

    // Phase 1: commit 50 durable writes before SIGKILL
    rt.block_on(async {
        for i in 0..50usize {
            let k = format!("pre/{i:03}");
            let v = format!("val-{i:03}");
            put_durable_with_retry(&eps, None, leader_idx, k.as_bytes(), v.as_bytes()).await;
            oracle.lock().await.insert(k, v);
        }
    });

    // SIGKILL the live leader!
    if let Some(mut p) = procs[leader_idx].take() {
        p.kill().unwrap();
        let _ = p.wait();
    }
    // Remaining 2 nodes must elect a new leader automatically & commit post-failover writes
    let new_leader = rt.block_on(wait_for_cluster_leader(
        &eps,
        &mut procs,
        Some(leader_idx),
        "remaining 2 nodes failed to elect new leader after SIGKILL",
    ));
    assert_ne!(new_leader, leader_idx);

    rt.block_on(async {
        for i in 0..50usize {
            let k = format!("post/{i:03}");
            let v = format!("post-val-{i:03}");
            put_durable_with_retry(
                &eps,
                Some(leader_idx),
                new_leader,
                k.as_bytes(),
                v.as_bytes(),
            )
            .await;
            oracle.lock().await.insert(k, v);
        }
    });

    // Restart former leader and verify it catches up to 100% of oracle keys (0 data loss!)
    procs[leader_idx] = Some(spawn_node(leader_idx));
    rt.block_on(async {
        let expected = oracle.lock().await.clone();
        assert_eq!(expected.len(), 100);
        // Wait until every node has caught up, then verify the same oracle again.
        let deadline = std::time::Instant::now() + Duration::from_secs(45);
        loop {
            procs.check_running();
            let mut converged = true;
            'nodes: for ep in &eps {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                let check = async {
                    let Ok(mut cli) = Client::connect(ep).await else {
                        return false;
                    };
                    for (k, v) in &expected {
                        match cli.get(k.as_bytes()).await {
                            Ok(Some(got)) if got.value.as_ref() == v.as_bytes() => {}
                            _ => return false,
                        }
                    }
                    true
                };
                if !tokio::time::timeout(remaining.min(Duration::from_secs(3)), check)
                    .await
                    .unwrap_or(false)
                {
                    converged = false;
                    break 'nodes;
                }
            }
            if converged || std::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Verify ALL 3 nodes match the external oracle 100%
        for (i, ep) in eps.iter().enumerate() {
            let mut cli = Client::connect(ep).await.unwrap();
            for (k, v) in &expected {
                let got = cli
                    .get(k.as_bytes())
                    .await
                    .unwrap()
                    .unwrap_or_else(|| panic!("node {} missing committed key {k}", i + 1));
                assert_eq!(got.value, Bytes::from(v.clone()));
            }
        }
    });

    procs.check_running();
    drop(procs);
}

#[test]
fn failover_test_allocates_distinct_ports_and_checks_leader_identity() {
    let ports = allocate_cluster_ports();
    let unique: HashSet<u16> = ports.into_iter().collect();
    assert_eq!(unique.len(), 6);
    assert!(!unique.contains(&0));
    assert!(reports_leader("mode=raft node_id=2 role=leader term=3", 1));
    assert!(!reports_leader(
        "mode=raft node_id=2 role=follower term=3",
        1
    ));
    assert!(!reports_leader("mode=raft node_id=1 role=leader term=3", 1));
}

#[test]
fn cli_bench_json_and_join_help() {
    let bin = env!("CARGO_BIN_EXE_tachyk");

    let bench_out = Command::new(bin)
        .args([
            "bench",
            "--ops",
            "200",
            "--threads",
            "2",
            "--durable-ops",
            "20",
            "--baseline-ops",
            "5",
            "--json",
        ])
        .output()
        .expect("run tachyk bench --json");
    assert!(
        bench_out.status.success(),
        "bench --json failed: {}",
        String::from_utf8_lossy(&bench_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&bench_out.stdout);
    assert!(
        stdout.trim_start().starts_with('{'),
        "expected pure JSON: {stdout}"
    );
    assert!(stdout.contains("watch_fanout"));
    assert!(stdout.contains("pod_scheduling"));
    assert!(stdout.contains("\"rss_mib\""));

    let join_help = Command::new(bin)
        .args(["join", "--help"])
        .output()
        .expect("run tachyk join --help");
    assert!(join_help.status.success());
    let help_text = String::from_utf8_lossy(&join_help.stdout);
    assert!(help_text.contains("--url"));
    assert!(help_text.contains("--token"));
    assert!(help_text.contains("--node-ip"));
}
