use base64::Engine as _;
use std::fs;
use std::io::{Read, Seek};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tachyk_api::{Client, Endpoint};
use tachyk_security::{
    CLUSTER_CA_ROTATION_STATE_KEY, CaRotationPhase, CaRotationState, CaRotationStatusReport,
    CertRotator, build_client_tls_config, build_reloadable_client_tls_config, parse_ca_bundle_pem,
};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;

struct NodeLogs {
    stdout: PathBuf,
    stderr: PathBuf,
}

// These leases remain held after the allocation listeners are released and
// until the cluster processes have stopped. They prevent concurrent instances
// of this test on the same Linux host from selecting the same ports.
struct PortLease {
    #[cfg(target_os = "linux")]
    _lock: std::os::unix::net::UnixListener,
}

impl PortLease {
    fn acquire(port: u16) -> Option<Self> {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            let name = format!("tachyk-ca-rotation-e2e-port-{port}");
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(name).unwrap();
            std::os::unix::net::UnixListener::bind_addr(&addr)
                .ok()
                .map(|_lock| Self { _lock })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = port;
            Some(Self {})
        }
    }
}

struct ChildGuard {
    children: Vec<Child>,
    logs: Vec<NodeLogs>,
    port_leases: Vec<PortLease>,
}

impl ChildGuard {
    fn new() -> Self {
        Self {
            children: Vec::new(),
            logs: Vec::new(),
            port_leases: Vec::new(),
        }
    }

    fn startup_port_collision(&mut self) -> bool {
        let mut collisions = 0;
        for (i, child) in self.children.iter_mut().enumerate() {
            match child.try_wait() {
                Ok(None) => {}
                Ok(Some(status)) if !status.success() => {
                    let error = fs::read_to_string(&self.logs[i].stderr).unwrap_or_default();
                    if error.lines().any(|line| {
                        line.starts_with("error:") && line.contains("Address already in use")
                    }) {
                        collisions += 1;
                    } else {
                        return false;
                    }
                }
                _ => return false,
            }
        }
        collisions > 0
    }

    // A Raft listener bind failure can leave the API process running, so
    // inspect socket ownership as well as process exit status.
    fn foreign_port(&self, api: &[SocketAddr; 3], raft: &[SocketAddr; 3]) -> Option<SocketAddr> {
        #[cfg(target_os = "linux")]
        {
            use std::collections::HashSet;

            fn tcp_sockets() -> Vec<(u16, bool, String)> {
                let mut sockets = Vec::new();
                for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
                    let Ok(contents) = fs::read_to_string(table) else {
                        continue;
                    };
                    for line in contents.lines().skip(1) {
                        let fields: Vec<_> = line.split_whitespace().collect();
                        if fields.len() <= 9 || fields[9] == "0" {
                            continue;
                        }
                        let Some((_, port)) = fields[1].rsplit_once(':') else {
                            continue;
                        };
                        if let Ok(port) = u16::from_str_radix(port, 16) {
                            sockets.push((
                                port,
                                fields[3] == "0A",
                                format!("socket:[{}]", fields[9]),
                            ));
                        }
                    }
                }
                sockets
            }

            fn owned_sockets(pid: u32) -> HashSet<String> {
                fs::read_dir(format!("/proc/{pid}/fd"))
                    .into_iter()
                    .flatten()
                    .flatten()
                    .filter_map(|fd| fs::read_link(fd.path()).ok())
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect()
            }

            let sockets = tcp_sockets();
            for (i, child) in self.children.iter().enumerate() {
                let pid = child.id();
                let owned = owned_sockets(pid);
                for addr in [api[i], raft[i]] {
                    let node_listening = sockets.iter().any(|(port, listening, inode)| {
                        *port == addr.port() && *listening && owned.contains(inode)
                    });
                    for (port, listening, inode) in &sockets {
                        if *port != addr.port() || owned.contains(inode) {
                            continue;
                        }
                        // Established connections can disappear while the
                        // snapshot is being inspected. Only another listener
                        // competes with a node that already owns the port.
                        if node_listening && !*listening {
                            continue;
                        }
                        if owned_sockets(pid).contains(inode) {
                            continue;
                        }
                        // Ignore sockets that closed after the first snapshot.
                        if tcp_sockets()
                            .iter()
                            .any(|(p, _, current)| p == port && current == inode)
                        {
                            return Some(addr);
                        }
                    }
                }
            }
            None
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (api, raft);
            None
        }
    }

    fn check_running(&mut self) {
        for (i, child) in self.children.iter_mut().enumerate() {
            match child.try_wait() {
                Ok(None) => {}
                Ok(Some(status)) => panic!("node {} exited unexpectedly: {status}", i + 1),
                Err(e) => panic!("cannot check node {} process status: {e}", i + 1),
            }
        }
    }
}

fn private_log(path: &Path) -> fs::File {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).expect("create node log")
}

fn log_tail(path: &Path) -> String {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => return format!("cannot read {}: {e}", path.display()),
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut clean = String::new();
    let mut private_key = false;
    for line in text.split_inclusive('\n') {
        let begin = ["-----BEGIN", " "].concat();
        if !private_key && line.contains(&begin) && line.contains("PRIVATE KEY-----") {
            private_key = true;
            clean.push_str("[redacted private key]\n");
        }
        if private_key {
            if line.contains("-----END ") && line.contains("PRIVATE KEY-----") {
                private_key = false;
            }
            continue;
        }
        clean.push_str(line);
    }
    let chars: Vec<char> = clean.chars().collect();
    chars[chars.len().saturating_sub(8000)..].iter().collect()
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let failed = std::thread::panicking();
        let statuses: Vec<_> = self
            .children
            .iter_mut()
            .map(|child| {
                let status = child.try_wait();
                let _ = child.kill();
                status
            })
            .collect();
        for child in &mut self.children {
            let _ = child.wait();
        }
        if failed {
            let mut report = String::new();
            for (i, status) in statuses.iter().enumerate() {
                report.push_str(&format!(
                    "node {} process status before cleanup: {status:?}\n",
                    i + 1
                ));
                if let Some(logs) = self.logs.get(i) {
                    report.push_str(&format!(
                        "node {} stdout:\n{}\nnode {} stderr:\n{}\n",
                        i + 1,
                        log_tail(&logs.stdout),
                        i + 1,
                        log_tail(&logs.stderr)
                    ));
                }
            }
            eprint!("{report}");
        }
    }
}

struct TrafficGuard(tokio::task::AbortHandle);

impl Drop for TrafficGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct PortReservation {
    listeners: Vec<TcpListener>,
    leases: Vec<PortLease>,
    api: [SocketAddr; 3],
    raft: [SocketAddr; 3],
}

// Prefer ports outside Linux's ephemeral range, where outgoing connections
// cannot claim them between releasing the reservation and starting the server.
fn reserve_cluster_ports() -> PortReservation {
    let ephemeral = fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range")
        .ok()
        .and_then(|s| {
            let mut parts = s.split_whitespace();
            Some((
                parts.next()?.parse::<u16>().ok()?,
                parts.next()?.parse::<u16>().ok()?,
            ))
        });
    let mut listeners: Vec<TcpListener> = Vec::new();
    let mut leases: Vec<PortLease> = Vec::new();
    if let Some((low, high)) = ephemeral {
        let candidates: Vec<u16> = (10_000..60_000).filter(|p| *p < low || *p > high).collect();
        if !candidates.is_empty() {
            use std::hash::BuildHasher;
            let seed = std::collections::hash_map::RandomState::new()
                .hash_one((std::process::id(), Instant::now())) as usize;
            for offset in 0..candidates.len() {
                let port = candidates[((seed % candidates.len()) + offset) % candidates.len()];
                if let Some(lease) = PortLease::acquire(port)
                    && let Ok(listener) = TcpListener::bind(("127.0.0.1", port))
                {
                    listeners.push(listener);
                    leases.push(lease);
                }
                if listeners.len() == 6 {
                    break;
                }
            }
        }
    }
    while listeners.len() < 6 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback port");
        let port = listener.local_addr().expect("local_addr").port();
        if let Some(lease) = PortLease::acquire(port) {
            listeners.push(listener);
            leases.push(lease);
        }
    }
    let addrs: [SocketAddr; 6] =
        std::array::from_fn(|i| listeners[i].local_addr().expect("local_addr"));
    PortReservation {
        listeners,
        leases,
        api: [addrs[0], addrs[1], addrs[2]],
        raft: [addrs[3], addrs[4], addrs[5]],
    }
}

struct CliGuard(Child);

impl Drop for CliGuard {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn tachyk_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tachyk"))
}

fn run_cli(args: &[&str]) -> String {
    let mut stdout = tempfile::tempfile().expect("create CLI stdout file");
    let mut stderr = tempfile::tempfile().expect("create CLI stderr file");
    let child = Command::new(tachyk_bin())
        .args(args)
        .stdout(Stdio::from(stdout.try_clone().unwrap()))
        .stderr(Stdio::from(stderr.try_clone().unwrap()))
        .spawn()
        .expect("spawn tachyk cli");
    let mut child = CliGuard(child);
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("wait for tachyk cli") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.0.kill();
            let _ = child.0.wait();
            stdout.rewind().unwrap();
            stderr.rewind().unwrap();
            let mut out = Vec::new();
            let mut err = Vec::new();
            stdout.read_to_end(&mut out).unwrap();
            stderr.read_to_end(&mut err).unwrap();
            panic!(
                "tachyk {:?} timed out after 60 s:\nstdout:\n{}\nstderr:\n{}",
                args,
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    stdout.rewind().unwrap();
    stderr.rewind().unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    stdout.read_to_end(&mut out).unwrap();
    stderr.read_to_end(&mut err).unwrap();
    assert!(
        status.success(),
        "tachyk {:?} failed (status={}):\nstdout:\n{}\nstderr:\n{}",
        args,
        status,
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    );
    String::from_utf8_lossy(&out).to_string()
}

fn extract_kubeconfig_ca_pem(kubeconfig_path: &Path) -> String {
    let raw = fs::read_to_string(kubeconfig_path).expect("read kubeconfig");
    let val: serde_json::Value = serde_saphyr::from_str(&raw).expect("parse kubeconfig yaml");
    let b64 = val["clusters"][0]["cluster"]["certificate-authority-data"]
        .as_str()
        .expect("certificate-authority-data present");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .expect("decode base64 ca");
    String::from_utf8(bytes).expect("utf8 ca pem")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_node_raft_mtls_two_phase_ca_rotation_zero_errors_and_old_ca_rejected() {
    tachyk_security::install_default_crypto_provider();
    let tmp = TempDir::new().unwrap();
    let pki = tmp.path().join("pki");
    let pki_str = pki.to_string_lossy().to_string();

    // 1. Initialize cluster PKI.
    run_cli(&["cert", "init", "--out", &pki_str]);

    // Save a copy of the pre-rotation admin cert/key to test overlap and post-complete rejection.
    let old_client_dir = tmp.path().join("old-client");
    fs::create_dir_all(&old_client_dir).unwrap();
    fs::copy(pki.join("ca.crt"), old_client_dir.join("ca.crt")).unwrap();
    fs::copy(pki.join("admin.crt"), old_client_dir.join("admin.crt")).unwrap();
    fs::copy(pki.join("admin.key"), old_client_dir.join("admin.key")).unwrap();

    // 2. Launch a real 3-process Raft + mTLS cluster.
    // Declared after the temporary directory so that unwinding stops every
    // server and prints its logs before the directory is removed.
    let mut guards = ChildGuard::new();
    let mut node_dirs: Vec<PathBuf>;
    let api_addrs: [SocketAddr; 3];
    let raft_addrs: [SocketAddr; 3];
    let ready_deadline = Instant::now() + Duration::from_secs(60);
    let mut startup_attempt = 0;
    (api_addrs, raft_addrs) = loop {
        startup_attempt += 1;
        let PortReservation {
            listeners: port_reservations,
            leases,
            api: attempt_api,
            raft: attempt_raft,
        } = reserve_cluster_ports();
        guards.port_leases = leases;
        // Shadow the outer addresses for this startup attempt.
        let api_addrs = attempt_api;
        let raft_addrs = attempt_raft;
        node_dirs = Vec::new();
        drop(port_reservations);

        let peers_arg = format!(
            "1={},2={},3={}",
            raft_addrs[0], raft_addrs[1], raft_addrs[2]
        );

        for i in 0..3 {
            let nid = i + 1;
            let ndir = tmp.path().join(format!("node-{nid}"));
            fs::create_dir_all(&ndir).unwrap();
            node_dirs.push(ndir.clone());
            let logs = NodeLogs {
                stdout: tmp.path().join(format!("node-{nid}.stdout.log")),
                stderr: tmp.path().join(format!("node-{nid}.stderr.log")),
            };
            let stdout = private_log(&logs.stdout);
            let stderr = private_log(&logs.stderr);
            guards.logs.push(logs);
            let child = Command::new(tachyk_bin())
                .env("TACHYK_CERT_POLL_MS", "150")
                .args([
                    "--data-dir",
                    &ndir.to_string_lossy(),
                    "--tls-cert",
                    &pki.join("server.crt").to_string_lossy(),
                    "--tls-key",
                    &pki.join("server.key").to_string_lossy(),
                    "serve",
                    "--listen",
                    &api_addrs[i].to_string(),
                    "--tls-client-ca",
                    &pki.join("ca.crt").to_string_lossy(),
                    "--node-id",
                    &nid.to_string(),
                    "--raft-addr",
                    &raft_addrs[i].to_string(),
                    "--peers",
                    &peers_arg,
                ])
                .stdout(Stdio::from(stdout))
                .stderr(Stdio::from(stderr))
                .spawn()
                .expect("spawn tachyk serve");
            guards.children.push(child);
        }

        // Wait until all 3 nodes accept mTLS and Raft has a working leader.
        let mut last_results: [String; 3] = std::array::from_fn(|_| "not checked".to_string());
        let mut retry_startup = false;
        loop {
            let foreign = guards.foreign_port(&api_addrs, &raft_addrs);
            if startup_attempt < 5 && (foreign.is_some() || guards.startup_port_collision()) {
                eprintln!(
                    "node port was taken during startup attempt {startup_attempt} (foreign port: {foreign:?}); restarting cluster with new ports"
                );
                retry_startup = true;
                break;
            }
            guards.check_running();
            let cfg = build_client_tls_config(
                &pki.join("ca.crt"),
                &pki.join("admin.crt"),
                &pki.join("admin.key"),
            )
            .unwrap();
            let mut all_ok = true;
            for (i, addr) in api_addrs.iter().enumerate() {
                let remaining = ready_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    all_ok = false;
                    break;
                }
                let ep = Endpoint::Tcp(*addr);
                let probe = async {
                    let mut c = Client::connect_tls(&ep, Arc::clone(&cfg), "localhost")
                        .await
                        .map_err(|e| format!("connect: {e:?}"))?;
                    let status = c
                        .cluster_status()
                        .await
                        .map_err(|e| format!("cluster status: {e:?}"))?;
                    let expected = format!("node_id={}", i + 1);
                    if !status.split_whitespace().any(|field| field == expected) {
                        return Err(format!("expected {expected}, received: {status}"));
                    }
                    c.put(b"/ca-rot-test/bootstrap", b"ready", false)
                        .await
                        .map_err(|e| format!("write: {e:?}"))?;
                    Ok::<(), String>(())
                };
                match tokio::time::timeout(remaining.min(Duration::from_secs(2)), probe).await {
                    Ok(Ok(())) => last_results[i] = "ready".to_string(),
                    Ok(Err(e)) => {
                        last_results[i] = e;
                        all_ok = false;
                        break;
                    }
                    Err(_) => {
                        last_results[i] = format!("mTLS readiness attempt to {addr} timed out");
                        all_ok = false;
                        break;
                    }
                }
            }
            if all_ok {
                guards.check_running();
                let foreign = guards.foreign_port(&api_addrs, &raft_addrs);
                if foreign.is_some() && startup_attempt < 5 {
                    continue;
                }
                assert!(
                    foreign.is_none(),
                    "cluster port is occupied by another process: {foreign:?}"
                );
                break;
            }
            if startup_attempt < 5
                && (guards.startup_port_collision()
                    || guards.foreign_port(&api_addrs, &raft_addrs).is_some())
            {
                continue;
            }
            let remaining = ready_deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "3-node mTLS Raft cluster did not become ready in time; last results: {last_results:?}"
            );
            tokio::time::sleep(remaining.min(Duration::from_millis(150))).await;
        }

        if retry_startup {
            drop(guards);
            guards = ChildGuard::new();
            for dir in &node_dirs {
                fs::remove_dir_all(dir).expect("remove data from failed startup");
            }
            for i in 1..=3 {
                for stream in ["stdout", "stderr"] {
                    fs::remove_file(tmp.path().join(format!("node-{i}.{stream}.log")))
                        .expect("remove log from failed startup");
                }
            }
            continue;
        }
        break (attempt_api, attempt_raft);
    };

    // 3. Start a continuous mTLS API client loop across all 3 nodes during the entire rotation.
    let (reloadable_client_cfg, client_resolver) = build_reloadable_client_tls_config(
        &pki.join("ca.crt"),
        &pki.join("admin.crt"),
        &pki.join("admin.key"),
    )
    .unwrap();
    let _client_rotator = CertRotator::spawn(client_resolver, Duration::from_millis(80), None);

    let stop_flag = Arc::new(AtomicBool::new(false));
    let req_count = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));
    let stop_bg = Arc::clone(&stop_flag);
    let req_bg = Arc::clone(&req_count);
    let err_bg = Arc::clone(&err_count);
    let addrs_bg = api_addrs;

    let traffic_task = tokio::spawn(async move {
        let mut i: u64 = 0;
        while !stop_bg.load(Ordering::Acquire) {
            let ep = Endpoint::Tcp(addrs_bg[(i as usize) % addrs_bg.len()]);
            let key = format!("/ca-rot-test/req-{i}");
            let res = async {
                let mut c =
                    Client::connect_tls(&ep, Arc::clone(&reloadable_client_cfg), "localhost")
                        .await?;
                c.put(key.as_bytes(), b"ok", false).await?;
                let mut got = c.get(key.as_bytes()).await?;
                let mut tries = 0;
                while got.is_none() && tries < 40 {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    got = c.get(key.as_bytes()).await?;
                }
                if got.is_none() {
                    return Err(tachyk_api::ApiError::Io(std::io::Error::other(
                        "missing key",
                    )));
                }
                Ok::<(), tachyk_api::ApiError>(())
            }
            .await;
            req_bg.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = res {
                eprintln!(
                    "request #{i} on node {} failed: {e:?}",
                    (i as usize) % addrs_bg.len() + 1
                );
                err_bg.fetch_add(1, Ordering::Relaxed);
            }
            i += 1;
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    });

    let _traffic_guard = TrafficGuard(traffic_task.abort_handle());

    // Let baseline traffic run briefly.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // 4. Phase 1: start CA rotation via CLI against live node-1.
    let api1 = api_addrs[0].to_string();
    let ca_crt_s = pki.join("ca.crt").to_string_lossy().to_string();
    let admin_crt_s = pki.join("admin.crt").to_string_lossy().to_string();
    let admin_key_s = pki.join("admin.key").to_string_lossy().to_string();
    let start_out = run_cli(&[
        "--addr",
        &api1,
        "--tls-ca",
        &ca_crt_s,
        "--tls-cert",
        &admin_crt_s,
        "--tls-key",
        &admin_key_s,
        "cert",
        "rotate-ca",
        "start",
        "--ca-dir",
        &pki_str,
        "--json",
    ]);
    let start_state: CaRotationState = serde_json::from_str(&start_out).unwrap();
    assert_eq!(start_state.phase, CaRotationPhase::Prepared);
    assert_eq!(start_state.active_bundle_fingerprints.len(), 2);

    // Verify `tachyk kubeconfig` refreshes admin kubeconfig with the dual-CA trust bundle.
    let kc_path = tmp.path().join("admin.kubeconfig");
    let kc_str = kc_path.to_string_lossy().to_string();
    run_cli(&[
        "kubeconfig",
        "--ca-dir",
        &pki_str,
        "--server",
        "https://127.0.0.1:6443",
        "--out",
        &kc_str,
    ]);
    let phase1_kc_ca = extract_kubeconfig_ca_pem(&kc_path);
    assert_eq!(parse_ca_bundle_pem(&phase1_kc_ca).unwrap().len(), 2);

    // Verify old-CA client still connects cleanly during phase 1 overlap.
    let old_client_cfg = build_client_tls_config(
        &pki.join("ca.crt"),
        &old_client_dir.join("admin.crt"),
        &old_client_dir.join("admin.key"),
    )
    .unwrap();
    {
        let mut c = Client::connect_tls(&Endpoint::Tcp(api_addrs[1]), old_client_cfg, "localhost")
            .await
            .expect("old-CA client must still work during phase 1");
        c.get(b"/ca-rot-test/bootstrap").await.unwrap();
    }

    // 5. Wait for all 3 nodes to hot-reload and report readiness in Raft store.
    let status_deadline = Instant::now() + Duration::from_secs(60);
    loop {
        guards.check_running();
        let status_out = run_cli(&[
            "--addr",
            &api1,
            "--tls-ca",
            &ca_crt_s,
            "--tls-cert",
            &admin_crt_s,
            "--tls-key",
            &admin_key_s,
            "cert",
            "rotate-ca",
            "status",
            "--ca-dir",
            &pki_str,
            "--json",
        ]);
        let report: CaRotationStatusReport = serde_json::from_str(&status_out).unwrap();
        let ready_nodes = report
            .state
            .nodes
            .values()
            .filter(|n| n.component == "apiserver" && n.trusts_new_ca && n.using_new_leaf)
            .count();
        if report.ready_to_complete && ready_nodes >= 3 {
            break;
        }
        assert!(
            Instant::now() < status_deadline,
            "nodes did not all report new-CA readiness in time: {:?}",
            report.state.nodes
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // 6. Phase 2: complete CA rotation (remove old CA from trust bundle).
    let complete_out = run_cli(&[
        "--addr",
        &api1,
        "--tls-ca",
        &ca_crt_s,
        "--tls-cert",
        &admin_crt_s,
        "--tls-key",
        &admin_key_s,
        "cert",
        "rotate-ca",
        "complete",
        "--ca-dir",
        &pki_str,
        "--json",
    ]);
    let done_state: CaRotationState = serde_json::from_str(&complete_out).unwrap();
    assert_eq!(done_state.phase, CaRotationPhase::Completed);
    assert_eq!(done_state.active_bundle_fingerprints.len(), 1);

    // Refresh kubeconfig again with --merge and verify it now holds only the new CA.
    run_cli(&[
        "kubeconfig",
        "--ca-dir",
        &pki_str,
        "--server",
        "https://127.0.0.1:6443",
        "--out",
        &kc_str,
        "--merge",
    ]);
    let phase2_kc_ca = extract_kubeconfig_ca_pem(&kc_path);
    assert_eq!(parse_ca_bundle_pem(&phase2_kc_ca).unwrap().len(), 1);

    // Wait for all 3 servers and the continuous client to hot-reload the pruned ca.crt.
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Stop continuous traffic and verify 0 errors.
    stop_flag.store(true, Ordering::Release);
    traffic_task.await.unwrap();
    let total_reqs = req_count.load(Ordering::Relaxed);
    let total_errs = err_count.load(Ordering::Relaxed);
    eprintln!(
        "measured 3-node mTLS CA rotation traffic: {total_reqs} requests, {total_errs} errors"
    );
    assert!(
        total_reqs >= 15,
        "expected at least 15 continuous requests, got {total_reqs}"
    );
    assert_eq!(
        total_errs, 0,
        "expected 0 TLS/request errors during CA rotation, got {total_errs}"
    );

    // 7. Verify that after `complete`, every server rejects clients signed by the old CA.
    let rejected_client_cfg = build_client_tls_config(
        &pki.join("ca.crt"),
        &old_client_dir.join("admin.crt"),
        &old_client_dir.join("admin.key"),
    )
    .unwrap();
    for addr in &api_addrs {
        let ep = Endpoint::Tcp(*addr);
        let res = async {
            let mut c =
                Client::connect_tls(&ep, Arc::clone(&rejected_client_cfg), "localhost").await?;
            c.get(b"/ca-rot-test/bootstrap").await?;
            Ok::<(), tachyk_api::ApiError>(())
        }
        .await;
        assert!(
            res.is_err(),
            "server {addr} must reject old-CA client certificate after rotate-ca complete"
        );
    }

    // Raft peers must accept only mTLS, and only the current CA after completion.
    let raft_probe = tachyk_raft::rpc::RaftRpc::PreVoteReq {
        next_term: 0,
        candidate_id: 1,
        last_log_index: 0,
        last_log_term: 0,
    };
    let current_client_cfg = build_client_tls_config(
        &pki.join("ca.crt"),
        &pki.join("admin.crt"),
        &pki.join("admin.key"),
    )
    .unwrap();
    for addr in &raft_addrs {
        let rpc = &tachyk_raft::rpc::send_one_shot_rpc_with_tls;
        let ok = rpc(
            *addr,
            &raft_probe,
            Duration::from_secs(3),
            Some((Arc::clone(&current_client_cfg), "localhost")),
        )
        .await;
        assert!(
            matches!(ok, Ok(tachyk_raft::rpc::RaftRpc::PreVoteResp { .. })),
            "Raft peer {addr} must accept a current-CA client: {ok:?}"
        );
        let old = rpc(
            *addr,
            &raft_probe,
            Duration::from_secs(3),
            Some((Arc::clone(&rejected_client_cfg), "localhost")),
        )
        .await;
        assert!(old.is_err(), "Raft peer {addr} must reject the old CA");
        let plain =
            tachyk_raft::rpc::send_one_shot_rpc(*addr, &raft_probe, Duration::from_secs(1)).await;
        assert!(plain.is_err(), "Raft peer {addr} must reject plain TCP");
    }

    // The nodes' own peer-health probes must also use mTLS.
    let mut monitor = Client::connect_tls(
        &Endpoint::Tcp(api_addrs[0]),
        Arc::clone(&current_client_cfg),
        "localhost",
    )
    .await
    .unwrap();
    let health_deadline = Instant::now() + Duration::from_secs(60);
    let mut last_summary = String::from("not checked");
    loop {
        guards.check_running();
        let remaining = health_deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "Raft peers were not reported healthy over mTLS: {last_summary}"
        );
        match tokio::time::timeout(
            remaining.min(Duration::from_secs(3)),
            monitor.cluster_status(),
        )
        .await
        {
            Ok(summary) => {
                last_summary = summary.unwrap();
                if last_summary.contains("peers=[")
                    && !last_summary.contains(":down")
                    && last_summary.contains(":up")
                {
                    break;
                }
            }
            Err(_) => {
                last_summary = "cluster status request timed out".to_string();
                // A cancelled request may leave unread data on the connection.
                let remaining = health_deadline.saturating_duration_since(Instant::now());
                monitor = tokio::time::timeout(
                    remaining.min(Duration::from_secs(3)),
                    Client::connect_tls(
                        &Endpoint::Tcp(api_addrs[0]),
                        Arc::clone(&current_client_cfg),
                        "localhost",
                    ),
                )
                .await
                .expect("timed out reconnecting cluster monitor over mTLS")
                .unwrap();
            }
        }
        let remaining = health_deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(remaining.min(Duration::from_millis(200))).await;
    }
    drop(monitor);

    // 8. Stop processes and verify rotation state persisted in Raft store across restarts.
    guards.check_running();
    drop(guards);
    let store = Store::open(&node_dirs[0], StoreConfig::default()).unwrap();
    let persisted = store
        .get(CLUSTER_CA_ROTATION_STATE_KEY.as_bytes())
        .expect("rotation state persisted in Raft store");
    let parsed: CaRotationState = serde_json::from_slice(&persisted.value).unwrap();
    assert_eq!(parsed.phase, CaRotationPhase::Completed);
    assert_eq!(parsed.generation, 1);
}

#[test]
fn per_cell_two_phase_ca_rotation_refreshes_cell_kubeconfig() {
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path();
    let cell_dir = data_dir.join("cells").join("alpha");
    let mut cell_cfg = tachyk_compat::cell::CellConfig::new("alpha");
    cell_cfg.tls = true;
    let meta = tachyk_compat::cell::initialize_cell_on_disk(&cell_dir, &cell_cfg, None).unwrap();
    let initial_ca = extract_kubeconfig_ca_pem(&meta.kubeconfig_path);
    assert_eq!(parse_ca_bundle_pem(&initial_ca).unwrap().len(), 1);

    let data_s = data_dir.to_string_lossy().to_string();
    let start_out = run_cli(&[
        "--data-dir",
        &data_s,
        "cert",
        "rotate-ca",
        "start",
        "--cell",
        "alpha",
        "--json",
    ]);
    let st: CaRotationState = serde_json::from_str(&start_out).unwrap();
    assert_eq!(st.scope, "cell:alpha");
    assert_eq!(st.phase, CaRotationPhase::Prepared);

    // Cell kubeconfig automatically refreshed with dual-CA bundle.
    let phase1_ca = extract_kubeconfig_ca_pem(&meta.kubeconfig_path);
    assert_eq!(parse_ca_bundle_pem(&phase1_ca).unwrap().len(), 2);

    let complete_out = run_cli(&[
        "--data-dir",
        &data_s,
        "cert",
        "rotate-ca",
        "complete",
        "--cell",
        "alpha",
        "--json",
    ]);
    let done: CaRotationState = serde_json::from_str(&complete_out).unwrap();
    assert_eq!(done.phase, CaRotationPhase::Completed);

    let phase2_ca = extract_kubeconfig_ca_pem(&meta.kubeconfig_path);
    let parsed2 = parse_ca_bundle_pem(&phase2_ca).unwrap();
    assert_eq!(parsed2.len(), 1);
    assert_eq!(
        parsed2[0].0.fingerprint_sha256,
        done.new_ca.as_ref().unwrap().fingerprint_sha256
    );
}

#[test]
fn ca_rotation_test_reserves_distinct_loopback_ports() {
    let reservation = reserve_cluster_ports();
    assert_eq!(reservation.listeners.len(), 6);
    let addrs: Vec<_> = reservation
        .api
        .iter()
        .chain(reservation.raft.iter())
        .copied()
        .collect();
    let unique: std::collections::HashSet<_> = addrs.iter().copied().collect();
    assert_eq!(unique.len(), 6);
    for addr in addrs {
        assert!(addr.ip().is_loopback());
        assert_ne!(addr.port(), 0);
        assert!(
            TcpListener::bind(addr).is_err(),
            "port {addr} must remain reserved until the servers start"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn ca_rotation_test_kills_and_reaps_children_on_panic() {
    const HELPER: &str = "TACHYK_CA_ROTATION_CLEANUP_TEST_DIR";
    if let Some(dir) = std::env::var_os(HELPER) {
        let dir = PathBuf::from(dir);
        let mut guard = ChildGuard::new();
        let mut pids = String::new();
        for i in 0..3 {
            let logs = NodeLogs {
                stdout: dir.join(format!("child-{i}.stdout")),
                stderr: dir.join(format!("child-{i}.stderr")),
            };
            let child = Command::new("sh")
                .args([
                    "-c",
                    &format!("echo stdout-{i}; echo stderr-{i} >&2; exec sleep 60"),
                ])
                .stdout(Stdio::from(private_log(&logs.stdout)))
                .stderr(Stdio::from(private_log(&logs.stderr)))
                .spawn()
                .unwrap();
            pids.push_str(&format!("{} ", child.id()));
            guard.logs.push(logs);
            guard.children.push(child);
        }
        fs::write(dir.join("pids"), pids).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !guard.logs.iter().all(|logs| {
            !fs::read(&logs.stdout).unwrap_or_default().is_empty()
                && !fs::read(&logs.stderr).unwrap_or_default().is_empty()
        }) {
            assert!(Instant::now() < deadline, "children did not write output");
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("exercise child cleanup");
    }

    let tmp = TempDir::new().unwrap();
    let out = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "ca_rotation_test_kills_and_reaps_children_on_panic",
            "--nocapture",
        ])
        .env(HELPER, tmp.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "helper process must panic");
    assert!(
        stderr.contains("exercise child cleanup"),
        "unexpected helper output:\n{stdout}\n{stderr}"
    );
    for i in 0..3 {
        assert!(
            stderr.contains(&format!("node {} stdout:\nstdout-{i}\n", i + 1)),
            "{stderr}"
        );
        assert!(
            stderr.contains(&format!("node {} stderr:\nstderr-{i}\n", i + 1)),
            "{stderr}"
        );
    }
    let pids = fs::read_to_string(tmp.path().join("pids")).unwrap();
    let pids: Vec<_> = pids.split_whitespace().collect();
    assert_eq!(pids.len(), 3);
    for pid in pids {
        assert!(
            !Path::new("/proc").join(pid).exists(),
            "child {pid} survived the panicking test"
        );
    }
}
