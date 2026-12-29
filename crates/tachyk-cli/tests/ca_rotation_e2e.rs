use base64::Engine as _;
use std::fs;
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

struct ChildGuard(Vec<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn free_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local_addr")
}

fn tachyk_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tachyk"))
}

fn run_cli(args: &[&str]) -> String {
    let out = Command::new(tachyk_bin())
        .args(args)
        .output()
        .expect("spawn tachyk cli");
    assert!(
        out.status.success(),
        "tachyk {:?} failed (status={}):\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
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
    let api_addrs = [free_addr(), free_addr(), free_addr()];
    let raft_addrs = [free_addr(), free_addr(), free_addr()];
    let peers_arg = format!(
        "1={},2={},3={}",
        raft_addrs[0], raft_addrs[1], raft_addrs[2]
    );

    let mut guards = ChildGuard(Vec::new());
    let mut node_dirs = Vec::new();
    for i in 0..3 {
        let nid = i + 1;
        let ndir = tmp.path().join(format!("node-{nid}"));
        fs::create_dir_all(&ndir).unwrap();
        node_dirs.push(ndir.clone());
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
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn tachyk serve");
        guards.0.push(child);
    }

    // Wait until all 3 nodes accept mTLS and Raft has a working leader.
    let ready_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let cfg = build_client_tls_config(
            &pki.join("ca.crt"),
            &pki.join("admin.crt"),
            &pki.join("admin.key"),
        )
        .unwrap();
        let mut all_ok = true;
        for addr in &api_addrs {
            let ep = Endpoint::Tcp(*addr);
            match Client::connect_tls(&ep, Arc::clone(&cfg), "localhost").await {
                Ok(mut c) => {
                    if c.put(b"/ca-rot-test/bootstrap", b"ready", false)
                        .await
                        .is_err()
                    {
                        all_ok = false;
                        break;
                    }
                }
                Err(_) => {
                    all_ok = false;
                    break;
                }
            }
        }
        if all_ok {
            break;
        }
        assert!(
            Instant::now() < ready_deadline,
            "3-node mTLS Raft cluster did not become ready in time"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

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
    let status_deadline = Instant::now() + Duration::from_secs(12);
    loop {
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
    let health_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let summary = monitor.cluster_status().await.unwrap();
        if summary.contains("peers=[") && !summary.contains(":down") && summary.contains(":up") {
            break;
        }
        assert!(
            Instant::now() < health_deadline,
            "Raft peers were not reported healthy over mTLS: {summary}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    drop(monitor);

    // 8. Stop processes and verify rotation state persisted in Raft store across restarts.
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
