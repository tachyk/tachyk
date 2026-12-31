//! Integration tests for maintenance windows and opt-in automatic upgrades.
//!
//! Runs a real three-process Raft cluster, a local release source directory
//! that serves a newer build with its SHA256SUMS file, and the real
//! `tachyk maintenance` commands.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType, IsCa, Issuer,
    KeyPair as RcgenKeyPair, SanType,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tachyk_api::{Client, Endpoint};
use tachyk_cli::upgrade::compute_file_sha256;
use tempfile::TempDir;

fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(23_000);
    let pid_offset = ((std::process::id() % 50) as u16) * 80;
    for _ in 0..500 {
        let port = NEXT
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(pid_offset);
        if !(10_000..32_000).contains(&port) {
            continue;
        }
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_tachyk")
}

struct Cluster {
    dirs: Vec<TempDir>,
    root: TempDir,
    api_ports: Vec<u16>,
    raft_ports: Vec<u16>,
    peers: String,
    children: Vec<Option<Child>>,
    install_path: PathBuf,
}

impl Cluster {
    fn endpoints(&self) -> String {
        self.api_ports
            .iter()
            .map(|p| format!("127.0.0.1:{p}"))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn start_node(&mut self, idx: usize) {
        let mut last_err = None;
        for _ in 0..30 {
            match Command::new(&self.install_path)
                .args([
                    "--data-dir",
                    self.dirs[idx].path().to_str().unwrap(),
                    "serve",
                    "--listen",
                    &format!("127.0.0.1:{}", self.api_ports[idx]),
                    "--node-id",
                    &(idx + 1).to_string(),
                    "--raft-addr",
                    &format!("127.0.0.1:{}", self.raft_ports[idx]),
                    "--peers",
                    &self.peers,
                    "--insecure-raft-plaintext",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(child) => {
                    self.children[idx] = Some(child);
                    return;
                }
                Err(e) if e.raw_os_error() == Some(26) => {
                    last_err = Some(e);
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("spawn node: {e:?}"),
            }
        }
        panic!("spawn node after ETXTBSY retries: {last_err:?}");
    }

    fn cli(&self, args: &[&str]) -> std::process::Output {
        let mut cmd = Command::new(bin());
        let tr = self.root.path().join("releases").join("trusted_root.json");
        if tr.is_file() {
            cmd.env("TACHYK_TRUST_ROOT", tr);
        }
        cmd.arg("--addr")
            .arg(format!("127.0.0.1:{}", self.api_ports[0]))
            .args(args)
            .output()
            .expect("run tachyk")
    }

    fn wait_ready(&self) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let deadline = Instant::now() + Duration::from_secs(40);
        while Instant::now() < deadline {
            let mut leaders = 0;
            for p in &self.api_ports {
                let ep = Endpoint::Tcp(SocketAddr::from(([127, 0, 0, 1], *p)));
                let ok = rt.block_on(async {
                    match Client::connect(&ep).await {
                        Ok(mut c) => c
                            .cluster_status()
                            .await
                            .map(|s| s.contains("leader=") && !s.contains("leader=none"))
                            .unwrap_or(false),
                        Err(_) => false,
                    }
                });
                if ok {
                    leaders += 1;
                }
            }
            if leaders == self.api_ports.len() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("cluster did not become ready");
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for c in self.children.iter_mut().flatten() {
            let _ = c.kill();
            let _ = c.wait();
        }
        kill_restarted(self);
    }
}

fn start_cluster() -> Cluster {
    let root = TempDir::new().unwrap();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let api_ports: Vec<u16> = (0..3).map(|_| free_port()).collect();
    let raft_ports: Vec<u16> = (0..3).map(|_| free_port()).collect();
    let peers = format!(
        "1=127.0.0.1:{},2=127.0.0.1:{},3=127.0.0.1:{}",
        raft_ports[0], raft_ports[1], raft_ports[2]
    );
    let install_dir = root.path().join("bin");
    fs::create_dir_all(&install_dir).unwrap();
    let install_path = install_dir.join("tachyk");
    fs::copy(bin(), &install_path).unwrap();
    let mut c = Cluster {
        dirs,
        root,
        api_ports,
        raft_ports,
        peers,
        children: vec![None, None, None],
        install_path,
    };
    for i in 0..3 {
        c.start_node(i);
    }
    c.wait_ready();
    c
}

fn sign_test_sha256sums(dir: &Path, rel_dir: &Path, tag: &str, sums_bytes: &[u8]) {
    let san_uri =
        format!("https://github.com/tachyk/tachyk/.github/workflows/release.yml@refs/tags/{tag}");
    let oidc_issuer = "https://token.actions.githubusercontent.com";

    let ca_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "tachyk-maint-test-fulcio");
    ca_params.distinguished_name = dn;
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
    let ca_issuer = Issuer::new(ca_params, ca_kp);

    let leaf_kp = RcgenKeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params = CertificateParams::default();
    leaf_params.subject_alt_names = vec![SanType::URI(san_uri.try_into().unwrap())];
    let mut ext_val = vec![0x0cu8, oidc_issuer.len() as u8];
    ext_val.extend_from_slice(oidc_issuer.as_bytes());
    let mut ext = CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 57264, 1, 8], ext_val);
    ext.set_criticality(false);
    leaf_params.custom_extensions.push(ext);
    let leaf_cert = leaf_params.signed_by(&leaf_kp, &ca_issuer).unwrap();
    let leaf_der = leaf_cert.der().to_vec();
    let leaf_pem = leaf_cert.pem();
    let leaf_pkcs8 = leaf_kp.serialize_der();

    let rng = SystemRandom::new();
    let rekor_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let rekor_kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rekor_pkcs8.as_ref()).unwrap();
    let mut rekor_spki = vec![
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    rekor_spki.extend_from_slice(rekor_kp.public_key().as_ref());
    let log_id: [u8; 32] = Sha256::digest(&rekor_spki).into();
    let log_id_b64 = B64.encode(log_id);
    let log_id_hex: String = log_id.iter().map(|b| format!("{b:02x}")).collect();

    let trust_root_json = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
        "certificateAuthorities": [{
            "certChain": { "certificates": [{ "rawBytes": B64.encode(ca_cert.der()) }] }
        }],
        "tlogs": [{
            "logId": { "keyId": log_id_b64 },
            "publicKey": {
                "rawBytes": B64.encode(&rekor_spki),
                "keyDetails": "PKIX_ECDSA_P256_SHA_256"
            }
        }]
    })
    .to_string();
    fs::write(dir.join("trusted_root.json"), trust_root_json).unwrap();

    let leaf_ec = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &leaf_pkcs8).unwrap();
    let digest: [u8; 32] = Sha256::digest(sums_bytes).into();
    let digest_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let sig = leaf_ec.sign(&rng, sums_bytes).unwrap();
    let sig_b64 = B64.encode(sig.as_ref());
    let body = serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": { "hash": { "algorithm": "sha256", "value": digest_hex } },
            "signature": {
                "content": sig_b64,
                "publicKey": { "content": B64.encode(leaf_pem.as_bytes()) }
            }
        }
    });
    let body_b64 = B64.encode(serde_json::to_vec(&body).unwrap());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let set_payload = format!(
        r#"{{"body":{},"integratedTime":{},"logID":{},"logIndex":1}}"#,
        serde_json::to_string(&body_b64).unwrap(),
        now,
        serde_json::to_string(&log_id_hex).unwrap()
    );
    let set_sig = rekor_kp.sign(&rng, set_payload.as_bytes()).unwrap();
    let bundle = serde_json::json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "certificate": { "rawBytes": B64.encode(&leaf_der) },
            "tlogEntries": [{
                "logIndex": "1",
                "logId": { "keyId": log_id_b64 },
                "integratedTime": now.to_string(),
                "inclusionPromise": { "signedEntryTimestamp": B64.encode(set_sig.as_ref()) },
                "canonicalizedBody": body_b64
            }]
        },
        "messageSignature": {
            "messageDigest": { "algorithm": "SHA2_256", "digest": B64.encode(digest) },
            "signature": sig_b64
        }
    })
    .to_string();
    fs::write(rel_dir.join("SHA256SUMS.sigstore.json"), bundle).unwrap();
}

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The next patch release, so the upgrade tests remain valid after version bumps.
fn next_patch_version() -> String {
    let major = env!("CARGO_PKG_VERSION_MAJOR");
    let minor = env!("CARGO_PKG_VERSION_MINOR");
    let patch: u64 = env!("CARGO_PKG_VERSION_PATCH")
        .parse()
        .expect("numeric package patch version");
    format!("{major}.{minor}.{}", patch + 1)
}

/// Creates a local release source serving `version` whose binary is the current
/// build with a trailer appended (still executable, different digest).
fn make_release_source(dir: &Path, version: &str) -> String {
    let arch = std::env::consts::ARCH;
    let tag = format!("v{version}");
    let dirname = format!("tachyk-{tag}-linux-{arch}");
    let asset = format!("{dirname}.tar.gz");
    let stage = dir.join("stage").join(&dirname);
    fs::create_dir_all(&stage).unwrap();
    let mut bytes = fs::read(bin()).unwrap();
    bytes.extend_from_slice(format!("tachyk-test-build-{version}").as_bytes());
    let staged_bin = stage.join("tachyk");
    fs::write(&staged_bin, &bytes).unwrap();
    fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let rel_dir = dir.join(&tag);
    fs::create_dir_all(&rel_dir).unwrap();
    let out = Command::new("tar")
        .arg("-czf")
        .arg(rel_dir.join(&asset))
        .arg("-C")
        .arg(dir.join("stage"))
        .arg(&dirname)
        .output()
        .unwrap();
    assert!(out.status.success(), "tar failed");
    let (_, sha) = compute_file_sha256(&rel_dir.join(&asset)).unwrap();
    let sums_content = format!("{sha}  {asset}\n");
    fs::write(rel_dir.join("SHA256SUMS"), &sums_content).unwrap();
    sign_test_sha256sums(dir, &rel_dir, &tag, sums_content.as_bytes());
    fs::write(
        dir.join("releases.json"),
        format!("[{{\"tag_name\":\"v{CURRENT_VERSION}\"}},{{\"tag_name\":\"{tag}\"}}]"),
    )
    .unwrap();
    compute_file_sha256(&staged_bin).unwrap().1
}

/// Writes a reload hook that restarts the node whose API endpoint is the target.
fn write_reload_hook(c: &Cluster) -> PathBuf {
    let script = c.root.path().join("reload.sh");
    let pid_dir = c.root.path().join("pids");
    let log = c.root.path().join("reload.log");
    fs::create_dir_all(&pid_dir).unwrap();
    for (i, p) in c.api_ports.iter().enumerate() {
        let pid = c.children[i].as_ref().unwrap().id();
        fs::write(pid_dir.join(format!("{p}.pid")), pid.to_string()).unwrap();
    }
    let mut body = String::from("#!/bin/sh\nEP=\"@@TACHYK_UPGRADE_TARGET\"\nPORT=\"@@EP##*:}\"\n");
    body = body.replace("@@", "$");
    body.push_str(&format!("echo \"reload @@EP\" >> \"{}\"\n", log.display()).replace("@@", "$"));
    body.push_str(&format!("PIDFILE=\"{}/@@PORT.pid\"\n", pid_dir.display()).replace("@@", "$"));
    body.push_str(
        "[ -f \"@@PIDFILE\" ] || exit 0\n"
            .replace("@@", "$")
            .as_str(),
    );
    body.push_str(
        "kill \"@@(cat \"@@PIDFILE\")\" 2>/dev/null || true\n"
            .replace("@@", "$")
            .as_str(),
    );
    body.push_str("sleep 1\ncase \"@@PORT\" in\n".replace("@@", "$").as_str());
    for i in 0..3 {
        body.push_str(&format!(
            "  {}) \"{}\" --data-dir \"{}\" serve --listen 127.0.0.1:{} --node-id {} --raft-addr 127.0.0.1:{} --peers \"{}\" >/dev/null 2>&1 & ;;\n",
            c.api_ports[i],
            c.install_path.display(),
            c.dirs[i].path().display(),
            c.api_ports[i],
            i + 1,
            c.raft_ports[i],
            c.peers
        ));
    }
    body.push_str("  *) exit 0 ;;\nesac\n");
    body.push_str(
        "echo @@! > \"@@PIDFILE\"\nsleep 1\n"
            .replace("@@", "$")
            .as_str(),
    );
    fs::write(&script, body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    script
}

fn kill_restarted(c: &Cluster) {
    let pid_dir = c.root.path().join("pids");
    for p in &c.api_ports {
        if let Ok(s) = fs::read_to_string(pid_dir.join(format!("{p}.pid")))
            && let Ok(pid) = s.trim().parse::<i32>()
        {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
    }
}

fn utc_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn hhmm(secs_of_day: i64) -> String {
    let s = secs_of_day.rem_euclid(86400);
    format!("{:02}:{:02}", s / 3600, (s % 3600) / 60)
}

fn minute_floor(s: i64) -> i64 {
    s - s.rem_euclid(60)
}

/// A daily UTC window that contains the current minute.
fn window_containing_now() -> String {
    let now = utc_now().rem_euclid(86400);
    format!(
        "Daily {}-{} UTC",
        hhmm(minute_floor(now - 1800)),
        hhmm(minute_floor(now + 1800))
    )
}

/// A daily UTC window that does not contain the current time.
fn window_excluding_now() -> String {
    let now = utc_now().rem_euclid(86400);
    format!(
        "Daily {}-{} UTC",
        hhmm(minute_floor(now + 3 * 3600)),
        hhmm(minute_floor(now + 4 * 3600))
    )
}

fn status_json(c: &Cluster) -> serde_json::Value {
    let out = c.cli(&["maintenance", "status", "--output", "json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn wait_for_status<F>(c: &Cluster, pred: F) -> serde_json::Value
where
    F: Fn(&serde_json::Value) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last = status_json(c);
    while !pred(&last) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        last = status_json(c);
    }
    last
}

#[test]
fn maintenance_upgrades_inside_window_and_not_outside() {
    let cluster = start_cluster();
    let src = cluster.root.path().join("releases");
    fs::create_dir_all(&src).unwrap();
    let new_bin_sha = make_release_source(&src, &next_patch_version());
    let (_, old_sha) = compute_file_sha256(&cluster.install_path).unwrap();
    let hook = write_reload_hook(&cluster);
    let src_s = src.to_str().unwrap().to_string();
    let eps = cluster.endpoints();
    let inst = cluster.install_path.to_str().unwrap().to_string();
    let hook_s = hook.to_str().unwrap().to_string();
    let controller = [
        "maintenance",
        "controller",
        "--once",
        "--endpoints",
        &eps,
        "--install-path",
        &inst,
        "--reload-cmd",
        &hook_s,
    ];

    // Default policy is none: even inside a window nothing is upgraded.
    let inside = window_containing_now();
    let out = cluster.cli(&[
        "maintenance",
        "set",
        "--window",
        &inside,
        "--release-source",
        &src_s,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let st = wait_for_status(&cluster, |s| s["window"] == inside);
    assert_eq!(st["auto_upgrade"], "none");
    assert_eq!(st["in_window"], true);
    let out = cluster.cli(&controller);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        compute_file_sha256(&cluster.install_path).unwrap().1,
        old_sha
    );

    // Opt in to patch upgrades, but outside the window: no upgrade.
    let outside = window_excluding_now();
    let out = cluster.cli(&[
        "maintenance",
        "set",
        "--window",
        &outside,
        "--auto-upgrade",
        "patch",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let st = wait_for_status(&cluster, |s| {
        s["window"] == outside && s["auto_upgrade"] == "patch"
    });
    assert_eq!(st["in_window"], false, "{st}");
    assert!(st["next_window_start"].is_string());
    let out = cluster.cli(&controller);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        compute_file_sha256(&cluster.install_path).unwrap().1,
        old_sha,
        "must not upgrade outside the maintenance window"
    );
    let st = status_json(&cluster);
    assert!(st["last_run"].is_null(), "no run outside the window: {st}");

    // Window set to now: the controller upgrades and records the result.
    let out = cluster.cli(&["maintenance", "set", "--window", &inside]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let st_pre = wait_for_status(&cluster, |s| {
        s["window"] == inside && s["in_window"] == true
    });
    assert_eq!(st_pre["in_window"], true, "{st_pre}");
    let out = cluster.cli(&controller);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "{stderr}");
    let st = wait_for_status(&cluster, |s| !s["last_run"].is_null());
    let reload_log = fs::read_to_string(cluster.root.path().join("reload.log")).unwrap_or_default();
    assert!(
        stdout.contains("succeeded"),
        "controller output: {stdout} {stderr}\nstatus: {st}\nreload log:\n{reload_log}"
    );
    assert_eq!(
        compute_file_sha256(&cluster.install_path).unwrap().1,
        new_bin_sha,
        "installed binary must be the verified release build"
    );
    assert_eq!(st["last_run"]["result"], "succeeded", "{st}");
    assert_eq!(st["last_run"]["trigger"], "window");
    assert_eq!(st["last_run"]["from_version"], CURRENT_VERSION);
    assert_eq!(st["last_run"]["target_version"], next_patch_version());
    assert_eq!(st["installed_version"], next_patch_version());
    assert_eq!(st["condition"]["status"], "True");
    let reloads = reload_log
        .lines()
        .filter(|l| l.starts_with("reload "))
        .count();
    assert!(
        reloads >= 3,
        "expected one reload per node, log:\n{reload_log}"
    );

    // A Kubernetes Event records the outcome.
    let out = cluster.cli(&["list", "k8s/v1/events/kube-system/"]);
    let events = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(events.contains("MaintenanceSucceeded"), "events: {events}");

    // Cluster is healthy after the rolling restart.
    cluster.wait_ready();

    // Running again inside the same window does not repeat the upgrade.
    let out = cluster.cli(&controller);
    assert!(out.status.success());
    let st2 = status_json(&cluster);
    assert_eq!(st2["last_run"], st["last_run"]);
}

#[test]
fn maintenance_rejects_tampered_release_archive() {
    let cluster = start_cluster();
    let src = cluster.root.path().join("releases");
    fs::create_dir_all(&src).unwrap();
    let next = next_patch_version();
    make_release_source(&src, &next);
    let asset = format!("tachyk-v{next}-linux-{}.tar.gz", std::env::consts::ARCH);
    let path = src.join(format!("v{next}")).join(&asset);
    let mut bytes = fs::read(&path).unwrap();
    bytes.push(0);
    fs::write(&path, bytes).unwrap();
    let (_, old_sha) = compute_file_sha256(&cluster.install_path).unwrap();
    let src_s = src.to_str().unwrap().to_string();
    let eps = cluster.endpoints();
    let inst = cluster.install_path.to_str().unwrap().to_string();
    let out = cluster.cli(&[
        "maintenance",
        "set",
        "--window",
        &window_containing_now(),
        "--auto-upgrade",
        "patch",
        "--release-source",
        &src_s,
    ]);
    assert!(out.status.success());
    let out = cluster.cli(&[
        "maintenance",
        "controller",
        "--once",
        "--endpoints",
        &eps,
        "--install-path",
        &inst,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        stdout.contains("checksum verification failed"),
        "controller output: {stdout}\nstderr: {}\nstatus: {}",
        String::from_utf8_lossy(&out.stderr),
        status_json(&cluster)
    );
    assert_eq!(
        compute_file_sha256(&cluster.install_path).unwrap().1,
        old_sha
    );
    let st = status_json(&cluster);
    assert_eq!(st["last_run"]["result"], "failed");
    assert_eq!(st["condition"]["status"], "False");
}

struct TlsNode(Child);

impl Drop for TlsNode {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn maintenance_upgrades_over_mtls() {
    let root = TempDir::new().unwrap();
    let pki = root.path().join("pki");
    tachyk_security::init_cluster_certs(&pki).unwrap();
    let data = root.path().join("data");
    let install = root.path().join("tachyk");
    fs::copy(bin(), &install).unwrap();
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let file = |name: &str| pki.join(name).to_str().unwrap().to_string();
    let mut node = None;
    for _ in 0..30 {
        match Command::new(&install)
            .args([
                "--data-dir",
                data.to_str().unwrap(),
                "--tls-cert",
                &file("server.crt"),
                "--tls-key",
                &file("server.key"),
                "serve",
                "--listen",
                &addr,
                "--tls-client-ca",
                &file("ca.crt"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => {
                node = Some(TlsNode(child));
                break;
            }
            Err(e) if e.raw_os_error() == Some(26) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("spawn mTLS node: {e:?}"),
        }
    }
    let _node = node.expect("spawn mTLS node");
    let client_dir = root.path().join("client");
    let cli = |args: &[&str]| {
        let mut cmd = Command::new(bin());
        let tr = root.path().join("releases").join("trusted_root.json");
        if tr.is_file() {
            cmd.env("TACHYK_TRUST_ROOT", tr);
        }
        cmd.arg("--data-dir")
            .arg(&client_dir)
            .args([
                "--addr",
                &addr,
                "--tls-ca",
                &file("ca.crt"),
                "--tls-cert",
                &file("admin.crt"),
                "--tls-key",
                &file("admin.key"),
            ])
            .args(args)
            .output()
            .unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        if cli(&["maintenance", "status"]).status.success() {
            break;
        }
        assert!(Instant::now() < deadline, "mTLS node did not become ready");
        std::thread::sleep(Duration::from_millis(100));
    }
    let src = root.path().join("releases");
    fs::create_dir_all(&src).unwrap();
    let new_sha = make_release_source(&src, &next_patch_version());
    let out = cli(&[
        "maintenance",
        "set",
        "--window",
        &window_containing_now(),
        "--auto-upgrade",
        "patch",
        "--release-source",
        src.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = cli(&[
        "maintenance",
        "controller",
        "--once",
        "--install-path",
        install.to_str().unwrap(),
    ]);
    let report = format!(
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{report}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("succeeded"),
        "{report}"
    );
    assert_eq!(compute_file_sha256(&install).unwrap().1, new_sha);
}
