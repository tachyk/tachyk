//! Pod-to-pod MTU integration test across the VXLAN and WireGuard overlays in
//! network namespaces.
//!
//! Topology (all inside network namespaces):
//!
//! ```text
//! pod-a (10.244.1.2) - veth - br0 - node-a - overlay ---------- overlay - node-b - br0 - veth - pod-b (10.244.2.2)
//!                                     |                                  |
//!                                     +---- uplink veth, MTU 1450 -------+
//! ```
//!
//! The uplink MTU of 1450 models an OpenStack tenant network that already
//! encapsulates VM traffic. The test checks that the MTU chosen by
//! `tachyk_net::mtu` lets full-size DF packets and large TCP transfers pass
//! pod-to-pod without fragmentation.
//!
//! Requires root (or a root user namespace) and `wireguard-tools`; skipped
//! otherwise. Run with:
//! `sudo -E $(which cargo) test -p tachyk-agent --test mtu_overlay_netns -- --nocapture`

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use tachyk_agent::overlay_sync::{OverlayMode, OverlaySettings};
use tachyk_net::mtu::MtuOverlayMode;

const NODE_A: &str = "tkmtu-node-a";
const NODE_B: &str = "tkmtu-node-b";
const UPLINK_MTU: u16 = 1450;

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .map(|uid| uid == "0")
        })
        .unwrap_or(false)
}

fn have(bin: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {bin}")])
        .stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run(args: &[&str]) -> Result<String, String> {
    let out = Command::new(args[0])
        .args(&args[1..])
        .output()
        .map_err(|e| format!("{}: {e}", args.join(" ")))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn run_in(ns: &str, args: &[&str]) -> Result<String, String> {
    let mut all = vec!["ip", "netns", "exec", ns];
    all.extend_from_slice(args);
    run(&all)
}

fn try_run(args: &[&str]) {
    let _ = run(args);
}

fn cleanup() {
    for ns in [NODE_A, NODE_B] {
        try_run(&["ip", "netns", "del", ns]);
    }
}

fn wg_key() -> (String, String) {
    let private = run(&["wg", "genkey"]).unwrap().trim().to_string();
    let mut child = Command::new("wg")
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(private.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        private,
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
    )
}

fn write_key(name: &str, key: &str) -> String {
    let path = format!("/tmp/{name}.key");
    std::fs::write(&path, format!("{key}\n")).unwrap();
    path
}

/// Creates pods through the agent's real pod networking code inside a node namespace.
#[test]
#[ignore]
fn create_pod_helper() {
    let Ok(spec) = std::env::var("TKMTU_POD_HELPER") else {
        return;
    };
    let parts: Vec<&str> = spec.split(',').collect();
    let mode = match parts[0] {
        "vxlan" => OverlayMode::Vxlan,
        _ => OverlayMode::Wireguard,
    };
    let mut settings = OverlaySettings {
        mode,
        pod_mtu: parts
            .get(3)
            .filter(|v| **v != "auto")
            .map(|v| v.parse().unwrap()),
        ..OverlaySettings::default()
    };
    let peer = parts[1].parse().unwrap();
    let uplink = tachyk_net::mtu::detect_peer_uplink(
        None,
        if mode == OverlayMode::Vxlan {
            MtuOverlayMode::Vxlan
        } else {
            MtuOverlayMode::Wireguard
        },
        &[peer],
    )
    .expect("detect uplink to peer")
    .0;
    settings.interface = uplink.interface.clone();
    let local: std::net::IpAddr = if parts[2].starts_with("10.244.1.") {
        "10.200.0.1".parse().unwrap()
    } else {
        "10.200.0.2".parse().unwrap()
    };
    let decision = tachyk_agent::overlay_sync::apply_node_mtu(&settings, Some(local));
    tachyk_agent::pod_netns::set_pod_mtu(decision.pod_mtu);
    let ip: Ipv4Addr = parts[2].parse().unwrap();
    let o = ip.octets();
    let cidr = format!("{}.{}.{}.0/24", o[0], o[1], o[2]);
    let key = parts[4];
    tachyk_agent::pod_netns::setup_builtin_pod_netns(key, ip, &cidr)
        .unwrap()
        .expect("root creates a pod namespace");
    println!(
        "detected_uplink={} detected_pod_mtu={}",
        uplink.mtu, decision.pod_mtu
    );
}

struct Topology {
    names: Vec<tachyk_agent::pod_netns::PodNetnsNames>,
}

impl Drop for Topology {
    fn drop(&mut self) {
        for n in &self.names {
            try_run(&["ip", "netns", "del", &n.ns_name]);
        }
        cleanup();
    }
}

fn pod_keys(suffix: &str) -> (String, String) {
    (format!("tkmtu-a-{suffix}"), format!("tkmtu-b-{suffix}"))
}

fn pod_ns(side: usize) -> String {
    let (a, b) = pod_keys("test");
    tachyk_agent::pod_netns::pod_netns_names(if side == 0 { &a } else { &b }).ns_name
}

fn setup(mode: MtuOverlayMode) -> Topology {
    cleanup();
    let (ka, kb) = pod_keys("test");
    let names: Vec<_> = [&ka, &kb]
        .iter()
        .map(|k| tachyk_agent::pod_netns::pod_netns_names(k))
        .collect();
    for n in &names {
        try_run(&["ip", "netns", "del", &n.ns_name]);
    }
    let topo = Topology { names };
    let uplink = UPLINK_MTU.to_string();
    for ns in [NODE_A, NODE_B] {
        run(&["ip", "netns", "add", ns]).unwrap();
        run_in(ns, &["ip", "link", "set", "lo", "up"]).unwrap();
    }
    // Uplink between the two nodes with the OpenStack-like MTU 1450.
    run_in(
        NODE_A,
        &[
            "ip", "link", "add", "uplink0", "type", "veth", "peer", "name", "uplink0", "netns",
            NODE_B,
        ],
    )
    .unwrap();
    run_in(
        NODE_A,
        &["ip", "addr", "add", "10.200.0.1/24", "dev", "uplink0"],
    )
    .unwrap();
    run_in(
        NODE_B,
        &["ip", "addr", "add", "10.200.0.2/24", "dev", "uplink0"],
    )
    .unwrap();
    for ns in [NODE_A, NODE_B] {
        run_in(ns, &["ip", "link", "set", "uplink0", "mtu", &uplink]).unwrap();
        run_in(ns, &["ip", "link", "set", "uplink0", "up"]).unwrap();
        run_in(
            ns,
            &[
                "ip",
                "route",
                "add",
                "default",
                "via",
                if ns == NODE_A {
                    "10.200.0.2"
                } else {
                    "10.200.0.1"
                },
            ],
        )
        .unwrap();
    }

    let exe = std::env::current_exe().unwrap();
    for (node, peer, ip, key) in [
        (NODE_A, "10.200.0.2", "10.244.1.2", &ka),
        (NODE_B, "10.200.0.1", "10.244.2.2", &kb),
    ] {
        let cfg = format!("{},{peer},{ip},auto,{key}", mode.as_str());
        // Enter the node's network namespace without creating a separate mount
        // namespace, so pod namespaces remain visible. Mount the node's sysfs
        // for MTU detection and restore the previous sysfs afterwards.
        let out = Command::new("nsenter")
            .arg(format!("--net=/var/run/netns/{node}"))
            .args([
                "--",
                "sh",
                "-c",
                "mount -t sysfs sysfs /sys || exit 1; \"$@\"; rc=$?; umount /sys || exit 1; exit $rc",
                "sh",
            ])
            .arg(&exe)
            .args(["--exact", "create_pod_helper", "--ignored", "--nocapture"])
            .env("TKMTU_POD_HELPER", cfg)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "creating pod in {node} failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            text.contains(&format!(
                "detected_uplink=1450 detected_pod_mtu={}",
                UPLINK_MTU - mode.overhead(false)
            )),
            "unexpected detection result: {text}"
        );
    }

    use tachyk_net::overlay::{OverlayConfig, OverlayPeer};
    let (priv_a, pub_a) = if mode == MtuOverlayMode::Wireguard {
        wg_key()
    } else {
        (String::new(), String::new())
    };
    let (priv_b, pub_b) = if mode == MtuOverlayMode::Wireguard {
        wg_key()
    } else {
        (String::new(), String::new())
    };
    let key_a = write_key("tkmtu-a", &priv_a);
    let key_b = write_key("tkmtu-b", &priv_b);
    for (idx, ns) in [NODE_A, NODE_B].into_iter().enumerate() {
        let local: std::net::IpAddr = if idx == 0 { "10.200.0.1" } else { "10.200.0.2" }
            .parse()
            .unwrap();
        let name = if idx == 0 { "node-a" } else { "node-b" };
        let mut cfg = if mode == MtuOverlayMode::Vxlan {
            let mut c = OverlayConfig::vxlan(name, local, UPLINK_MTU);
            c.vxlan_parent = Some("uplink0".into());
            c.vxlan_port = tachyk_net::overlay::VXLAN_PORT_IANA;
            c
        } else {
            let mut c = OverlayConfig::wireguard(name, local, UPLINK_MTU);
            c.wg_private_key_file = Some(if idx == 0 {
                key_a.clone()
            } else {
                key_b.clone()
            });
            c
        };
        cfg.local_pod_cidr = Some(
            if idx == 0 {
                "10.244.1.0/24"
            } else {
                "10.244.2.0/24"
            }
            .into(),
        );
        let peers = vec![OverlayPeer {
            node_name: if idx == 0 { "node-b" } else { "node-a" }.into(),
            endpoint_ip: if idx == 0 { "10.200.0.2" } else { "10.200.0.1" }
                .parse()
                .unwrap(),
            pod_cidr: if idx == 0 {
                "10.244.2.0/24"
            } else {
                "10.244.1.0/24"
            }
            .into(),
            wg_pubkey: if mode == MtuOverlayMode::Wireguard {
                Some(if idx == 0 {
                    pub_b.clone()
                } else {
                    pub_a.clone()
                })
            } else {
                None
            },
        }];
        let mut rec = tachyk_net::overlay::OverlayReconciler::new(cfg).unwrap();
        let mut exec = NamespaceExecutor(ns);
        rec.reconcile(&peers, &mut exec).unwrap();
    }
    let _ = std::fs::remove_file(&key_a);
    let _ = std::fs::remove_file(&key_b);
    topo
}

struct NamespaceExecutor(&'static str);

impl tachyk_net::overlay::OverlayExecutor for NamespaceExecutor {
    fn run(
        &mut self,
        cmd: &tachyk_net::overlay::OverlayCommand,
    ) -> Result<(), tachyk_net::overlay::OverlayError> {
        let out = Command::new("ip")
            .args(["netns", "exec", self.0, &cmd.program])
            .args(&cmd.args)
            .stdin(Stdio::null())
            .output()?;
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if out.status.success()
            || cmd
                .tolerate
                .as_deref()
                .is_some_and(|marker| stderr.contains(marker))
        {
            return Ok(());
        }
        Err(tachyk_net::overlay::OverlayError::CommandFailed(
            cmd.display(),
            out.status.code().unwrap_or(-1),
            stderr,
        ))
    }
}

fn set_pod_mtu_all(mtu: u16) {
    let m = mtu.to_string();
    let (ka, kb) = pod_keys("test");
    for (node, key) in [(NODE_A, ka), (NODE_B, kb)] {
        let n = tachyk_agent::pod_netns::pod_netns_names(&key);
        run_in(node, &["ip", "link", "set", &n.veth_host, "mtu", &m]).unwrap();
        run_in(node, &["ip", "link", "set", "tachyk-br0", "mtu", &m]).unwrap();
        run_in(&n.ns_name, &["ip", "link", "set", "eth0", "mtu", &m]).unwrap();
    }
}

/// DF ping from pod-a to pod-b with an IP packet of exactly `packet_len` bytes.
fn df_ping(packet_len: u16) -> bool {
    let payload = (packet_len - 28).to_string();
    run_in(
        &pod_ns(0),
        &[
            "ping",
            "-n",
            "-M",
            "do",
            "-c",
            "2",
            "-W",
            "2",
            "-s",
            &payload,
            "10.244.2.2",
        ],
    )
    .map(|o| o.contains(" 0% packet loss"))
    .unwrap_or(false)
}

fn link_mtu(ns: &str, dev: &str) -> u16 {
    let out = run_in(ns, &["cat", &format!("/sys/class/net/{dev}/mtu")]).unwrap();
    out.trim().parse().unwrap()
}

/// Sends `bytes` of TCP data from pod-a to a receiver in pod-b and returns the
/// received byte count. Runs the receiver inside pod-b's namespace.
fn tcp_transfer(bytes: usize) -> Result<(usize, u64, u64), String> {
    // Enter pod-b's namespace for the listener by switching namespaces in a child.
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut server = Command::new("ip")
        .args(["netns", "exec", &pod_ns(1)])
        .arg(&exe)
        .args(["--exact", "tcp_receiver_helper", "--ignored", "--nocapture"])
        .env("TKMTU_TCP_HELPER", bytes.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    // Wait until the listener is up.
    std::thread::sleep(std::time::Duration::from_millis(700));
    let mut client = Command::new("ip")
        .args(["netns", "exec", &pod_ns(0)])
        .arg(&exe)
        .args(["--exact", "tcp_sender_helper", "--ignored", "--nocapture"])
        .env("TKMTU_TCP_HELPER", bytes.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut cout = String::new();
    client
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut cout)
        .unwrap();
    let _ = client.wait();
    let mut sout = String::new();
    server
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut sout)
        .unwrap();
    let mut serr = String::new();
    server
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut serr)
        .unwrap();
    let _ = server.wait();
    let parse = |s: &str, key: &str| -> Option<u64> {
        s.split_whitespace()
            .find_map(|t| t.strip_prefix(key).and_then(|v| v.parse().ok()))
    };
    let received = parse(&sout, "received=").ok_or_else(|| {
        format!("receiver output missing: stdout={sout:?} stderr={serr:?} client={cout:?}")
    })?;
    let rsum = parse(&sout, "sum=").unwrap_or(0);
    let ssum = parse(&cout, "sum=").unwrap_or(1);
    Ok((received as usize, rsum, ssum))
}

fn pattern_sum(bytes: usize) -> u64 {
    (0..bytes).map(|i| u64::from((i % 251) as u8)).sum()
}

#[test]
#[ignore]
fn tcp_receiver_helper() {
    let Ok(bytes) = std::env::var("TKMTU_TCP_HELPER") else {
        return;
    };
    let bytes: usize = bytes.parse().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 18080)).unwrap();
    let (mut stream, _) = listener.accept().unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let mut received = 0usize;
    let mut sum = 0u64;
    let mut buf = vec![0u8; 65536];
    while received < bytes {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                received += n;
                sum += buf[..n].iter().map(|b| u64::from(*b)).sum::<u64>();
            }
            Err(_) => break,
        }
    }
    println!("received={received} sum={sum}");
}

#[test]
#[ignore]
fn tcp_sender_helper() {
    let Ok(bytes) = std::env::var("TKMTU_TCP_HELPER") else {
        return;
    };
    let bytes: usize = bytes.parse().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut stream = loop {
        match TcpStream::connect((Ipv4Addr::new(10, 244, 2, 2), 18080)) {
            Ok(s) => break s,
            Err(e) if std::time::Instant::now() > deadline => panic!("connect: {e}"),
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    };
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    let data: Vec<u8> = (0..bytes).map(|i| (i % 251) as u8).collect();
    stream.write_all(&data).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    println!("sent={bytes} sum={}", pattern_sum(bytes));
}

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn kernel_supports(kind: &str) -> bool {
    let ns = format!("tkmtu-probe-{}", std::process::id());
    try_run(&["ip", "netns", "del", &ns]);
    run(&["ip", "netns", "add", &ns]).unwrap();
    let out = Command::new("ip")
        .args(["-n", &ns, "link", "add", "probe0", "type", kind])
        .args(if kind == "vxlan" {
            vec!["id", "1"]
        } else {
            vec![]
        })
        .output()
        .unwrap();
    try_run(&["ip", "netns", "del", &ns]);
    let err = String::from_utf8_lossy(&out.stderr);
    if !out.status.success()
        && (err.contains("Unknown device type") || err.contains("Operation not supported"))
    {
        return false;
    }
    assert!(out.status.success(), "probing {kind} failed: {err}");
    true
}

fn run_overlay_test(mode: MtuOverlayMode, dev: &str, port: &str, expected: u16) {
    if !cfg!(target_os = "linux") || !is_root() || !have("wg") || !have("ping") {
        eprintln!("skipping: requires root, wireguard-tools, and ping");
        return;
    }
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Use a private namespace directory so the test cannot change the MTU of
    // pods belonging to other workloads on the same host.
    if std::env::var_os("TKMTU_PRIVATE_MOUNTS").is_none() {
        let name = match mode {
            MtuOverlayMode::Vxlan => "vxlan_overlay_pod_mtu_fits_1450_uplink",
            MtuOverlayMode::Wireguard => "wireguard_overlay_pod_mtu_fits_1450_uplink",
            MtuOverlayMode::None => unreachable!("integration test requires an overlay"),
        };
        let out = Command::new("unshare")
            .args([
                "--mount",
                "--propagation",
                "private",
                "--",
                "sh",
                "-c",
                "mkdir -p /run/netns && mount -t tmpfs -o mode=755 tmpfs /run/netns && exec \"$@\"",
                "sh",
            ])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env("TKMTU_PRIVATE_MOUNTS", "1")
            .output()
            .unwrap();
        print!("{}", String::from_utf8_lossy(&out.stdout));
        eprint!("{}", String::from_utf8_lossy(&out.stderr));
        assert!(
            out.status.success(),
            "isolated {} test failed",
            mode.as_str()
        );
        return;
    }
    if !kernel_supports(mode.as_str()) {
        eprintln!(
            "skipping {}: this kernel does not provide {} devices",
            mode.as_str(),
            mode.as_str()
        );
        return;
    }
    check_overlay(mode, dev, port, expected);
}

#[test]
fn vxlan_overlay_pod_mtu_fits_1450_uplink() {
    run_overlay_test(MtuOverlayMode::Vxlan, "tachyk-vxlan0", "4789", 1400);
}

#[test]
fn wireguard_overlay_pod_mtu_fits_1450_uplink() {
    run_overlay_test(MtuOverlayMode::Wireguard, "tachyk-wg0", "51820", 1390);
}

fn check_overlay(mode: MtuOverlayMode, dev: &str, port: &str, expected: u16) {
    let topo = setup(mode);
    let ka = tachyk_agent::pod_netns::pod_netns_names(&pod_keys("test").0);
    for node in [NODE_A, NODE_B] {
        assert_eq!(link_mtu(node, "tachyk-br0"), expected, "{node} bridge");
        assert_eq!(link_mtu(node, dev), expected, "{node} {dev}");
        assert_eq!(link_mtu(node, "uplink0"), 1450);
    }
    assert_eq!(link_mtu(&pod_ns(0), "eth0"), expected);
    assert_eq!(link_mtu(&pod_ns(1), "eth0"), expected);
    assert_eq!(link_mtu(NODE_A, &ka.veth_host), expected);

    // Warm up the overlay path with a small packet.
    assert!(
        df_ping(84),
        "{}: small DF ping pod-a -> pod-b failed",
        mode.as_str()
    );

    // Capture the underlay to prove that no outer packet is fragmented.
    let capture_path =
        std::env::temp_dir().join(format!("tkmtu-capture-{}.txt", std::process::id()));
    let capture = if have("tcpdump") {
        let file = std::fs::File::create(&capture_path).unwrap();
        Command::new("ip")
            .args([
                "netns",
                "exec",
                NODE_A,
                "tcpdump",
                "--immediate-mode",
                "-l",
                "-n",
                "-i",
                "uplink0",
                "ip",
                "and",
                "(",
                "udp",
                "port",
                port,
                "or",
                "(",
                "ip[6:2]",
                "&",
                "0x3fff",
                "!=",
                "0",
                ")",
                ")",
            ])
            .stdout(file)
            .stderr(Stdio::null())
            .spawn()
            .ok()
    } else {
        None
    };
    std::thread::sleep(std::time::Duration::from_millis(700));

    assert!(
        df_ping(expected),
        "{}: full-size {expected}-byte DF packet must pass pod-to-pod",
        mode.as_str()
    );
    assert!(
        !df_ping(expected + 1),
        "DF packet larger than the pod MTU must not pass"
    );

    let transfer = 16 * 1024 * 1024;
    let (received, rsum, ssum) = tcp_transfer(transfer).expect("tcp transfer");
    assert_eq!(received, transfer, "large TCP transfer incomplete");
    assert_eq!(rsum, ssum, "large TCP transfer corrupted");
    println!(
        "{}: tcp transfer pod-a -> pod-b: {received} bytes, checksums match, mtu={expected}",
        mode.as_str()
    );

    if let Some(mut cap) = capture {
        std::thread::sleep(std::time::Duration::from_millis(300));
        let _ = cap.kill();
        let _ = cap.wait();
        let text = std::fs::read_to_string(&capture_path).unwrap_or_default();
        let fragments = text.matches("frag ").count();
        let packets = text
            .lines()
            .filter(|l| l.contains("UDP") || l.contains("VXLAN"))
            .count();
        println!(
            "{}: underlay capture: {packets} UDP packets, {fragments} fragments",
            mode.as_str()
        );
        assert!(packets > 0, "underlay capture saw no overlay packets");
        assert_eq!(fragments, 0, "outer overlay packets were fragmented");
    }
    let _ = std::fs::remove_file(&capture_path);

    // Regression: the previous fixed pod MTU of 1450 on a 1450-byte uplink.
    // VXLAN refuses an overlay MTU above the parent MTU minus overhead, so the
    // full-size DF packet is dropped. WireGuard accepts overlay MTU 1450 and
    // fragments the encapsulated packet on the uplink instead.
    set_pod_mtu_all(1450);
    for ns in [NODE_A, NODE_B] {
        let _ = run_in(ns, &["ip", "link", "set", dev, "mtu", "1450"]);
    }
    assert!(df_ping(84), "small packets still pass with pod MTU 1450");
    let reg_path = std::env::temp_dir().join(format!("tkmtu-fixed-{}.txt", std::process::id()));
    let reg_cap = if have("tcpdump") {
        let file = std::fs::File::create(&reg_path).unwrap();
        Command::new("ip")
            .args([
                "netns",
                "exec",
                NODE_A,
                "tcpdump",
                "--immediate-mode",
                "-l",
                "-n",
                "-i",
                "uplink0",
                "ip",
            ])
            .stdout(file)
            .stderr(Stdio::null())
            .spawn()
            .ok()
    } else {
        None
    };
    std::thread::sleep(std::time::Duration::from_millis(500));
    let passed = df_ping(1450);
    std::thread::sleep(std::time::Duration::from_millis(400));
    let mut fragments = 0usize;
    if let Some(mut cap) = reg_cap {
        let _ = cap.kill();
        let _ = cap.wait();
        let text = std::fs::read_to_string(&reg_path).unwrap_or_default();
        // tcpdump prints a non-initial fragment without the UDP header as
        // "ip-proto-17"; initial fragments are printed with "frag".
        fragments = text
            .lines()
            .filter(|l| l.contains("frag ") || l.contains("ip-proto-17"))
            .count();
    }
    let _ = std::fs::remove_file(&reg_path);
    println!(
        "{}: fixed pod MTU 1450 on 1450 uplink: full-size DF ping passed={passed}, outer fragments={fragments}",
        mode.as_str()
    );
    assert!(
        !passed || fragments > 0,
        "with pod MTU 1450 a full-size packet must be dropped or fragmented on the uplink"
    );
    if mode == MtuOverlayMode::Wireguard {
        assert!(
            fragments > 0,
            "WireGuard with overlay MTU 1450 must fragment the encapsulated packet"
        );
    } else {
        assert!(
            !passed,
            "VXLAN with the fixed pod MTU 1450 must drop a full-size DF packet"
        );
    }

    drop(topo);
}
