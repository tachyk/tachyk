//! Kernel-level regression test: a VXLAN device left behind by a previous run in
//! which this node owned a different pod CIDR must be cleaned up by the overlay
//! reconciler, so local pods stay reachable through the pod bridge and routes to
//! peers can be installed. Runs only as root on Linux; skipped otherwise.

#![cfg(target_os = "linux")]

use std::process::Command;
use tachyk_net::overlay::{NetlinkExecutor, OverlayConfig, OverlayPeer, OverlayReconciler};

fn sh(cmd: &str) -> String {
    let out = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .output()
        .expect("run sh");
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn sh_ok(cmd: &str) {
    let out = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .output()
        .expect("run sh");
    assert!(
        out.status.success(),
        "setup command failed: {cmd}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn stale_vxlan_state_from_previous_pod_cidr_is_removed() {
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("skipping: requires root");
        return;
    }
    if Command::new("ip").arg("-V").output().is_err() {
        eprintln!("skipping: iproute2 not available");
        return;
    }
    // Isolate the test in its own network namespace.
    if std::env::var_os("GB296_IN_NETNS").is_none() {
        let exe = std::env::current_exe().unwrap();
        let status = Command::new("unshare")
            .args(["-n"])
            .arg(&exe)
            .args([
                "stale_vxlan_state_from_previous_pod_cidr_is_removed",
                "--exact",
                "--nocapture",
            ])
            .env("GB296_IN_NETNS", "1")
            .status()
            .expect("run unshare");
        assert!(status.success(), "namespaced test failed");
        return;
    }

    let probe = Command::new("sh")
        .args([
            "-c",
            "ip link add gb296vxprobe type vxlan id 4242 dstport 4789 && ip link del gb296vxprobe",
        ])
        .output()
        .unwrap();
    if !probe.status.success() {
        eprintln!("skipping: VXLAN devices are not supported by this kernel");
        return;
    }
    // Previous life: this node owned 10.244.2.0/24. The bridge did not yet
    // carry 10.244.1.1, so the peer route via 10.244.1.1 could be installed.
    sh_ok("ip link add tachyk-vxlan0 type vxlan id 1 dstport 4789 nolearning");
    sh_ok("ip link set tachyk-vxlan0 address 6e:74:0a:f4:02:00");
    sh_ok("ip addr add 10.244.2.1/32 dev tachyk-vxlan0");
    sh_ok("ip link set tachyk-vxlan0 up");
    sh_ok("ip route replace 10.244.1.0/24 via 10.244.1.1 dev tachyk-vxlan0 onlink");
    sh_ok("bridge fdb replace 6e:74:0a:f4:01:00 dev tachyk-vxlan0 dst 10.0.0.2 self");
    // The node is later assigned 10.244.1.0/24, so the bridge gets 10.244.1.1
    // and the old peer route now shadows the local pod bridge.
    sh_ok(
        "ip link add tachyk-br0 type bridge && ip addr add 10.244.1.1/24 dev tachyk-br0 && ip link set tachyk-br0 up",
    );
    let before = sh("ip route show");
    assert!(
        before
            .lines()
            .any(|l| l.starts_with("10.244.1.0/24") && l.contains("tachyk-vxlan0")),
        "stale VXLAN route for the future local CIDR was not installed: {before}"
    );

    let mut cfg = OverlayConfig::vxlan("gb296-w1", "10.0.0.3".parse().unwrap(), 1500);
    cfg.local_pod_cidr = Some("10.244.1.0/24".into());
    let peers = vec![
        OverlayPeer {
            node_name: "gb296-cp1".into(),
            endpoint_ip: "10.0.0.1".parse().unwrap(),
            pod_cidr: "10.244.0.0/24".into(),
            wg_pubkey: None,
        },
        OverlayPeer {
            node_name: "gb296-w2".into(),
            endpoint_ip: "10.0.0.2".parse().unwrap(),
            pod_cidr: "10.244.2.0/24".into(),
            wg_pubkey: None,
        },
    ];
    let mut reconciler = OverlayReconciler::new(cfg).unwrap();
    let mut exec = NetlinkExecutor::new();
    reconciler
        .reconcile(&peers, &mut exec)
        .expect("reconcile succeeds");

    let addrs = sh("ip -4 -o addr show dev tachyk-vxlan0");
    assert!(
        addrs.contains("10.244.1.1/32"),
        "current gateway missing: {addrs}"
    );
    assert!(
        !addrs.contains("10.244.2.1/32"),
        "stale gateway address from the previous pod CIDR remains: {addrs}"
    );
    let routes = sh("ip route show");
    assert!(
        !routes
            .lines()
            .any(|l| l.starts_with("10.244.1.0/24") && l.contains("tachyk-vxlan0")),
        "route for the local pod CIDR still points at the VXLAN device: {routes}"
    );
    assert!(
        routes
            .lines()
            .any(|l| l.starts_with("10.244.2.0/24") && l.contains("tachyk-vxlan0")),
        "route to the peer owning 10.244.2.0/24 was not installed: {routes}"
    );
    let local_route = sh("ip route get 10.244.1.5");
    assert!(
        local_route.contains("tachyk-br0"),
        "local pod CIDR is not routed through the pod bridge: {local_route}"
    );
    let fdb = sh("bridge fdb show dev tachyk-vxlan0");
    assert!(
        !fdb.lines()
            .any(|l| l.starts_with("6e:74:0a:f4:01:00") && l.contains("dst")),
        "stale FDB entry for the local VTEP MAC remains: {fdb}"
    );
}
