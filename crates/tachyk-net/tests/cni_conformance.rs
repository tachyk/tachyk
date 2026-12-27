//! Comprehensive CNI 1.0.0 conformance and built-in `tachyk-net` parity test suite.
//!
//! Uses a real compiled pure-Rust CNI 1.0.0 plugin binary (symlinked as `cilium-cni`,
//! `calico`, `flannel`, `multus`, `portmap`, `bandwidth`, `fail-plugin`, `bridge`)
//! so every test exercises real OS process invocation, environment variables, stdin JSON,
//! stdout CNI 1.0.0 results, and error/rollback semantics without any shell scripts.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use tachyk_net::cni::{
    CniBandwidth, CniCommand, CniError, CniInvocation, CniPortMapping, CniRuntimeConfig,
    ExternalCniRunner, IpamAllocator, cni_operation_metrics,
};
use tachyk_net::{
    DNS_TYPE_A, DNS_TYPE_SRV, EndpointIdentity, EndpointRegistry, IpBlock, L4ProxyServer,
    LabelSelector, LabelSelectorRequirement, LbPolicy, NetworkPolicy, NetworkPolicyEgressRule,
    NetworkPolicyEngine, NetworkPolicyIngressRule, NetworkPolicyPeer, NetworkPolicyPort,
    PolicyDirection, PolicyProtocol, PolicyVerdict, Service, build_dns_query, handle_dns_packet,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Pure-Rust CNI 1.0.0 mock plugin source compiled once per test process via `rustc`.
///
/// Inspects `argv[0]` to behave as `cilium-cni`, `calico`, `flannel`, `multus`,
/// `portmap`, `bandwidth`, `bridge`, or `fail-plugin`, validates CNI 1.0.0 env vars,
/// appends an audit line to `auditLog` (when present in the stdin JSON config), and emits
/// spec-compliant CNI 1.0.0 JSON on stdout.
const MOCK_CNI_PLUGIN_RS: &str = r#"
use std::env;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::Path;

fn extract_str<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{}\":\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn main() {
    let argv0 = env::args().next().unwrap_or_default();
    let plugin = Path::new(&argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();

    let cmd = env::var("CNI_COMMAND").unwrap_or_default();
    let cid = env::var("CNI_CONTAINERID").unwrap_or_default();
    let netns = env::var("CNI_NETNS").unwrap_or_default();
    let ifname = env::var("CNI_IFNAME").unwrap_or_default();
    let cni_args = env::var("CNI_ARGS").unwrap_or_default();
    let cni_path = env::var("CNI_PATH").unwrap_or_default();

    let mut stdin_buf = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_buf);

    if let Some(audit_path) = extract_str(&stdin_buf, "auditLog") {
        let has_prev = stdin_buf.contains("\"prevResult\"");
        let rc_slice = stdin_buf
            .find("\"runtimeConfig\":")
            .map(|i| {
                let rest = &stdin_buf[i + "\"runtimeConfig\":".len()..];
                let mut depth = 0i32;
                let mut end = 0usize;
                for (pos, ch) in rest.char_indices() {
                    match ch {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                end = pos + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                &rest[..end]
            })
            .unwrap_or("");
        let has_portmap = rc_slice.contains("\"portMappings\"");
        let has_bw = rc_slice.contains("\"bandwidth\"");
        let has_ips = rc_slice.contains("\"ips\":");
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(audit_path) {
            let _ = writeln!(
                f,
                "cmd={cmd}|plugin={plugin}|cid={cid}|netns={netns}|ifname={ifname}|args={cni_args}|path={cni_path}|prev={has_prev}|portmap={has_portmap}|bw={has_bw}|ips={has_ips}"
            );
        }
    }

    match cmd.as_str() {
        "VERSION" => {
            println!(
                "{}",
                "{\"cniVersion\":\"1.0.0\",\"supportedVersions\":[\"0.3.1\",\"0.4.0\",\"1.0.0\"]}"
            );
        }
        "ADD" => {
            if plugin == "fail-plugin" {
                println!(
                    "{}",
                    "{\"cniVersion\":\"1.0.0\",\"code\":7,\"msg\":\"IPAM pool exhausted\",\"details\":\"no free addresses in 10.244.9.0/24\"}"
                );
                std::process::exit(1);
            }
            if stdin_buf.contains("\"dualStack\":true") {
                println!(
                    "{{\"cniVersion\":\"1.0.0\",\"interfaces\":[{{\"name\":\"veth0a1b\",\"mac\":\"02:42:ac:11:00:01\"}},{{\"name\":\"{ifname}\",\"mac\":\"02:42:ac:11:00:02\",\"sandbox\":\"{netns}\"}}],\"ips\":[{{\"address\":\"10.244.4.12/24\",\"gateway\":\"10.244.4.1\",\"interface\":1}},{{\"address\":\"fd00:10:244:4::12/64\",\"gateway\":\"fd00:10:244:4::1\",\"interface\":1}}],\"routes\":[{{\"dst\":\"0.0.0.0/0\",\"gw\":\"10.244.4.1\"}},{{\"dst\":\"::/0\",\"gw\":\"fd00:10:244:4::1\"}}],\"dns\":{{\"nameservers\":[\"10.96.0.10\",\"fd00:10:96::10\"],\"domain\":\"cluster.local\",\"search\":[\"default.svc.cluster.local\",\"svc.cluster.local\"],\"options\":[\"ndots:5\"]}}}}"
                );
                return;
            }
            if let Some(idx) = stdin_buf.find("\"prevResult\":") {
                let rest = &stdin_buf[idx + "\"prevResult\":".len()..];
                let mut depth = 0i32;
                let mut end = 0usize;
                for (i, ch) in rest.char_indices() {
                    match ch {
                        '{' => depth += 1,
                        '}' => {
                            depth -= 1;
                            if depth == 0 {
                                end = i + 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                }
                if end > 0 {
                    println!("{}", &rest[..end]);
                    return;
                }
            }
            let ip = match plugin.as_str() {
                "cilium-cni" => "10.244.1.10/24",
                "calico" => "10.244.2.20/24",
                "flannel" => "10.244.3.30/24",
                "multus" => "10.244.5.50/24",
                _ => "10.244.0.10/16",
            };
            let gw = match plugin.as_str() {
                "cilium-cni" => "10.244.1.1",
                "calico" => "10.244.2.1",
                "flannel" => "10.244.3.1",
                "multus" => "10.244.5.1",
                _ => "10.244.0.1",
            };
            println!(
                "{{\"cniVersion\":\"1.0.0\",\"interfaces\":[{{\"name\":\"{ifname}\",\"mac\":\"02:42:0a:f4:00:10\",\"sandbox\":\"{netns}\"}}],\"ips\":[{{\"address\":\"{ip}\",\"gateway\":\"{gw}\",\"interface\":0}}],\"routes\":[{{\"dst\":\"0.0.0.0/0\",\"gw\":\"{gw}\"}}],\"dns\":{{\"nameservers\":[\"10.96.0.10\"]}}}}"
            );
        }
        "CHECK" => {
            if stdin_buf.contains("\"simulateDrift\":true") {
                println!(
                    "{}",
                    "{\"cniVersion\":\"1.0.0\",\"code\":11,\"msg\":\"interface drift detected\",\"details\":\"expected eth0 ip missing in netns\"}"
                );
                std::process::exit(1);
            }
            if !stdin_buf.contains("\"prevResult\"") {
                println!(
                    "{}",
                    "{\"cniVersion\":\"1.0.0\",\"code\":4,\"msg\":\"missing prevResult\",\"details\":\"CNI 1.0.0 CHECK requires prevResult\"}"
                );
                std::process::exit(1);
            }
        }
        "DEL" => {}
        other => {
            eprintln!("unsupported CNI_COMMAND: {other}");
            std::process::exit(2);
        }
    }
}
"#;

struct CompiledMockPlugin {
    _dir: TempDir,
    binary: PathBuf,
}

fn compiled_mock_plugin() -> &'static Path {
    static BIN: OnceLock<CompiledMockPlugin> = OnceLock::new();
    &BIN.get_or_init(|| {
        let dir = TempDir::new().expect("tempdir for mock cni plugin");
        let src = dir.path().join("mock_cni.rs");
        let bin = dir.path().join("mock_cni");
        fs::write(&src, MOCK_CNI_PLUGIN_RS).expect("write mock cni source");
        let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
        let status = Command::new(rustc)
            .arg("--edition=2021")
            .arg("-O")
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("invoke rustc to compile pure-Rust mock CNI plugin");
        assert!(status.success(), "rustc failed compiling mock CNI plugin");
        CompiledMockPlugin {
            _dir: dir,
            binary: bin,
        }
    })
    .binary
}

fn install_mock_plugins(bin_dir: &Path, names: &[&str]) {
    let base = compiled_mock_plugin();
    for name in names {
        symlink(base, bin_dir.join(name)).expect("symlink mock cni plugin");
    }
}

fn read_audit_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(String::from)
        .collect()
}

// ---------------------------------------------------------------------------
// CNI 1.0.0 External Plugin Conformance Tests
// ---------------------------------------------------------------------------

#[test]
fn conformance_single_plugin_conf_add_check_del_version() {
    let tmp = TempDir::new().unwrap();
    let conf_dir = tmp.path().join("net.d");
    let bin_dir = tmp.path().join("bin");
    let audit = tmp.path().join("audit.log");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    install_mock_plugins(&bin_dir, &["flannel"]);

    fs::write(
        conf_dir.join("10-flannel.conf"),
        serde_json::json!({
            "cniVersion": "1.0.0",
            "name": "cbr0",
            "type": "flannel",
            "auditLog": audit.to_str().unwrap()
        })
        .to_string(),
    )
    .unwrap();

    let runner = ExternalCniRunner::new(&conf_dir, &bin_dir);
    let ver = runner.version("flannel").unwrap();
    assert_eq!(ver.cni_version, "1.0.0");
    assert!(ver.supported_versions.iter().any(|v| v == "1.0.0"));

    let inv = CniInvocation::for_k8s_pod(
        "cid-single-1",
        "/var/run/netns/cni-single-1",
        "eth0",
        "api-0",
        "default",
        "uid-s1",
    );

    let res = runner.add(&inv).unwrap();
    assert_eq!(res.cni_version, "1.0.0");
    assert_eq!(res.first_ipv4(), Some(Ipv4Addr::new(10, 244, 3, 30)));
    assert_eq!(res.interfaces.len(), 1);
    assert_eq!(res.interfaces[0].name, "eth0");
    assert_eq!(res.routes[0].dst, "0.0.0.0/0");
    assert_eq!(res.dns.nameservers, vec!["10.96.0.10"]);

    runner.check(&inv, &res).unwrap();
    runner.del(&inv, Some(&res)).unwrap();

    let lines = read_audit_lines(&audit);
    assert_eq!(lines.len(), 3);
    assert!(lines[0].starts_with(
        "cmd=ADD|plugin=flannel|cid=cid-single-1|netns=/var/run/netns/cni-single-1|ifname=eth0|"
    ));
    assert!(lines[1].starts_with("cmd=CHECK|plugin=flannel|"));
    assert!(lines[1].contains("prev=true"));
    assert!(lines[2].starts_with("cmd=DEL|plugin=flannel|"));
}

#[test]
fn conformance_chained_conflist_forward_add_check_and_reverse_del() {
    let tmp = TempDir::new().unwrap();
    let conf_dir = tmp.path().join("net.d");
    let bin_dir = tmp.path().join("bin");
    let audit = tmp.path().join("audit.log");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    install_mock_plugins(&bin_dir, &["calico", "portmap", "bandwidth"]);

    fs::write(
        conf_dir.join("10-calico.conflist"),
        serde_json::json!({
            "cniVersion": "1.0.0",
            "name": "k8s-pod-network",
            "plugins": [
                { "type": "calico", "auditLog": audit.to_str().unwrap() },
                { "type": "portmap", "capabilities": { "portMappings": true }, "auditLog": audit.to_str().unwrap() },
                { "type": "bandwidth", "capabilities": { "bandwidth": true }, "auditLog": audit.to_str().unwrap() }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let runner = ExternalCniRunner::new(&conf_dir, &bin_dir);
    let inv = CniInvocation::for_k8s_pod(
        "cid-chain-1",
        "/var/run/netns/cni-chain-1",
        "eth0",
        "web-1",
        "prod",
        "uid-c1",
    );

    let res = runner.add(&inv).unwrap();
    assert_eq!(res.first_ipv4(), Some(Ipv4Addr::new(10, 244, 2, 20)));

    runner.check(&inv, &res).unwrap();
    runner.del(&inv, Some(&res)).unwrap();

    let lines = read_audit_lines(&audit);
    assert_eq!(lines.len(), 9);

    // ADD runs forward: calico -> portmap -> bandwidth; prevResult threaded to 2nd & 3rd.
    assert!(lines[0].contains("cmd=ADD|plugin=calico|") && lines[0].contains("prev=false"));
    assert!(lines[1].contains("cmd=ADD|plugin=portmap|") && lines[1].contains("prev=true"));
    assert!(lines[2].contains("cmd=ADD|plugin=bandwidth|") && lines[2].contains("prev=true"));

    // CHECK runs forward: calico -> portmap -> bandwidth with prevResult on all.
    assert!(lines[3].contains("cmd=CHECK|plugin=calico|") && lines[3].contains("prev=true"));
    assert!(lines[4].contains("cmd=CHECK|plugin=portmap|") && lines[4].contains("prev=true"));
    assert!(lines[5].contains("cmd=CHECK|plugin=bandwidth|") && lines[5].contains("prev=true"));

    // DEL runs in reverse: bandwidth -> portmap -> calico.
    assert!(lines[6].contains("cmd=DEL|plugin=bandwidth|"));
    assert!(lines[7].contains("cmd=DEL|plugin=portmap|"));
    assert!(lines[8].contains("cmd=DEL|plugin=calico|"));
}

#[test]
fn conformance_lexicographical_config_priority_and_skip_invalid() {
    let tmp = TempDir::new().unwrap();
    let conf_dir = tmp.path().join("net.d");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    install_mock_plugins(&bin_dir, &["cilium-cni", "calico", "bridge"]);

    fs::write(
        conf_dir.join(".00-hidden.conf"),
        r#"{"cniVersion":"1.0.0","name":"hidden","type":"bridge"}"#,
    )
    .unwrap();
    fs::write(conf_dir.join("01-corrupt.conflist"), "{broken").unwrap();
    fs::write(conf_dir.join("02-metadata.json"), r#"{"note":"not-cni"}"#).unwrap();
    fs::write(
        conf_dir.join("05-cilium.conflist"),
        r#"{"cniVersion":"1.0.0","name":"cilium","plugins":[{"type":"cilium-cni"}]}"#,
    )
    .unwrap();
    fs::write(
        conf_dir.join("10-calico.conflist"),
        r#"{"cniVersion":"1.0.0","name":"calico","plugins":[{"type":"calico"}]}"#,
    )
    .unwrap();
    fs::write(
        conf_dir.join("99-loopback.conf"),
        r#"{"cniVersion":"1.0.0","name":"lo","type":"bridge"}"#,
    )
    .unwrap();

    let runner = ExternalCniRunner::new(&conf_dir, &bin_dir);
    let inv = CniInvocation::for_k8s_pod("cid-prio", "/var/run/netns/p", "eth0", "p", "ns", "u");
    let res = runner.add(&inv).unwrap();
    // 05-cilium.conflist wins -> cilium-cni assigns 10.244.1.10/24.
    assert_eq!(res.first_ipv4(), Some(Ipv4Addr::new(10, 244, 1, 10)));
}

#[test]
fn conformance_k8s_cni_args_and_runtime_config_capabilities() {
    let tmp = TempDir::new().unwrap();
    let conf_dir = tmp.path().join("net.d");
    let bin_dir = tmp.path().join("bin");
    let audit = tmp.path().join("audit.log");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    install_mock_plugins(&bin_dir, &["multus", "portmap", "bandwidth"]);

    fs::write(
        conf_dir.join("00-multus.conflist"),
        serde_json::json!({
            "cniVersion": "1.0.0",
            "name": "multus-cni-network",
            "plugins": [
                { "type": "multus", "capabilities": { "ips": true }, "auditLog": audit.to_str().unwrap() },
                { "type": "portmap", "capabilities": { "portMappings": true }, "auditLog": audit.to_str().unwrap() },
                { "type": "bandwidth", "capabilities": { "bandwidth": true }, "auditLog": audit.to_str().unwrap() }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let mut inv = CniInvocation::for_k8s_pod(
        "cid-rc-1",
        "/var/run/netns/rc1",
        "eth0",
        "payments-0",
        "billing",
        "uid-9999",
    );
    inv.runtime_config = CniRuntimeConfig {
        port_mappings: vec![CniPortMapping {
            host_port: 8443,
            container_port: 443,
            protocol: "tcp".to_string(),
            host_ip: Some("0.0.0.0".to_string()),
        }],
        bandwidth: Some(CniBandwidth {
            ingress_rate: 10_000_000,
            ingress_burst: 1_000_000,
            egress_rate: 10_000_000,
            egress_burst: 1_000_000,
        }),
        ips: vec!["10.244.5.50".to_string()],
    };

    let runner = ExternalCniRunner::new(&conf_dir, &bin_dir);
    let _res = runner.add(&inv).unwrap();

    let lines = read_audit_lines(&audit);
    assert_eq!(lines.len(), 3);
    let expected_args = "args=K8S_POD_INFRA_CONTAINER_ID=cid-rc-1;K8S_POD_NAME=payments-0;K8S_POD_NAMESPACE=billing;K8S_POD_UID=uid-9999";
    for l in &lines {
        assert!(l.contains(expected_args), "missing K8S CNI_ARGS in: {l}");
    }
    // multus declared ips:true only
    assert!(
        lines[0].contains("ips=true")
            && lines[0].contains("portmap=false")
            && lines[0].contains("bw=false")
    );
    // portmap declared portMappings:true only
    assert!(
        lines[1].contains("portmap=true")
            && lines[1].contains("bw=false")
            && lines[1].contains("ips=false")
    );
    // bandwidth declared bandwidth:true only
    assert!(
        lines[2].contains("bw=true")
            && lines[2].contains("portmap=false")
            && lines[2].contains("ips=false")
    );
}

#[test]
fn conformance_mid_chain_add_failure_triggers_reverse_del_rollback_and_structured_error() {
    let tmp = TempDir::new().unwrap();
    let conf_dir = tmp.path().join("net.d");
    let bin_dir = tmp.path().join("bin");
    let audit = tmp.path().join("audit.log");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    install_mock_plugins(&bin_dir, &["cilium-cni", "portmap", "fail-plugin"]);

    fs::write(
        conf_dir.join("05-cilium.conflist"),
        serde_json::json!({
            "cniVersion": "1.0.0",
            "name": "cilium-rollback-test",
            "plugins": [
                { "type": "cilium-cni", "auditLog": audit.to_str().unwrap() },
                { "type": "portmap", "auditLog": audit.to_str().unwrap() },
                { "type": "fail-plugin", "auditLog": audit.to_str().unwrap() }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let runner = ExternalCniRunner::new(&conf_dir, &bin_dir);
    let inv = CniInvocation::for_k8s_pod("cid-rb", "/var/run/netns/rb", "eth0", "p", "ns", "u");

    let err = runner.add(&inv).unwrap_err();
    match err {
        CniError::PluginStructuredError {
            plugin,
            code,
            msg,
            details,
        } => {
            assert_eq!(plugin, "fail-plugin");
            assert_eq!(code, 7);
            assert_eq!(msg, "IPAM pool exhausted");
            assert!(details.contains("10.244.9.0/24"));
        }
        other => panic!("expected PluginStructuredError, got: {other:?}"),
    }

    let lines = read_audit_lines(&audit);
    assert_eq!(
        lines.len(),
        5,
        "expected 3 ADDs + 2 reverse DEL rollbacks: {lines:?}"
    );
    assert!(lines[0].contains("cmd=ADD|plugin=cilium-cni|"));
    assert!(lines[1].contains("cmd=ADD|plugin=portmap|"));
    assert!(lines[2].contains("cmd=ADD|plugin=fail-plugin|"));
    assert!(lines[3].contains("cmd=DEL|plugin=portmap|"));
    assert!(lines[4].contains("cmd=DEL|plugin=cilium-cni|"));
}

#[test]
fn conformance_idempotent_del_and_check_drift_detection() {
    let tmp = TempDir::new().unwrap();
    let conf_dir = tmp.path().join("net.d");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    install_mock_plugins(&bin_dir, &["calico"]);

    fs::write(
        conf_dir.join("10-calico.conf"),
        serde_json::json!({
            "cniVersion": "1.0.0",
            "name": "calico-drift",
            "type": "calico",
            "simulateDrift": true
        })
        .to_string(),
    )
    .unwrap();

    let runner = ExternalCniRunner::new(&conf_dir, &bin_dir);
    let inv = CniInvocation::for_k8s_pod("cid-drift", "/var/run/netns/d", "eth0", "p", "ns", "u");
    let res = runner.add(&inv).unwrap();

    // CHECK detects drift and returns structured CNI error code 11.
    let err = runner.check(&inv, &res).unwrap_err();
    assert!(matches!(
        err,
        CniError::PluginStructuredError { code: 11, .. }
    ));

    // DEL is idempotent (succeeds twice).
    runner.del(&inv, Some(&res)).unwrap();
    runner.del(&inv, Some(&res)).unwrap();

    // disableCheck: true skips CHECK cleanly.
    fs::write(
        conf_dir.join("10-calico.conf"),
        serde_json::json!({
            "cniVersion": "1.0.0",
            "name": "calico-drift",
            "disableCheck": true,
            "type": "calico",
            "simulateDrift": true
        })
        .to_string(),
    )
    .unwrap();
    runner.check(&inv, &res).unwrap();
}

#[test]
fn conformance_dual_stack_ipv4_ipv6_interfaces_routes_and_dns() {
    let tmp = TempDir::new().unwrap();
    let conf_dir = tmp.path().join("net.d");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    install_mock_plugins(&bin_dir, &["cilium-cni"]);

    fs::write(
        conf_dir.join("05-cilium.conf"),
        serde_json::json!({
            "cniVersion": "1.0.0",
            "name": "cilium-dualstack",
            "type": "cilium-cni",
            "dualStack": true
        })
        .to_string(),
    )
    .unwrap();

    let runner = ExternalCniRunner::new(&conf_dir, &bin_dir);
    let inv = CniInvocation::for_k8s_pod("cid-ds", "/var/run/netns/ds", "eth0", "p", "ns", "u");
    let res = runner.add(&inv).unwrap();

    assert_eq!(res.interfaces.len(), 2);
    assert_eq!(res.interfaces[0].name, "veth0a1b");
    assert_eq!(res.interfaces[1].name, "eth0");
    assert_eq!(
        res.interfaces[1].sandbox.as_deref(),
        Some("/var/run/netns/ds")
    );

    let ips = res.parsed_ips();
    assert_eq!(
        ips,
        vec![
            IpAddr::V4(Ipv4Addr::new(10, 244, 4, 12)),
            IpAddr::V6("fd00:10:244:4::12".parse::<Ipv6Addr>().unwrap()),
        ]
    );
    assert_eq!(res.first_ipv4(), Some(Ipv4Addr::new(10, 244, 4, 12)));
    assert_eq!(res.routes.len(), 2);
    assert_eq!(res.routes[1].dst, "::/0");
    assert_eq!(res.dns.domain.as_deref(), Some("cluster.local"));
    assert_eq!(res.dns.nameservers, vec!["10.96.0.10", "fd00:10:96::10"]);
    assert_eq!(res.dns.options, vec!["ndots:5"]);
}

#[test]
fn conformance_prometheus_metrics_increment_for_external_cni() {
    let before = cni_operation_metrics();

    let tmp = TempDir::new().unwrap();
    let conf_dir = tmp.path().join("net.d");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&conf_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    install_mock_plugins(&bin_dir, &["cilium-cni"]);

    fs::write(
        conf_dir.join("05-cilium.conf"),
        r#"{"cniVersion":"1.0.0","name":"cilium","type":"cilium-cni"}"#,
    )
    .unwrap();

    let runner = ExternalCniRunner::new(&conf_dir, &bin_dir);
    let _ = runner.version("cilium-cni").unwrap();
    let inv = CniInvocation::for_k8s_pod("cid-m", "/var/run/netns/m", "eth0", "p", "ns", "u");
    let res = runner.add(&inv).unwrap();
    runner.check(&inv, &res).unwrap();
    runner.del(&inv, Some(&res)).unwrap();

    // Missing config directory increments error counter.
    let missing_runner = ExternalCniRunner::new(tmp.path().join("missing"), &bin_dir);
    assert!(matches!(
        missing_runner.add(&inv),
        Err(CniError::ConfigNotFound(_))
    ));

    let after = cni_operation_metrics();
    assert!(after.external_version_ok > before.external_version_ok);
    assert!(after.external_add_ok > before.external_add_ok);
    assert!(after.external_check_ok > before.external_check_ok);
    assert!(after.external_del_ok > before.external_del_ok);
    assert!(after.external_add_err > before.external_add_err);
    // Ensure metric series renders all 12 labeled combinations.
    assert_eq!(after.series().len(), 12);
    assert_eq!(CniCommand::Version.metric_label(), "version");
}

// ---------------------------------------------------------------------------
// Built-in tachyk-net Parity Tests (IPAM, NetworkPolicy, DNS, L4 Proxy)
// ---------------------------------------------------------------------------

#[test]
fn parity_builtin_ipam_boundaries_exhaustion_and_reuse() {
    assert!(matches!(
        IpamAllocator::from_cidr("10.244.0.0/31"),
        Err(CniError::InvalidCidr(_))
    ));
    assert!(matches!(
        IpamAllocator::from_cidr("not-a-cidr"),
        Err(CniError::InvalidCidr(_))
    ));

    // /29 has 8 addresses: .0 net, .1 gw, .2..=.6 hosts (5 usable), .7 broadcast
    let ipam = IpamAllocator::from_cidr("10.244.8.0/29").unwrap();
    assert_eq!(ipam.subnet_cidr(), "10.244.8.0/29");
    assert_eq!(ipam.gateway(), Ipv4Addr::new(10, 244, 8, 1));
    assert_eq!(ipam.prefix_len(), 29);

    let mut allocated = Vec::new();
    for i in 0..5 {
        allocated.push(ipam.allocate(&format!("pod-{i}")).unwrap());
    }
    assert_eq!(allocated[0], Ipv4Addr::new(10, 244, 8, 2));
    assert_eq!(allocated[4], Ipv4Addr::new(10, 244, 8, 6));
    assert!(matches!(
        ipam.allocate("pod-overflow"),
        Err(CniError::SubnetExhausted)
    ));

    // Release middle slot and confirm deterministic reuse.
    assert_eq!(ipam.release("pod-2"), Some(Ipv4Addr::new(10, 244, 8, 4)));
    assert_eq!(
        ipam.allocate("pod-reused").unwrap(),
        Ipv4Addr::new(10, 244, 8, 4)
    );
}

#[test]
fn parity_builtin_network_policy_default_deny_selectors_and_cidr_except() {
    let mut engine = NetworkPolicyEngine::new(Vec::new());

    let db_labels = BTreeMap::from([("app".to_string(), "postgres".to_string())]);
    let db = EndpointIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(10, 244, 1, 10)),
        namespace: Some("prod".to_string()),
        namespace_labels: BTreeMap::from([("env".to_string(), "prod".to_string())]),
        pod_labels: db_labels.clone(),
    };

    let api = EndpointIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(10, 244, 1, 20)),
        namespace: Some("prod".to_string()),
        namespace_labels: BTreeMap::from([("env".to_string(), "prod".to_string())]),
        pod_labels: BTreeMap::from([("app".to_string(), "api".to_string())]),
    };

    let external_allowed = EndpointIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 5)),
        namespace: None,
        namespace_labels: BTreeMap::new(),
        pod_labels: BTreeMap::new(),
    };

    let external_excepted = EndpointIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 129)),
        namespace: None,
        namespace_labels: BTreeMap::new(),
        pod_labels: BTreeMap::new(),
    };

    // Before any policy: default allow.
    assert_eq!(
        engine.evaluate(
            PolicyDirection::Ingress,
            &api,
            &db,
            PolicyProtocol::Tcp,
            5432
        ),
        PolicyVerdict::Allow
    );

    // Add default-deny ingress + egress policy for app=postgres in prod.
    engine.upsert(NetworkPolicy {
        namespace: "prod".to_string(),
        name: "db-policy".to_string(),
        pod_selector: LabelSelector {
            match_labels: db_labels,
            match_expressions: Vec::new(),
        },
        policy_types: vec![PolicyDirection::Ingress, PolicyDirection::Egress],
        ingress: vec![NetworkPolicyIngressRule {
            from: vec![
                NetworkPolicyPeer {
                    pod_selector: Some(LabelSelector {
                        match_labels: BTreeMap::new(),
                        match_expressions: vec![LabelSelectorRequirement {
                            key: "app".to_string(),
                            operator: "In".to_string(),
                            values: vec!["api".to_string()],
                        }],
                    }),
                    namespace_selector: Some(LabelSelector {
                        match_labels: BTreeMap::from([("env".to_string(), "prod".to_string())]),
                        match_expressions: Vec::new(),
                    }),
                    ip_block: None,
                },
                NetworkPolicyPeer {
                    pod_selector: None,
                    namespace_selector: None,
                    ip_block: Some(IpBlock {
                        cidr: "192.168.10.0/24".to_string(),
                        except: vec!["192.168.10.128/25".to_string()],
                    }),
                },
            ],
            ports: vec![NetworkPolicyPort {
                protocol: PolicyProtocol::Tcp,
                port: Some(5432),
                end_port: None,
            }],
        }],
        egress: Vec::<NetworkPolicyEgressRule>::new(),
    });

    // Allowed: api pod on TCP/5432.
    assert_eq!(
        engine.evaluate(
            PolicyDirection::Ingress,
            &api,
            &db,
            PolicyProtocol::Tcp,
            5432
        ),
        PolicyVerdict::Allow
    );
    // Denied: api pod on wrong port TCP/80.
    assert_eq!(
        engine.evaluate(PolicyDirection::Ingress, &api, &db, PolicyProtocol::Tcp, 80),
        PolicyVerdict::Deny
    );
    // Allowed: external CIDR 192.168.10.5 inside /24 and outside except /25.
    assert_eq!(
        engine.evaluate(
            PolicyDirection::Ingress,
            &external_allowed,
            &db,
            PolicyProtocol::Tcp,
            5432
        ),
        PolicyVerdict::Allow
    );
    // Denied: 192.168.10.129 falls into except 192.168.10.128/25.
    assert_eq!(
        engine.evaluate(
            PolicyDirection::Ingress,
            &external_excepted,
            &db,
            PolicyProtocol::Tcp,
            5432
        ),
        PolicyVerdict::Deny
    );
    // Denied: egress has empty rules list -> default deny egress.
    assert_eq!(
        engine.evaluate(PolicyDirection::Egress, &db, &api, PolicyProtocol::Tcp, 443),
        PolicyVerdict::Deny
    );
}

#[tokio::test]
async fn parity_builtin_in_memory_dns_and_l4_proxy() {
    // 1. Start a local TCP echo backend.
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = backend_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = sock.read(&mut buf).await {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    // 2. Populate EndpointRegistry with a Service and a Running Pod matching its selector.
    let registry = EndpointRegistry::new();
    let svc = Service {
        namespace: "default".to_string(),
        name: "echo".to_string(),
        cluster_ip: Ipv4Addr::new(10, 96, 0, 50),
        port: 8080,
        target_port: backend_addr.port(),
        selector: BTreeMap::from([("app".to_string(), "echo".to_string())]),
        lb_policy: LbPolicy::RoundRobin,
    };
    let pod = tachyk_scheduler::Pod {
        namespace: "default".to_string(),
        name: "echo-0".to_string(),
        labels: BTreeMap::from([("app".to_string(), "echo".to_string())]),
        phase: tachyk_scheduler::PodPhase::Running,
        pod_ip: Some("127.0.0.1".to_string()),
        pod_port: Some(backend_addr.port()),
        ..tachyk_scheduler::Pod::default()
    };
    registry.replace_all(
        vec![("services/default/echo".to_string(), svc)],
        vec![("pods/default/echo-0".to_string(), pod)],
    );

    // 3. Verify in-memory DNS resolves A and SRV records for echo.default.svc.cluster.local.
    let snap = registry.snapshot();
    let q_a = build_dns_query(0x1234, "echo.default.svc.cluster.local", DNS_TYPE_A);
    let mut resp = Vec::with_capacity(512);
    assert!(handle_dns_packet(&q_a, &snap, &mut resp));
    assert!(resp.len() > 12);
    assert_eq!(resp[3] & 0x0f, 0, "expected NOERROR rcode");
    // Last 4 bytes of A record RDATA are 10.96.0.50.
    assert_eq!(&resp[resp.len() - 4..], &[10, 96, 0, 50]);

    let q_srv = build_dns_query(0x5678, "echo.default.svc.cluster.local", DNS_TYPE_SRV);
    assert!(handle_dns_packet(&q_srv, &snap, &mut resp));
    assert!(resp.len() > 12);
    assert_eq!(resp[3] & 0x0f, 0, "expected NOERROR rcode for SRV");

    // 4. Verify L4ProxyServer forwards TCP traffic to the backend.
    let proxy = L4ProxyServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        registry.clone(),
        Some(("default".to_string(), "echo".to_string())),
    )
    .unwrap();
    let proxy_addr = proxy.local_addr();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let proxy_task = tokio::spawn(async move {
        let _ = proxy
            .serve(async {
                let _ = stop_rx.await;
            })
            .await;
    });

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(b"tachyk-cni-parity").await.unwrap();
    let mut echo = [0u8; 17];
    client.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"tachyk-cni-parity");

    let _ = stop_tx.send(());
    let _ = proxy_task.await;
    let _ = backend_task.await;
}
