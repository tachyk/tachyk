//! Overlay startup wiring: disabled mode spawns nothing, enabled mode mirrors
//! Node objects, reconciles peers through a recording executor, tracks the
//! node's pod CIDR for IPAM, and shuts down cleanly.

use parking_lot::Mutex;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tachyk_agent::overlay_sync::{
    DEFAULT_LOCAL_POD_CIDR, NodePodIpam, OverlayMode, OverlaySettings, build_overlay_config,
    spawn_overlay_task, start_overlay,
};
use tachyk_agent::{AgentConfig, NodeAgent};
use tachyk_api::{Endpoint, Server};
use tachyk_net::overlay::{OverlayCommand, OverlayError, OverlayExecutor, OverlayReconciler};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;

#[derive(Clone, Default)]
struct RecordingExecutor {
    cmds: Arc<Mutex<Vec<String>>>,
}

impl OverlayExecutor for RecordingExecutor {
    fn run(&mut self, cmd: &OverlayCommand) -> Result<(), OverlayError> {
        self.cmds.lock().push(cmd.display());
        Ok(())
    }
}

async fn start_server() -> (TempDir, Arc<Store>, Endpoint) {
    let dir = TempDir::new().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
    let ep = Endpoint::Unix(dir.path().join("api.sock"));
    let server = Server::bind(&ep, Arc::clone(&store)).await.unwrap();
    tokio::spawn(async move {
        let _ = server.serve(std::future::pending::<()>()).await;
    });
    (dir, store, ep)
}

fn put_node(store: &Store, name: &str, ip: &str, cidr: Option<&str>) {
    let mut spec = json!({});
    if let Some(c) = cidr {
        spec["podCIDR"] = json!(c);
        spec["podCIDRs"] = json!([c]);
    }
    let node = json!({
        "apiVersion": "v1",
        "kind": "Node",
        "metadata": {"name": name},
        "spec": spec,
        "status": {"addresses": [{"type": "InternalIP", "address": ip}]},
    });
    store
        .put(
            format!("k8s/v1/nodes/_cluster/{name}").into_bytes(),
            serde_json::to_vec(&node).unwrap(),
        )
        .unwrap();
}

async fn wait_until(mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..200 {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cond()
}

#[test]
fn overlay_mode_parses_and_defaults_to_none() {
    assert_eq!("".parse::<OverlayMode>().unwrap(), OverlayMode::None);
    assert_eq!("none".parse::<OverlayMode>().unwrap(), OverlayMode::None);
    assert_eq!("VXLAN".parse::<OverlayMode>().unwrap(), OverlayMode::Vxlan);
    assert_eq!(
        "wireguard".parse::<OverlayMode>().unwrap(),
        OverlayMode::Wireguard
    );
    assert!("gre".parse::<OverlayMode>().is_err());
    assert_eq!(OverlaySettings::default().mode, OverlayMode::None);
}

#[test]
fn overlay_config_applies_interface_and_port() {
    let settings = OverlaySettings {
        mode: OverlayMode::Vxlan,
        interface: Some("eth1".into()),
        port: Some(8472),
        ..Default::default()
    };
    let cfg = build_overlay_config(&settings, "node-a", "10.0.0.1".parse().unwrap(), 1500).unwrap();
    assert_eq!(cfg.vxlan_parent.as_deref(), Some("eth1"));
    assert_eq!(cfg.vxlan_port, 8472);

    let bad_port = OverlaySettings {
        port: Some(1234),
        ..settings
    };
    assert!(build_overlay_config(&bad_port, "node-a", "10.0.0.1".parse().unwrap(), 1500).is_err());

    let wg = OverlaySettings {
        mode: OverlayMode::Wireguard,
        ..Default::default()
    };
    // WireGuard requires a private key file.
    assert!(build_overlay_config(&wg, "node-a", "10.0.0.1".parse().unwrap(), 1500).is_err());
}

#[test]
fn node_ipam_uses_assigned_cidr_and_falls_back_to_default() {
    let ipam = NodePodIpam::new();
    assert_eq!(ipam.pod_cidr(), DEFAULT_LOCAL_POD_CIDR);
    assert!(!ipam.is_node_assigned());
    assert_eq!(
        ipam.allocator().allocate("pod-1").unwrap().to_string(),
        "10.244.0.2"
    );

    assert!(ipam.set_node_pod_cidr(Some("10.244.7.0/24")));
    assert!(ipam.is_node_assigned());
    assert_eq!(ipam.pod_cidr(), "10.244.7.0/24");
    assert_eq!(
        ipam.allocator().allocate("pod-1").unwrap().to_string(),
        "10.244.7.2"
    );

    // Invalid values fall back to the local default.
    ipam.set_node_pod_cidr(Some("garbage"));
    assert_eq!(ipam.pod_cidr(), DEFAULT_LOCAL_POD_CIDR);
    ipam.set_node_pod_cidr(Some("10.244.9.0/24"));
    ipam.set_node_pod_cidr(None);
    assert_eq!(ipam.pod_cidr(), DEFAULT_LOCAL_POD_CIDR);
    assert!(!ipam.is_node_assigned());
}

#[tokio::test]
async fn disabled_overlay_spawns_nothing() {
    let work = TempDir::new().unwrap();
    let agent = NodeAgent::new(AgentConfig {
        endpoint: Endpoint::Unix(work.path().join("missing.sock")),
        node_name: "node-a".into(),
        work_dir: work.path().join("pods"),
        ..AgentConfig::default()
    })
    .unwrap();
    assert!(agent.start_overlay().unwrap().is_none());
    let started = start_overlay(
        Endpoint::Unix(work.path().join("missing.sock")),
        "node-a".into(),
        OverlaySettings::default(),
        agent.pod_ipam(),
    )
    .unwrap();
    assert!(started.is_none());
}

#[tokio::test]
async fn overlay_sync_reconciles_peers_tracks_pod_cidr_and_shuts_down() {
    let (_dir, store, ep) = start_server().await;
    put_node(&store, "node-a", "10.0.0.1", Some("10.244.3.0/24"));
    put_node(&store, "node-b", "10.0.0.2", Some("10.244.4.0/24"));
    // node-c has no podCIDR yet and must not become a peer until it gets one.
    put_node(&store, "node-c", "10.0.0.3", None);

    let settings = OverlaySettings {
        mode: OverlayMode::Vxlan,
        ..Default::default()
    };
    let cfg = build_overlay_config(&settings, "node-a", "10.0.0.1".parse().unwrap(), 1500).unwrap();
    let exec = RecordingExecutor::default();
    let cmds = Arc::clone(&exec.cmds);
    let ipam = Arc::new(NodePodIpam::new());
    let handle = spawn_overlay_task(
        ep,
        "node-a".into(),
        OverlayReconciler::new(cfg).unwrap(),
        exec,
        Arc::clone(&ipam),
    );

    let c = Arc::clone(&cmds);
    assert!(
        wait_until(|| c.lock().iter().any(|l| l.contains("10.244.4.0/24"))).await,
        "peer node-b route missing: {:?}",
        cmds.lock()
    );
    assert!(!cmds.lock().iter().any(|l| l.contains("10.0.0.3")));
    assert!(
        wait_until(|| ipam.pod_cidr() == "10.244.3.0/24").await,
        "local pod CIDR not picked up: {}",
        ipam.pod_cidr()
    );

    // Topology change: node-c receives a CIDR, node-b leaves.
    put_node(&store, "node-c", "10.0.0.3", Some("10.244.5.0/24"));
    let c = Arc::clone(&cmds);
    assert!(
        wait_until(|| c.lock().iter().any(|l| l.contains("10.244.5.0/24"))).await,
        "peer node-c not added: {:?}",
        cmds.lock()
    );
    store.delete(b"k8s/v1/nodes/_cluster/node-b").unwrap();
    let c = Arc::clone(&cmds);
    assert!(
        wait_until(|| c
            .lock()
            .iter()
            .any(|l| l.starts_with("ip route del") && l.contains("10.244.4.0/24")))
        .await,
        "peer node-b not removed: {:?}",
        cmds.lock()
    );

    tokio::time::timeout(Duration::from_secs(5), handle.shutdown())
        .await
        .expect("overlay task did not shut down");
}

#[tokio::test]
async fn external_cni_mode_disables_builtin_overlay_and_ipam() {
    let tmp = TempDir::new().unwrap();
    let agent = NodeAgent::new(AgentConfig {
        endpoint: Endpoint::Unix(tmp.path().join("unused.sock")),
        node_name: "worker-ext-cni".to_string(),
        work_dir: tmp.path().join("pods"),
        overlay: OverlaySettings {
            mode: OverlayMode::Vxlan,
            ..Default::default()
        },
        cni: tachyk_net::cni::CniSettings {
            mode: tachyk_net::cni::CniMode::External,
            conf_dir: tmp.path().join("net.d"),
            bin_dir: tmp.path().join("bin"),
        },
        ..Default::default()
    })
    .unwrap();

    assert!(!agent.is_builtin_cni_enabled());
    assert_eq!(
        agent.cni_settings().mode,
        tachyk_net::cni::CniMode::External
    );
    // Even though overlay.mode was set to Vxlan, --cni=external cleanly disables built-in overlay.
    let handle = agent.start_overlay().unwrap();
    assert!(handle.is_none());
}
