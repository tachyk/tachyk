//! End-to-end test of the external CSI v1 gRPC client against an in-process
//! mock CSI plugin listening on a Unix domain socket.

use bytes::{BufMut, Bytes, BytesMut};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tachyk_agent::csi::grpc::{discover_plugins, socket_path_from_endpoint};
use tachyk_agent::csi::{
    AccessMode, CsiDriver, CsiError, ExternalGrpcCsiDriver, NodePublishRequest, NodeStageRequest,
    PersistentVolume, PersistentVolumeClaim, ReclaimPolicy, VolumeManager, VolumePhase,
};
use tokio::net::UnixListener;

const DRIVER_NAME: &str = "mock.csi.example.io";

#[derive(Default)]
struct MockState {
    calls: Vec<String>,
    staged: Vec<String>,
    published: Vec<(String, PathBuf)>,
    fail_publish: bool,
    stall: bool,
    trailers_only_probe_error: bool,
}

struct MockPlugin {
    state: Arc<Mutex<MockState>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockPlugin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockPlugin {
    async fn start(socket: PathBuf) -> Self {
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).unwrap();
        let state = Arc::new(Mutex::new(MockState::default()));
        let st = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = st.clone();
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(stream).await else {
                        return;
                    };
                    while let Some(Ok((req, respond))) = conn.accept().await {
                        let st = st.clone();
                        tokio::spawn(handle(req, respond, st));
                    }
                });
            }
        });
        Self { state, task }
    }

    fn calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }
}

async fn handle(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    state: Arc<Mutex<MockState>>,
) {
    let path = req.uri().path().to_string();
    assert_eq!(req.method(), http::Method::POST);
    assert!(
        req.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/grpc")
    );
    assert_eq!(req.headers()["te"], "trailers");
    let mut body = req.into_body();
    let mut buf = BytesMut::new();
    while let Some(Ok(chunk)) = body.data().await {
        let _ = body.flow_control().release_capacity(chunk.len());
        buf.extend_from_slice(&chunk);
    }
    assert!(buf.len() >= 5, "missing gRPC frame header");
    assert_eq!(buf[0], 0);
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    let msg = buf[5..5 + len].to_vec();

    let stall = {
        let mut s = state.lock().unwrap();
        s.calls.push(path.clone());
        s.stall
    };
    if stall {
        tokio::time::sleep(Duration::from_secs(30)).await;
    }

    let (status, message, payload) = dispatch(&path, &msg, &state);

    let trailers_only =
        state.lock().unwrap().trailers_only_probe_error && path.ends_with("/NodeUnstageVolume");
    let mut trailers = http::HeaderMap::new();
    trailers.insert("grpc-status", status.to_string().parse().unwrap());
    if !message.is_empty() {
        trailers.insert("grpc-message", message.parse().unwrap());
    }
    if trailers_only {
        let resp = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .header("grpc-status", status.to_string())
            .header("grpc-message", message)
            .body(())
            .unwrap();
        let _ = respond.send_response(resp, true);
        return;
    }
    let resp = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap();
    let mut send = respond.send_response(resp, false).unwrap();
    let mut frame = BytesMut::new();
    frame.put_u8(0);
    frame.put_u32(payload.len() as u32);
    frame.extend_from_slice(&payload);
    send.send_data(frame.freeze(), false).unwrap();
    send.send_trailers(trailers).unwrap();
}

fn dispatch(path: &str, msg: &[u8], state: &Arc<Mutex<MockState>>) -> (u32, String, Vec<u8>) {
    let fields = parse(msg);
    let ok = |p: Vec<u8>| (0, String::new(), p);
    match path {
        "/csi.v1.Identity/GetPluginInfo" => {
            let mut out = Vec::new();
            put_str(&mut out, 1, DRIVER_NAME);
            put_str(&mut out, 2, "1.2.3");
            let mut entry = Vec::new();
            put_str(&mut entry, 1, "vendor");
            put_str(&mut entry, 2, "example");
            put_bytes(&mut out, 3, &entry);
            ok(out)
        }
        "/csi.v1.Identity/Probe" => {
            let mut ready = Vec::new();
            ready.extend_from_slice(&[0x08, 0x01]);
            let mut out = Vec::new();
            put_bytes(&mut out, 1, &ready);
            ok(out)
        }
        "/csi.v1.Node/NodeGetCapabilities" => {
            let mut out = Vec::new();
            for cap in [1u8, 2] {
                let rpc = vec![0x08, cap];
                let mut c = Vec::new();
                put_bytes(&mut c, 1, &rpc);
                put_bytes(&mut out, 1, &c);
            }
            ok(out)
        }
        "/csi.v1.Node/NodeGetInfo" => {
            let mut out = Vec::new();
            put_str(&mut out, 1, "node-a");
            out.extend_from_slice(&[0x10, 0x40]);
            ok(out)
        }
        "/csi.v1.Node/NodeStageVolume" => {
            let id = string_field(&fields, 1);
            let staging = string_field(&fields, 3);
            assert!(!id.is_empty() && !staging.is_empty());
            assert!(
                fields.iter().any(|(f, _)| *f == 4),
                "volume_capability missing"
            );
            std::fs::create_dir_all(&staging).unwrap();
            std::fs::write(Path::new(&staging).join("data.txt"), id.as_bytes()).unwrap();
            state.lock().unwrap().staged.push(id);
            ok(Vec::new())
        }
        "/csi.v1.Node/NodePublishVolume" => {
            let id = string_field(&fields, 1);
            let staging = string_field(&fields, 3);
            let target = string_field(&fields, 4);
            if state.lock().unwrap().fail_publish || id == "missing-volume" {
                return (5, "volume%20not%20found".to_string(), Vec::new());
            }
            assert!(
                state.lock().unwrap().staged.contains(&id),
                "publish before stage"
            );
            assert!(
                fields.iter().any(|(f, _)| *f == 5),
                "volume_capability missing"
            );
            let target_path = PathBuf::from(&target);
            std::fs::create_dir_all(&target_path).unwrap();
            let data = std::fs::read(Path::new(&staging).join("data.txt")).unwrap();
            std::fs::write(target_path.join("data.txt"), data).unwrap();
            state.lock().unwrap().published.push((id, target_path));
            ok(Vec::new())
        }
        "/csi.v1.Node/NodeUnpublishVolume" => {
            let target = PathBuf::from(string_field(&fields, 2));
            let _ = std::fs::remove_dir_all(&target);
            state
                .lock()
                .unwrap()
                .published
                .retain(|(_, p)| *p != target);
            ok(Vec::new())
        }
        "/csi.v1.Node/NodeUnstageVolume" => {
            let id = string_field(&fields, 1);
            let staging = PathBuf::from(string_field(&fields, 2));
            let _ = std::fs::remove_dir_all(&staging);
            state.lock().unwrap().staged.retain(|v| *v != id);
            if state.lock().unwrap().trailers_only_probe_error {
                return (9, "not staged".to_string(), Vec::new());
            }
            ok(Vec::new())
        }
        _ => (12, "unknown method".to_string(), Vec::new()),
    }
}

// Tiny protobuf helpers for the mock.

fn put_varint(buf: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        buf.push((v as u8) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}

fn put_bytes(buf: &mut Vec<u8>, field: u32, v: &[u8]) {
    put_varint(buf, (field as u64) << 3 | 2);
    put_varint(buf, v.len() as u64);
    buf.extend_from_slice(v);
}

fn put_str(buf: &mut Vec<u8>, field: u32, v: &str) {
    put_bytes(buf, field, v.as_bytes());
}

fn parse(mut b: &[u8]) -> Vec<(u32, Vec<u8>)> {
    fn varint(b: &mut &[u8]) -> u64 {
        let mut r = 0;
        let mut s = 0;
        loop {
            let x = b[0];
            *b = &b[1..];
            r |= ((x & 0x7f) as u64) << s;
            if x & 0x80 == 0 {
                return r;
            }
            s += 7;
        }
    }
    let mut out = Vec::new();
    while !b.is_empty() {
        let key = varint(&mut b);
        let field = (key >> 3) as u32;
        match key & 7 {
            0 => {
                let v = varint(&mut b);
                out.push((field, v.to_le_bytes().to_vec()));
            }
            2 => {
                let len = varint(&mut b) as usize;
                out.push((field, b[..len].to_vec()));
                b = &b[len..];
            }
            1 => b = &b[8..],
            5 => b = &b[4..],
            _ => panic!("bad wire type"),
        }
    }
    out
}

fn string_field(fields: &[(u32, Vec<u8>)], field: u32) -> String {
    fields
        .iter()
        .find(|(f, _)| *f == field)
        .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
        .unwrap_or_default()
}

fn stage_req(id: &str, staging: &Path) -> NodeStageRequest {
    NodeStageRequest {
        volume_id: id.to_string(),
        staging_target_path: staging.to_path_buf(),
        access_mode: AccessMode::ReadWriteOnce,
        volume_context: BTreeMap::from([("pool".to_string(), "fast".to_string())]),
        read_only: false,
    }
}

#[tokio::test]
async fn external_grpc_csi_driver_full_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins = tmp.path().join("plugins");
    let driver_dir = plugins.join("mock.csi.example.io");
    std::fs::create_dir_all(&driver_dir).unwrap();
    let plugin = MockPlugin::start(driver_dir.join("csi.sock")).await;

    // Discovery finds the socket under the plugins directory.
    let found = discover_plugins(&plugins).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].directory, "mock.csi.example.io");
    assert!(
        discover_plugins(tmp.path().join("absent"))
            .unwrap()
            .is_empty()
    );
    let (drivers, failures) = ExternalGrpcCsiDriver::discover(&plugins).await;
    assert!(failures.is_empty());
    assert_eq!(drivers.len(), 1);
    assert_eq!(drivers[0].name(), DRIVER_NAME);

    let endpoint = format!("unix://{}", found[0].socket_path.display());
    assert_eq!(socket_path_from_endpoint(&endpoint), found[0].socket_path);
    let driver = ExternalGrpcCsiDriver::connect(&endpoint).await.unwrap();
    assert_eq!(driver.name(), DRIVER_NAME);
    assert!(driver.supports_stage_unstage());

    assert!(driver.probe().await.unwrap());
    let info = driver.get_plugin_info().await.unwrap();
    assert_eq!(info.name, DRIVER_NAME);
    assert_eq!(info.vendor_version, "1.2.3");
    assert_eq!(
        info.manifest.get("vendor").map(String::as_str),
        Some("example")
    );
    assert_eq!(driver.node_get_capabilities().await.unwrap(), vec![1, 2]);
    let node = driver.node_get_info().await.unwrap();
    assert_eq!(node.node_id, "node-a");
    assert_eq!(node.max_volumes_per_node, 64);

    let staging = tmp.path().join("staging/vol-1");
    let target = tmp.path().join("pods/pod-1/vol-1");
    driver
        .node_stage_volume(stage_req("vol-1", &staging))
        .await
        .unwrap();
    assert_eq!(std::fs::read(staging.join("data.txt")).unwrap(), b"vol-1");

    driver
        .node_publish_volume(NodePublishRequest {
            volume_id: "vol-1".to_string(),
            staging_target_path: staging.clone(),
            target_path: target.clone(),
            access_mode: AccessMode::ReadWriteOnce,
            read_only: false,
            volume_context: BTreeMap::new(),
        })
        .await
        .unwrap();
    assert_eq!(std::fs::read(target.join("data.txt")).unwrap(), b"vol-1");

    // gRPC error status and percent-encoded message propagate.
    let err = driver
        .node_publish_volume(NodePublishRequest {
            volume_id: "missing-volume".to_string(),
            staging_target_path: staging.clone(),
            target_path: tmp.path().join("pods/pod-x/vol"),
            access_mode: AccessMode::ReadWriteOnce,
            read_only: false,
            volume_context: BTreeMap::new(),
        })
        .await
        .unwrap_err();
    match err {
        CsiError::GrpcStatus {
            code,
            message,
            method,
        } => {
            assert_eq!(code, 5);
            assert_eq!(message, "volume not found");
            assert_eq!(method, "/csi.v1.Node/NodePublishVolume");
        }
        other => panic!("unexpected error: {other}"),
    }

    driver
        .node_unpublish_volume(tachyk_agent::csi::NodeUnpublishRequest {
            volume_id: "vol-1".to_string(),
            target_path: target.clone(),
        })
        .await
        .unwrap();
    assert!(!target.exists());

    driver
        .node_unstage_volume(tachyk_agent::csi::NodeUnstageRequest {
            volume_id: "vol-1".to_string(),
            staging_target_path: staging.clone(),
        })
        .await
        .unwrap();
    assert!(!staging.exists());

    // Trailers-only error response.
    plugin.state.lock().unwrap().trailers_only_probe_error = true;
    let err = driver
        .node_unstage_volume(tachyk_agent::csi::NodeUnstageRequest {
            volume_id: "vol-1".to_string(),
            staging_target_path: staging.clone(),
        })
        .await
        .unwrap_err();
    assert!(matches!(err, CsiError::GrpcStatus { code: 9, .. }), "{err}");
    plugin.state.lock().unwrap().trailers_only_probe_error = false;

    let calls = plugin.calls();
    for rpc in [
        "/csi.v1.Identity/Probe",
        "/csi.v1.Identity/GetPluginInfo",
        "/csi.v1.Node/NodeStageVolume",
        "/csi.v1.Node/NodePublishVolume",
        "/csi.v1.Node/NodeUnpublishVolume",
        "/csi.v1.Node/NodeUnstageVolume",
    ] {
        assert!(calls.iter().any(|c| c == rpc), "missing call {rpc}");
    }
}

#[tokio::test]
async fn volume_manager_mounts_pvc_through_external_driver() {
    let tmp = tempfile::tempdir().unwrap();
    let plugin = MockPlugin::start(tmp.path().join("csi.sock")).await;
    let driver = ExternalGrpcCsiDriver::connect(tmp.path().join("csi.sock").to_str().unwrap())
        .await
        .unwrap();

    let mgr = VolumeManager::new(tmp.path().join("vol-mgr")).unwrap();
    mgr.register_driver(Arc::new(driver)).await;
    mgr.register_pv(PersistentVolume {
        name: "pv-ext".to_string(),
        capacity_bytes: 1 << 30,
        access_modes: vec![AccessMode::ReadWriteOnce],
        reclaim_policy: ReclaimPolicy::Delete,
        storage_class: "external".to_string(),
        csi_driver: DRIVER_NAME.to_string(),
        volume_handle: "vol-ext".to_string(),
        volume_attributes: BTreeMap::new(),
        phase: VolumePhase::Available,
        claim_ref: None,
    })
    .await;
    mgr.bind_pvc(PersistentVolumeClaim {
        namespace: "default".to_string(),
        name: "data".to_string(),
        requested_bytes: 1 << 20,
        access_modes: vec![AccessMode::ReadWriteOnce],
        storage_class: "external".to_string(),
        volume_name: None,
        phase: VolumePhase::Available,
    })
    .await
    .unwrap();

    let path = mgr
        .mount_pvc_for_pod("pod-a", "default", "data", false)
        .await
        .unwrap();
    assert_eq!(std::fs::read(path.join("data.txt")).unwrap(), b"vol-ext");
    let path_b = mgr
        .mount_pvc_for_pod("pod-b", "default", "data", false)
        .await
        .unwrap();
    assert!(path_b.join("data.txt").exists());

    mgr.unmount_pvc_for_pod("pod-a", "default", "data")
        .await
        .unwrap();
    assert!(!path.exists());
    assert_eq!(
        plugin.state.lock().unwrap().staged,
        vec!["vol-ext".to_string()]
    );
    mgr.unmount_pvc_for_pod("pod-b", "default", "data")
        .await
        .unwrap();
    assert!(!path_b.exists());
    assert!(plugin.state.lock().unwrap().staged.is_empty());

    let calls = plugin.calls();
    let count = |rpc: &str| calls.iter().filter(|c| *c == rpc).count();
    assert_eq!(count("/csi.v1.Node/NodeStageVolume"), 1);
    assert_eq!(count("/csi.v1.Node/NodePublishVolume"), 2);
    assert_eq!(count("/csi.v1.Node/NodeUnpublishVolume"), 2);
    assert_eq!(count("/csi.v1.Node/NodeUnstageVolume"), 1);

    // Manager surfaces driver errors.
    plugin.state.lock().unwrap().fail_publish = true;
    let err = mgr
        .mount_pvc_for_pod("pod-c", "default", "data", false)
        .await
        .unwrap_err();
    assert!(matches!(err, CsiError::GrpcStatus { code: 5, .. }), "{err}");
}

#[tokio::test]
async fn rpc_timeout_and_missing_socket_are_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let plugin = MockPlugin::start(tmp.path().join("csi.sock")).await;
    let driver = ExternalGrpcCsiDriver::connect(tmp.path().join("csi.sock").to_str().unwrap())
        .await
        .unwrap()
        .with_timeout(Duration::from_millis(300));
    plugin.state.lock().unwrap().stall = true;
    let err = driver.probe().await.unwrap_err();
    assert!(
        matches!(
            err,
            CsiError::GrpcTimeout {
                timeout_ms: 300,
                ..
            }
        ),
        "{err}"
    );

    let err = ExternalGrpcCsiDriver::connect(tmp.path().join("nope.sock").to_str().unwrap())
        .await
        .err()
        .unwrap();
    assert!(matches!(err, CsiError::Io(_)), "{err}");
}
