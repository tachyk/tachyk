//! External CSI v1 driver client over a Unix domain socket.
//!
//! Speaks gRPC (HTTP/2 cleartext, length-prefixed protobuf) directly with the
//! `h2` crate that is already part of the dependency tree, so no `tonic` or
//! `prost` dependency is pulled in. The client only runs on the volume
//! attach and detach path and never touches the request hot path.

use crate::csi::{
    AccessMode, CsiDriver, CsiError, CsiFuture, NodePublishRequest, NodeStageRequest,
    NodeUnpublishRequest, NodeUnstageRequest,
};
use bytes::{BufMut, Bytes, BytesMut};
use h2::client::SendRequest;
use http::{Method, Request};
use std::collections::BTreeMap;
use std::future::poll_fn;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::sync::Mutex;

/// Default kubelet plugin socket directory, kept for compatibility with
/// existing CSI driver deployments.
pub const KUBELET_PLUGINS_DIR: &str = "/var/lib/kubelet/plugins";
/// Default plugin socket directory used by this runtime.
pub const TACHYK_PLUGINS_DIR: &str = "/var/lib/tachyk/plugins";
/// Socket file name inside each driver's plugin directory.
pub const CSI_SOCKET_NAME: &str = "csi.sock";

const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const RPC_GET_PLUGIN_INFO: &str = "/csi.v1.Identity/GetPluginInfo";
const RPC_PROBE: &str = "/csi.v1.Identity/Probe";
const RPC_NODE_GET_CAPABILITIES: &str = "/csi.v1.Node/NodeGetCapabilities";
const RPC_NODE_GET_INFO: &str = "/csi.v1.Node/NodeGetInfo";
const RPC_NODE_STAGE: &str = "/csi.v1.Node/NodeStageVolume";
const RPC_NODE_PUBLISH: &str = "/csi.v1.Node/NodePublishVolume";
const RPC_NODE_UNPUBLISH: &str = "/csi.v1.Node/NodeUnpublishVolume";
const RPC_NODE_UNSTAGE: &str = "/csi.v1.Node/NodeUnstageVolume";

/// gRPC status code for an RPC the peer does not implement.
const GRPC_UNIMPLEMENTED: u32 = 12;
/// Node capability `STAGE_UNSTAGE_VOLUME`.
const NODE_CAP_STAGE_UNSTAGE: u64 = 1;

/// Identity and version reported by a CSI plugin.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluginInfo {
    pub name: String,
    pub vendor_version: String,
    pub manifest: BTreeMap<String, String>,
}

/// Node identity reported by a CSI plugin.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NodeInfo {
    pub node_id: String,
    pub max_volumes_per_node: i64,
}

/// A CSI plugin socket found by [`discover_plugins`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPlugin {
    /// Directory entry name under the plugins directory.
    pub directory: String,
    pub socket_path: PathBuf,
}

/// Resolves a socket reference to a filesystem path. Accepts plain paths and
/// `unix://` or `unix:` URIs as used in CSI endpoint configuration.
pub fn socket_path_from_endpoint(endpoint: &str) -> PathBuf {
    let trimmed = endpoint.trim();
    let path = trimmed
        .strip_prefix("unix://")
        .or_else(|| trimmed.strip_prefix("unix:"))
        .unwrap_or(trimmed);
    PathBuf::from(path)
}

/// Lists CSI plugin sockets below `plugins_dir`.
///
/// Recognises the common layouts `<plugins_dir>/<driver>/csi.sock` and a bare
/// `<plugins_dir>/<driver>.sock`. A missing directory yields an empty list.
pub fn discover_plugins(plugins_dir: impl AsRef<Path>) -> Result<Vec<DiscoveredPlugin>, CsiError> {
    let dir = plugins_dir.as_ref();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            let sock = path.join(CSI_SOCKET_NAME);
            if is_socket(&sock) {
                found.push(DiscoveredPlugin {
                    directory: name,
                    socket_path: sock,
                });
            }
        } else if file_type.is_socket() && name.ends_with(".sock") {
            found.push(DiscoveredPlugin {
                directory: name.trim_end_matches(".sock").to_string(),
                socket_path: path,
            });
        }
    }
    found.sort_by(|a, b| a.directory.cmp(&b.directory));
    Ok(found)
}

fn is_socket(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| m.file_type().is_socket())
        .unwrap_or(false)
}

struct Connection {
    send: SendRequest<Bytes>,
    alive: Arc<AtomicBool>,
}

/// CSI driver backed by an external CSI v1 plugin reached over its Unix socket.
pub struct ExternalGrpcCsiDriver {
    socket_path: PathBuf,
    name: String,
    timeout: Duration,
    conn: Mutex<Option<Connection>>,
    stage_unstage: AtomicBool,
}

impl ExternalGrpcCsiDriver {
    /// Connects to the plugin socket, reads `GetPluginInfo` and caches the
    /// plugin name and its `STAGE_UNSTAGE_VOLUME` capability.
    pub async fn connect(endpoint: impl AsRef<str>) -> Result<Self, CsiError> {
        let socket_path = socket_path_from_endpoint(endpoint.as_ref());
        let mut driver = Self {
            socket_path,
            name: String::new(),
            timeout: DEFAULT_RPC_TIMEOUT,
            conn: Mutex::new(None),
            stage_unstage: AtomicBool::new(true),
        };
        let info = driver.get_plugin_info().await?;
        if info.name.is_empty() {
            return Err(CsiError::GrpcProtocol {
                method: RPC_GET_PLUGIN_INFO.to_string(),
                detail: "plugin returned an empty name".to_string(),
            });
        }
        let caps = driver.node_get_capabilities().await?;
        driver
            .stage_unstage
            .store(caps.contains(&NODE_CAP_STAGE_UNSTAGE), Ordering::Relaxed);
        driver.name = info.name;
        Ok(driver)
    }

    /// Overrides the per-RPC timeout (default 60 seconds).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns true when the plugin advertises `STAGE_UNSTAGE_VOLUME`.
    pub fn supports_stage_unstage(&self) -> bool {
        self.stage_unstage.load(Ordering::Relaxed)
    }

    /// Connects to every plugin socket below `plugins_dir`. Drivers that
    /// answer `GetPluginInfo` are returned first; sockets that fail are
    /// returned with their path and error.
    pub async fn discover(plugins_dir: impl AsRef<Path>) -> (Vec<Self>, Vec<(PathBuf, CsiError)>) {
        let mut drivers = Vec::new();
        let mut failures = Vec::new();
        let sockets = match discover_plugins(plugins_dir.as_ref()) {
            Ok(s) => s,
            Err(e) => {
                failures.push((plugins_dir.as_ref().to_path_buf(), e));
                return (drivers, failures);
            }
        };
        for sock in sockets {
            let endpoint = sock.socket_path.to_string_lossy().into_owned();
            match Self::connect(&endpoint).await {
                Ok(d) => drivers.push(d),
                Err(e) => failures.push((sock.socket_path, e)),
            }
        }
        (drivers, failures)
    }

    pub async fn get_plugin_info(&self) -> Result<PluginInfo, CsiError> {
        let resp = self.call(RPC_GET_PLUGIN_INFO, Bytes::new()).await?;
        let mut info = PluginInfo::default();
        let mut r = PbReader::new(&resp, RPC_GET_PLUGIN_INFO);
        while let Some((field, value)) = r.next_field()? {
            match (field, value) {
                (1, PbValue::Bytes(b)) => info.name = lossy_string(b),
                (2, PbValue::Bytes(b)) => info.vendor_version = lossy_string(b),
                (3, PbValue::Bytes(b)) => {
                    let (k, v) = decode_string_map_entry(b, RPC_GET_PLUGIN_INFO)?;
                    info.manifest.insert(k, v);
                }
                _ => {}
            }
        }
        Ok(info)
    }

    /// Calls `Identity/Probe`. `Ok(false)` means the plugin answered but is
    /// not ready yet; a plugin that does not implement `Probe` counts as ready.
    pub async fn probe(&self) -> Result<bool, CsiError> {
        let resp = match self.call(RPC_PROBE, Bytes::new()).await {
            Ok(resp) => resp,
            Err(CsiError::GrpcStatus { code, .. }) if code == GRPC_UNIMPLEMENTED => {
                return Ok(true);
            }
            Err(e) => return Err(e),
        };
        let mut ready = true;
        let mut r = PbReader::new(&resp, RPC_PROBE);
        while let Some((field, value)) = r.next_field()? {
            if let (1, PbValue::Bytes(b)) = (field, value) {
                let mut inner = PbReader::new(b, RPC_PROBE);
                while let Some((f, v)) = inner.next_field()? {
                    if let (1, PbValue::Varint(x)) = (f, v) {
                        ready = x != 0;
                    }
                }
            }
        }
        Ok(ready)
    }

    /// Returns the node capability RPC type values advertised by the plugin.
    pub async fn node_get_capabilities(&self) -> Result<Vec<u64>, CsiError> {
        let resp = match self.call(RPC_NODE_GET_CAPABILITIES, Bytes::new()).await {
            Ok(resp) => resp,
            Err(CsiError::GrpcStatus { code, .. }) if code == GRPC_UNIMPLEMENTED => {
                return Ok(Vec::new());
            }
            Err(e) => return Err(e),
        };
        let mut caps = Vec::new();
        let mut r = PbReader::new(&resp, RPC_NODE_GET_CAPABILITIES);
        while let Some((field, value)) = r.next_field()? {
            if let (1, PbValue::Bytes(cap)) = (field, value) {
                let mut c = PbReader::new(cap, RPC_NODE_GET_CAPABILITIES);
                while let Some((f, v)) = c.next_field()? {
                    if let (1, PbValue::Bytes(rpc)) = (f, v) {
                        let mut t = PbReader::new(rpc, RPC_NODE_GET_CAPABILITIES);
                        while let Some((tf, tv)) = t.next_field()? {
                            if let (1, PbValue::Varint(x)) = (tf, tv) {
                                caps.push(x);
                            }
                        }
                    }
                }
            }
        }
        Ok(caps)
    }

    pub async fn node_get_info(&self) -> Result<NodeInfo, CsiError> {
        let resp = self.call(RPC_NODE_GET_INFO, Bytes::new()).await?;
        let mut info = NodeInfo::default();
        let mut r = PbReader::new(&resp, RPC_NODE_GET_INFO);
        while let Some((field, value)) = r.next_field()? {
            match (field, value) {
                (1, PbValue::Bytes(b)) => info.node_id = lossy_string(b),
                (2, PbValue::Varint(x)) => info.max_volumes_per_node = x as i64,
                _ => {}
            }
        }
        Ok(info)
    }

    async fn connection(&self) -> Result<SendRequest<Bytes>, CsiError> {
        let mut guard = self.conn.lock().await;
        if let Some(c) = guard.as_ref()
            && c.alive.load(Ordering::Relaxed)
        {
            return Ok(c.send.clone());
        }
        let stream = UnixStream::connect(&self.socket_path).await?;
        let handshake_err = |e: h2::Error| CsiError::GrpcProtocol {
            method: "handshake".to_string(),
            detail: e.to_string(),
        };
        let (send, connection) = h2::client::handshake(stream).await.map_err(handshake_err)?;
        let alive = Arc::new(AtomicBool::new(true));
        let flag = alive.clone();
        tokio::spawn(async move {
            let _ = connection.await;
            flag.store(false, Ordering::Relaxed);
        });
        let send = send.ready().await.map_err(handshake_err)?;
        *guard = Some(Connection {
            send: send.clone(),
            alive,
        });
        Ok(send)
    }

    async fn call(&self, method: &'static str, message: Bytes) -> Result<Bytes, CsiError> {
        match tokio::time::timeout(self.timeout, self.call_inner(method, message)).await {
            Ok(result) => result,
            Err(_) => Err(CsiError::GrpcTimeout {
                method: method.to_string(),
                timeout_ms: self.timeout.as_millis() as u64,
            }),
        }
    }

    async fn call_inner(&self, method: &'static str, message: Bytes) -> Result<Bytes, CsiError> {
        let protocol = |detail: String| CsiError::GrpcProtocol {
            method: method.to_string(),
            detail,
        };
        let mut send = self.connection().await?;
        // A cached connection can be closed between reuse and send; retry once
        // on a fresh connection in that case.
        let (response, mut stream) = match send.send_request(self.request(method)?, false) {
            Ok(pair) => pair,
            Err(_) => {
                *self.conn.lock().await = None;
                send = self.connection().await?;
                send.send_request(self.request(method)?, false)
                    .map_err(|e| protocol(e.to_string()))?
            }
        };

        let mut frame = BytesMut::with_capacity(5 + message.len());
        frame.put_u8(0);
        frame.put_u32(message.len() as u32);
        frame.extend_from_slice(&message);
        let framed = frame.freeze();
        if framed.is_empty() {
            stream
                .send_data(framed, true)
                .map_err(|e| protocol(e.to_string()))?;
        } else {
            send_all(&mut stream, framed)
                .await
                .map_err(|e| protocol(e.to_string()))?;
        }

        let response = response.await.map_err(|e| protocol(e.to_string()))?;
        let (parts, mut body) = response.into_parts();
        if parts.status != http::StatusCode::OK {
            return Err(protocol(format!("HTTP status {}", parts.status.as_u16())));
        }
        if let Some(err) = grpc_error_from_headers(&parts.headers, method)? {
            // Drain nothing; trailers-only responses have no body.
            return Err(err);
        }

        let mut buf = BytesMut::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|e| protocol(e.to_string()))?;
            let _ = body.flow_control().release_capacity(chunk.len());
            if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(protocol("response exceeds size limit".to_string()));
            }
            buf.extend_from_slice(&chunk);
        }
        let trailers = body
            .trailers()
            .await
            .map_err(|e| protocol(e.to_string()))?
            .unwrap_or_default();

        let status = trailers
            .get("grpc-status")
            .or_else(|| parts.headers.get("grpc-status"));
        let Some(status) = status else {
            return Err(protocol("missing grpc-status".to_string()));
        };
        let code: u32 = status
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| protocol("invalid grpc-status".to_string()))?;
        if code != 0 {
            let message = trailers
                .get("grpc-message")
                .or_else(|| parts.headers.get("grpc-message"))
                .and_then(|v| v.to_str().ok())
                .map(percent_decode)
                .unwrap_or_default();
            return Err(CsiError::GrpcStatus {
                method: method.to_string(),
                code,
                message,
            });
        }

        if buf.len() < 5 {
            return Err(protocol("empty gRPC response message".to_string()));
        }
        if buf[0] != 0 {
            return Err(protocol(
                "compressed responses are not supported".to_string(),
            ));
        }
        let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if buf.len() < 5 + len {
            return Err(protocol("truncated gRPC response message".to_string()));
        }
        Ok(buf.freeze().slice(5..5 + len))
    }

    fn request(&self, method: &str) -> Result<Request<()>, CsiError> {
        Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost{method}"))
            .header("content-type", "application/grpc+proto")
            .header("te", "trailers")
            .header("user-agent", "tachyk-agent-csi/1")
            .header(
                "grpc-timeout",
                format!("{}m", self.timeout.as_millis().max(1)),
            )
            .body(())
            .map_err(|e| CsiError::GrpcProtocol {
                method: method.to_string(),
                detail: e.to_string(),
            })
    }
}

/// Trailers-only responses carry a non-zero `grpc-status` in the headers.
fn grpc_error_from_headers(
    headers: &http::HeaderMap,
    method: &str,
) -> Result<Option<CsiError>, CsiError> {
    let Some(status) = headers.get("grpc-status") else {
        return Ok(None);
    };
    let code: u32 = status
        .to_str()
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .ok_or_else(|| CsiError::GrpcProtocol {
            method: method.to_string(),
            detail: "invalid grpc-status".to_string(),
        })?;
    if code == 0 {
        return Ok(None);
    }
    let message = headers
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .map(percent_decode)
        .unwrap_or_default();
    Ok(Some(CsiError::GrpcStatus {
        method: method.to_string(),
        code,
        message,
    }))
}

async fn send_all(stream: &mut h2::SendStream<Bytes>, mut data: Bytes) -> Result<(), h2::Error> {
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        let available = match poll_fn(|cx| stream.poll_capacity(cx)).await {
            Some(Ok(n)) => n,
            Some(Err(e)) => return Err(e),
            None => return Ok(()),
        };
        let n = available.min(data.len());
        let chunk = data.split_to(n);
        stream.send_data(chunk, data.is_empty())?;
    }
    Ok(())
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn lossy_string(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

// Minimal protobuf encoding and decoding for the CSI messages used here.

fn put_varint(buf: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        buf.push((v as u8) | 0x80);
        v >>= 7;
    }
    buf.push(v as u8);
}

fn put_bytes_field(buf: &mut Vec<u8>, field: u32, value: &[u8]) {
    put_varint(buf, u64::from(field) << 3 | 2);
    put_varint(buf, value.len() as u64);
    buf.extend_from_slice(value);
}

fn put_string_field(buf: &mut Vec<u8>, field: u32, value: &str) {
    if !value.is_empty() {
        put_bytes_field(buf, field, value.as_bytes());
    }
}

fn put_bool_field(buf: &mut Vec<u8>, field: u32, value: bool) {
    if value {
        put_varint(buf, u64::from(field) << 3);
        put_varint(buf, 1);
    }
}

fn put_map_field(buf: &mut Vec<u8>, field: u32, map: &BTreeMap<String, String>) {
    for (k, v) in map {
        let mut entry = Vec::new();
        put_string_field(&mut entry, 1, k);
        put_string_field(&mut entry, 2, v);
        put_bytes_field(buf, field, &entry);
    }
}

fn csi_access_mode(mode: AccessMode) -> u64 {
    match mode {
        AccessMode::ReadWriteOnce => 1,    // SINGLE_NODE_WRITER
        AccessMode::ReadOnlyMany => 3,     // MULTI_NODE_READER_ONLY
        AccessMode::ReadWriteMany => 5,    // MULTI_NODE_MULTI_WRITER
        AccessMode::ReadWriteOncePod => 6, // SINGLE_NODE_SINGLE_WRITER
    }
}

/// Mount access type with the requested access mode.
fn encode_volume_capability(mode: AccessMode, read_only: bool) -> Vec<u8> {
    let mut cap = Vec::new();
    put_bytes_field(&mut cap, 2, &[]); // mount {}
    let mut access = Vec::new();
    let m = if read_only && mode == AccessMode::ReadWriteOnce {
        2 // SINGLE_NODE_READER_ONLY
    } else {
        csi_access_mode(mode)
    };
    put_varint(&mut access, 1 << 3);
    put_varint(&mut access, m);
    put_bytes_field(&mut cap, 3, &access);
    cap
}

fn encode_stage(req: &NodeStageRequest) -> Vec<u8> {
    let mut buf = Vec::new();
    put_string_field(&mut buf, 1, &req.volume_id);
    put_string_field(&mut buf, 3, &req.staging_target_path.to_string_lossy());
    put_bytes_field(
        &mut buf,
        4,
        &encode_volume_capability(req.access_mode, req.read_only),
    );
    put_map_field(&mut buf, 6, &req.volume_context);
    buf
}

fn encode_publish(req: &NodePublishRequest) -> Vec<u8> {
    let mut buf = Vec::new();
    put_string_field(&mut buf, 1, &req.volume_id);
    put_string_field(&mut buf, 3, &req.staging_target_path.to_string_lossy());
    put_string_field(&mut buf, 4, &req.target_path.to_string_lossy());
    put_bytes_field(
        &mut buf,
        5,
        &encode_volume_capability(req.access_mode, req.read_only),
    );
    put_bool_field(&mut buf, 6, req.read_only);
    put_map_field(&mut buf, 8, &req.volume_context);
    buf
}

fn encode_unpublish(req: &NodeUnpublishRequest) -> Vec<u8> {
    let mut buf = Vec::new();
    put_string_field(&mut buf, 1, &req.volume_id);
    put_string_field(&mut buf, 2, &req.target_path.to_string_lossy());
    buf
}

fn encode_unstage(req: &NodeUnstageRequest) -> Vec<u8> {
    let mut buf = Vec::new();
    put_string_field(&mut buf, 1, &req.volume_id);
    put_string_field(&mut buf, 2, &req.staging_target_path.to_string_lossy());
    buf
}

#[derive(Debug)]
enum PbValue<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Other,
}

struct PbReader<'a> {
    buf: &'a [u8],
    pos: usize,
    method: &'static str,
}

impl<'a> PbReader<'a> {
    fn new(buf: &'a [u8], method: &'static str) -> Self {
        Self {
            buf,
            pos: 0,
            method,
        }
    }

    fn err(&self, detail: &str) -> CsiError {
        CsiError::GrpcProtocol {
            method: self.method.to_string(),
            detail: format!("protobuf: {detail}"),
        }
    }

    fn varint(&mut self) -> Result<u64, CsiError> {
        let mut result = 0u64;
        for shift in 0..10 {
            let Some(&b) = self.buf.get(self.pos) else {
                return Err(self.err("truncated varint"));
            };
            self.pos += 1;
            result |= u64::from(b & 0x7f) << (shift * 7);
            if b & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err(self.err("varint too long"))
    }

    fn next_field(&mut self) -> Result<Option<(u32, PbValue<'a>)>, CsiError> {
        if self.pos >= self.buf.len() {
            return Ok(None);
        }
        let key = self.varint()?;
        let field = (key >> 3) as u32;
        if field == 0 {
            return Err(self.err("field number 0"));
        }
        let value = match key & 7 {
            0 => PbValue::Varint(self.varint()?),
            1 => {
                self.skip(8)?;
                PbValue::Other
            }
            2 => {
                let len = self.varint()? as usize;
                if self.buf.len() - self.pos < len {
                    return Err(self.err("truncated length-delimited field"));
                }
                let slice = &self.buf[self.pos..self.pos + len];
                self.pos += len;
                PbValue::Bytes(slice)
            }
            5 => {
                self.skip(4)?;
                PbValue::Other
            }
            _ => return Err(self.err("unsupported wire type")),
        };
        Ok(Some((field, value)))
    }

    fn skip(&mut self, n: usize) -> Result<(), CsiError> {
        if self.buf.len() - self.pos < n {
            return Err(self.err("truncated fixed-width field"));
        }
        self.pos += n;
        Ok(())
    }
}

fn decode_string_map_entry(
    entry: &[u8],
    method: &'static str,
) -> Result<(String, String), CsiError> {
    let mut r = PbReader::new(entry, method);
    let mut k = String::new();
    let mut v = String::new();
    while let Some((field, value)) = r.next_field()? {
        if let PbValue::Bytes(b) = value {
            match field {
                1 => k = lossy_string(b),
                2 => v = lossy_string(b),
                _ => {}
            }
        }
    }
    Ok((k, v))
}

impl CsiDriver for ExternalGrpcCsiDriver {
    fn name(&self) -> &str {
        &self.name
    }

    fn node_stage_volume<'a>(&'a self, req: NodeStageRequest) -> CsiFuture<'a> {
        Box::pin(async move {
            if !self.supports_stage_unstage() {
                return Ok(());
            }
            self.call(RPC_NODE_STAGE, Bytes::from(encode_stage(&req)))
                .await?;
            Ok(())
        })
    }

    fn node_publish_volume<'a>(&'a self, req: NodePublishRequest) -> CsiFuture<'a> {
        Box::pin(async move {
            self.call(RPC_NODE_PUBLISH, Bytes::from(encode_publish(&req)))
                .await?;
            Ok(())
        })
    }

    fn node_unpublish_volume<'a>(&'a self, req: NodeUnpublishRequest) -> CsiFuture<'a> {
        Box::pin(async move {
            self.call(RPC_NODE_UNPUBLISH, Bytes::from(encode_unpublish(&req)))
                .await?;
            Ok(())
        })
    }

    fn node_unstage_volume<'a>(&'a self, req: NodeUnstageRequest) -> CsiFuture<'a> {
        Box::pin(async move {
            if !self.supports_stage_unstage() {
                return Ok(());
            }
            self.call(RPC_NODE_UNSTAGE, Bytes::from(encode_unstage(&req)))
                .await?;
            Ok(())
        })
    }
}
