pub mod io_uring_net;
pub mod kernel_security;
pub mod kernel_tune;
pub mod protocol;
pub mod seccomp;

pub use io_uring_net::{
    IoUringNetConfig, IoUringNetMetricsSnapshot, IoUringNetMode, IoUringNetProbe,
    IoUringNetReactor, NetStream, io_uring_net_metrics, probe_io_uring_net,
    wrap_optional_tcp_stream,
};

pub use kernel_security::{
    FeatureStatus, KERNEL_HARDENING_SYSCTLS, KernelFeatureCheck, KernelSecurityInventory,
    KernelSysctlSpec, ShadowStackStatus, StrictKernelEvaluation, SysctlApplyResult,
    apply_kernel_hardening_sysctls, apply_mdwe, apply_no_new_privs, probe_mdwe_supported,
    probe_no_new_privs, probe_openat2_supported, probe_shadow_stack, try_enable_shadow_stack,
};
#[cfg(target_os = "linux")]
pub use kernel_security::{drop_all_capabilities_including_ambient, openat2_beneath};
pub use kernel_tune::{
    KernelCapabilities, LandlockEnforcementReport, LandlockPolicy, PreparedLandlockRuleset,
    TcpListenerTuneOptions, apply_landlock_sandbox, apply_process_non_dumpable,
    bind_multi_reuseport_listeners, bind_tuned_tcp_listener_with_options, create_anonymous_memfd,
    is_agent_landlock_enforced, is_serve_landlock_enforced, landlock_workload_enforcement_totals,
    prepare_landlock_ruleset, probe_and_apply_process_tuning, probe_landlock_abi_version,
    probe_memfd_create_available, probe_process_dumpable, probe_tcp_fastopen_available,
    record_landlock_enforced, record_landlock_workload_enforcement, seal_memfd_size,
};
#[cfg(target_os = "linux")]
pub use kernel_tune::{
    apply_workload_process_hardening_pre_exec, enforce_prepared_landlock_ruleset,
};
pub use rustls;
pub use seccomp::{
    SeccompAction, SeccompEnforcementReport, SeccompProfile, SockFilter, apply_seccomp_profile,
    compile_bpf_program, install_precompiled_seccomp_bpf, is_agent_seccomp_enforced,
    is_serve_seccomp_enforced, probe_seccomp_available, probe_seccomp_user_notif,
    record_seccomp_enforced,
};

use bytes::{Buf, BytesMut};
use protocol::{
    FLAG_AT_REVISION, FLAG_CONSISTENT, FLAG_DURABLE, FRAME_HEADER_LEN, Opcode, ProtocolError,
    RollbackApplyReq, RollbackDeleteResp, RollbackNameReq, RollbackSaveReq, decode_entry_at,
    decode_get_at_rev_slice, decode_list_resp, decode_put_payload, decode_snapshot_stats,
    decode_status, decode_watch_event, decode_write_resp, encode_entry_into, encode_frame_bytes,
    encode_frame_into, encode_get_at_rev_payload, encode_list_resp_into, encode_put_payload,
    encode_snapshot_stats_into, encode_status_into, encode_watch_event_into,
    encode_write_resp_into, read_frame_buffered, try_peek_frame, write_frame,
};
use rustls::pki_types::ServerName;
use std::fmt;
use std::fs;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use tachyk_security::{
    AuditLogger, KtlsComponent, KtlsMode, MaybeKtlsClientStream, MaybeKtlsServerStream, RbacEngine,
    Verb, accept_maybe_ktls, connect_maybe_ktls, prepare_client_config_for_ktls,
    prepare_server_config_for_ktls,
};
use tachyk_store::{
    Entry, NamedSnapshotMeta, RollbackApplyOptions, RollbackApplyResult, RollbackDiff, Store,
    StoreStatus, WatchError, WatchEvent,
};
use tachyk_wal::SnapshotStats;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl Endpoint {
    /// Parses `"unix:///path/to.sock"`, `"unix:/path/to.sock"`, or `"127.0.0.1:7443"`.
    pub fn parse(s: &str) -> Result<Self, ApiError> {
        if let Some(rest) = s.strip_prefix("unix://") {
            if rest.is_empty() {
                return Err(ApiError::InvalidEndpoint(s.to_string()));
            }
            return Ok(Self::Unix(PathBuf::from(rest)));
        }
        if let Some(rest) = s.strip_prefix("unix:") {
            if rest.is_empty() {
                return Err(ApiError::InvalidEndpoint(s.to_string()));
            }
            return Ok(Self::Unix(PathBuf::from(rest)));
        }
        let addr: SocketAddr = s
            .parse()
            .map_err(|_| ApiError::InvalidEndpoint(s.to_string()))?;
        Ok(Self::Tcp(addr))
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(addr) => write!(f, "{addr}"),
            Self::Unix(path) => write!(f, "unix://{}", path.display()),
        }
    }
}

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("server error: {0}")]
    Server(String),
    #[error("unexpected response opcode: {0:?}")]
    UnexpectedOpcode(Opcode),
}

enum ListenerKind {
    Tcp(Vec<TcpListener>),
    Unix(UnixListener, PathBuf),
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable write backend for `Server`: defaults to direct local `Store` writes,
/// or routes through `tachyk-raft` for multi-node replicated quorum commits.
pub trait WriteBackend: Send + Sync {
    fn put(
        &self,
        key: bytes::Bytes,
        value: bytes::Bytes,
        durable: bool,
    ) -> BoxFuture<'_, Result<(u64, u64), String>>;

    fn delete(
        &self,
        key: bytes::Bytes,
        durable: bool,
    ) -> BoxFuture<'_, Result<Option<(u64, u64)>, String>>;

    fn cluster_status(&self) -> Option<String> {
        None
    }

    fn get_consistent(&self, _key: bytes::Bytes) -> BoxFuture<'_, Result<Option<Entry>, String>> {
        Box::pin(async { Err("consistent reads are not supported by this backend".to_string()) })
    }
}

/// Optional transport & authorization security settings for `Server`.
#[derive(Clone, Default)]
pub struct ServerSecurity {
    pub tls_config: Option<Arc<rustls::ServerConfig>>,
    pub rbac: Option<Arc<RbacEngine>>,
    pub audit: Option<Arc<AuditLogger>>,
    pub ktls_mode: KtlsMode,
}

/// Async binary low-latency server supporting both Unix Domain Sockets and TCP (TCP_NODELAY),
/// with optional TLS 1.3 mTLS, in-memory RBAC, and non-blocking JSONL audit logging.
pub struct Server {
    listener: ListenerKind,
    store: Arc<Store>,
    write_backend: Option<Arc<dyn WriteBackend>>,
    security: Option<Arc<ServerSecurity>>,
    io_uring_net: Option<Arc<IoUringNetReactor>>,
}

impl Server {
    pub async fn bind(endpoint: &Endpoint, store: Arc<Store>) -> Result<Self, ApiError> {
        Self::bind_inner(endpoint, store, None, None).await
    }

    pub async fn bind_with_backend(
        endpoint: &Endpoint,
        store: Arc<Store>,
        write_backend: Arc<dyn WriteBackend>,
    ) -> Result<Self, ApiError> {
        Self::bind_inner(endpoint, store, Some(write_backend), None).await
    }

    pub async fn bind_with_options(
        endpoint: &Endpoint,
        store: Arc<Store>,
        write_backend: Option<Arc<dyn WriteBackend>>,
        security: Option<ServerSecurity>,
    ) -> Result<Self, ApiError> {
        Self::bind_inner(endpoint, store, write_backend, security.map(Arc::new)).await
    }

    async fn bind_inner(
        endpoint: &Endpoint,
        store: Arc<Store>,
        write_backend: Option<Arc<dyn WriteBackend>>,
        security: Option<Arc<ServerSecurity>>,
    ) -> Result<Self, ApiError> {
        let listener = match endpoint {
            Endpoint::Tcp(addr) => {
                let (first, reuseport) = kernel_tune::bind_tuned_tcp_listener(*addr, true)?;
                let bound_addr = first.local_addr()?;
                let mut listeners = vec![first];
                // Spawn multiple SO_REUSEPORT listeners on explicit ports for kernel-balanced accepts
                if reuseport && addr.port() != 0 {
                    let count = std::thread::available_parallelism()
                        .map(std::num::NonZeroUsize::get)
                        .unwrap_or(1)
                        .clamp(2, 4);
                    for _ in 1..count {
                        if let Ok((extra, _)) =
                            kernel_tune::bind_tuned_tcp_listener(bound_addr, true)
                        {
                            listeners.push(extra);
                        }
                    }
                }
                ListenerKind::Tcp(listeners)
            }
            Endpoint::Unix(path) => {
                if path.exists() {
                    let _ = fs::remove_file(path);
                }
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                let l = UnixListener::bind(path)?;
                ListenerKind::Unix(l, path.clone())
            }
        };
        Ok(Self {
            listener,
            store,
            write_backend,
            security,
            io_uring_net: None,
        })
    }

    /// Attaches an optional `io_uring` network receive reactor to accepted TCP connections.
    pub fn with_io_uring_net(mut self, reactor: Option<Arc<IoUringNetReactor>>) -> Self {
        self.io_uring_net = reactor;
        self
    }

    pub fn local_endpoint(&self) -> io::Result<Endpoint> {
        match &self.listener {
            ListenerKind::Tcp(ls) => Ok(Endpoint::Tcp(ls[0].local_addr()?)),
            ListenerKind::Unix(_, p) => Ok(Endpoint::Unix(p.clone())),
        }
    }

    pub async fn serve<F>(self, shutdown: F) -> Result<(), ApiError>
    where
        F: Future<Output = ()>,
    {
        match self.listener {
            ListenerKind::Tcp(listeners) => {
                let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);
                let mut accept_tasks = Vec::with_capacity(listeners.len());
                let ktls_mode = self
                    .security
                    .as_ref()
                    .map(|s| s.ktls_mode)
                    .unwrap_or(KtlsMode::Off);
                let tls_acceptor = self
                    .security
                    .as_ref()
                    .and_then(|s| s.tls_config.as_ref())
                    .map(|cfg| TlsAcceptor::from(prepare_server_config_for_ktls(cfg, ktls_mode)));
                for listener in listeners {
                    let store = Arc::clone(&self.store);
                    let wb = self.write_backend.clone();
                    let sec = self.security.clone();
                    let acceptor = tls_acceptor.clone();
                    let uring_net = self.io_uring_net.clone();
                    let mut stop_rx = stop_tx.subscribe();
                    accept_tasks.push(tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                _ = stop_rx.recv() => break,
                                res = listener.accept() => {
                                    if let Ok((stream, _)) = res {
                                        kernel_tune::tune_tcp_stream(&stream);
                                        let net_stream = if acceptor.is_some()
                                            && ktls_mode.uses_direct_kernel_socket()
                                        {
                                            NetStream::Tokio(stream)
                                        } else {
                                            wrap_optional_tcp_stream(uring_net.as_deref(), stream)
                                        };
                                        let s = Arc::clone(&store);
                                        let b = wb.clone();
                                        let sc = sec.clone();
                                        let acc = acceptor.clone();
                                        tokio::spawn(async move {
                                            handle_tcp_connection(net_stream, s, b, sc, acc, ktls_mode).await;
                                        });
                                    }
                                }
                            }
                        }
                    }));
                }
                shutdown.await;
                let _ = stop_tx.send(());
                for t in accept_tasks {
                    let _ = t.await;
                }
            }
            ListenerKind::Unix(l, path) => {
                tokio::pin!(shutdown);
                loop {
                    tokio::select! {
                        biased;
                        () = &mut shutdown => break,
                        res = l.accept() => {
                            let (stream, _) = res?;
                            let store = Arc::clone(&self.store);
                            let wb = self.write_backend.clone();
                            let sec = self.security.clone();
                            tokio::spawn(async move {
                                handle_connection(stream, store, wb, sec, "local-uds".to_string()).await;
                            });
                        }
                    }
                }
                let _ = fs::remove_file(&path);
            }
        }
        Ok(())
    }
}

async fn handle_tcp_connection(
    stream: NetStream,
    store: Arc<Store>,
    write_backend: Option<Arc<dyn WriteBackend>>,
    security: Option<Arc<ServerSecurity>>,
    tls_acceptor: Option<TlsAcceptor>,
    ktls_mode: KtlsMode,
) {
    if let Some(acceptor) = tls_acceptor {
        match stream {
            NetStream::Tokio(tcp) => {
                let Ok(accepted) =
                    accept_maybe_ktls(&acceptor, tcp, ktls_mode, KtlsComponent::Api).await
                else {
                    return;
                };
                let subject = accepted.peer_cn.unwrap_or_else(|| "unknown".to_string());
                handle_connection(accepted.stream, store, write_backend, security, subject).await;
            }
            #[cfg(target_os = "linux")]
            stream @ NetStream::Uring(_) => {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let subject = tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .and_then(|cert| tachyk_security::extract_cn_from_der(cert.as_ref()))
                    .unwrap_or_else(|| "unknown".to_string());
                handle_connection(tls_stream, store, write_backend, security, subject).await;
            }
        }
    } else {
        handle_connection(
            stream,
            store,
            write_backend,
            security,
            "anonymous".to_string(),
        )
        .await;
    }
}

const CONN_BUF_INIT_CAP: usize = 8192;
const CONN_BUF_SHRINK_THRESHOLD: usize = 1024 * 1024;

trait StreamQuickAck {
    #[inline]
    fn rearm_quickack(&self) {}
}

impl StreamQuickAck for TcpStream {
    #[inline]
    fn rearm_quickack(&self) {
        kernel_tune::set_tcp_quickack(self);
    }
}

impl StreamQuickAck for MaybeKtlsServerStream {
    #[inline]
    fn rearm_quickack(&self) {
        kernel_tune::set_tcp_quickack(self.tcp_stream());
    }
}

impl StreamQuickAck for NetStream {
    #[inline]
    fn rearm_quickack(&self) {
        NetStream::rearm_quickack(self);
    }
}

impl StreamQuickAck for tokio_rustls::server::TlsStream<NetStream> {
    #[inline]
    fn rearm_quickack(&self) {
        self.get_ref().0.rearm_quickack();
    }
}

impl StreamQuickAck for UnixStream {}

#[inline]
fn check_auth(
    security: Option<&Arc<ServerSecurity>>,
    subject: &str,
    verb: Verb,
    resource: &str,
) -> Result<(), String> {
    let Some(sec) = security else {
        return Ok(());
    };
    let allowed = match &sec.rbac {
        Some(rbac) => rbac.authorize(subject, verb, resource),
        None => true,
    };
    if let Some(audit) = &sec.audit {
        audit.record(subject, verb.as_str(), resource, allowed);
    }
    if allowed {
        Ok(())
    } else {
        Err(format!(
            "permission denied: subject '{subject}' cannot {} '{resource}'",
            verb.as_str()
        ))
    }
}

#[inline]
fn check_auth_bytes(
    security: Option<&Arc<ServerSecurity>>,
    subject: &str,
    verb: Verb,
    resource: &[u8],
) -> Result<(), String> {
    let Some(sec) = security else {
        return Ok(());
    };
    let resource_str = String::from_utf8_lossy(resource);
    check_auth(Some(sec), subject, verb, &resource_str)
}

#[inline]
async fn flush_wire<S: AsyncWrite + Unpin>(stream: &mut S, wire_buf: &mut BytesMut) -> bool {
    if wire_buf.is_empty() {
        return true;
    }
    let ok = stream.write_all(wire_buf).await.is_ok();
    wire_buf.clear();
    if wire_buf.capacity() > CONN_BUF_SHRINK_THRESHOLD {
        *wire_buf = BytesMut::with_capacity(CONN_BUF_INIT_CAP);
    }
    ok
}

async fn handle_connection<S>(
    mut stream: S,
    store: Arc<Store>,
    write_backend: Option<Arc<dyn WriteBackend>>,
    security: Option<Arc<ServerSecurity>>,
    subject: String,
) where
    S: AsyncRead + AsyncWrite + StreamQuickAck + Unpin + Send + 'static,
{
    let mut read_buf = BytesMut::with_capacity(CONN_BUF_INIT_CAP);
    let mut wire_buf = BytesMut::with_capacity(CONN_BUF_INIT_CAP);

    loop {
        if read_buf.is_empty() && read_buf.capacity() > CONN_BUF_SHRINK_THRESHOLD {
            read_buf = BytesMut::with_capacity(CONN_BUF_INIT_CAP);
        }
        if read_buf.capacity() - read_buf.len() < 4096 {
            read_buf.reserve(CONN_BUF_INIT_CAP);
        }
        let n = match stream.read_buf(&mut read_buf).await {
            Ok(0) => return,
            Ok(n) => n,
            Err(_) => return,
        };
        if n > 0 {
            stream.rearm_quickack();
        }

        loop {
            let hdr = match try_peek_frame(&read_buf) {
                Ok(Some(h)) => h,
                Ok(None) => break,
                Err(err) => {
                    let msg = err.to_string();
                    let _ = encode_frame_bytes(&mut wire_buf, Opcode::Error, 0, 0, msg.as_bytes());
                    let _ = flush_wire(&mut stream, &mut wire_buf).await;
                    let _ = stream.flush().await;
                    return;
                }
            };

            let req_id = hdr.request_id;
            let flags = hdr.flags;
            let payload_len = hdr.payload_len;
            let frame_len = FRAME_HEADER_LEN + payload_len;

            match hdr.opcode {
                Opcode::Ping => {
                    read_buf.advance(frame_len);
                    if encode_frame_bytes(&mut wire_buf, Opcode::Ok, 0, req_id, b"PONG").is_err() {
                        return;
                    }
                }
                Opcode::Get => {
                    let payload = &read_buf[FRAME_HEADER_LEN..frame_len];
                    let lookup = if (flags & FLAG_AT_REVISION) != 0 {
                        match decode_get_at_rev_slice(payload) {
                            Ok((rev, key)) => {
                                match check_auth_bytes(security.as_ref(), &subject, Verb::Get, key)
                                {
                                    Ok(()) => Ok(store.get_at_revision(key, rev)),
                                    Err(msg) => Err(msg),
                                }
                            }
                            Err(e) => Err(e.to_string()),
                        }
                    } else if (flags & FLAG_CONSISTENT) != 0 {
                        match check_auth_bytes(security.as_ref(), &subject, Verb::Get, payload) {
                            Ok(()) => match &write_backend {
                                Some(wb) => {
                                    wb.get_consistent(bytes::Bytes::copy_from_slice(payload))
                                        .await
                                }
                                None => Ok(store.get(payload)),
                            },
                            Err(msg) => Err(msg),
                        }
                    } else {
                        match check_auth_bytes(security.as_ref(), &subject, Verb::Get, payload) {
                            Ok(()) => Ok(store.get(payload)),
                            Err(msg) => Err(msg),
                        }
                    };
                    read_buf.advance(frame_len);

                    match lookup {
                        Ok(Some(e)) => {
                            if encode_frame_into(&mut wire_buf, Opcode::Ok, 0, req_id, |out| {
                                encode_entry_into(&e, out);
                            })
                            .is_err()
                            {
                                return;
                            }
                        }
                        Ok(None) => {
                            if encode_frame_bytes(&mut wire_buf, Opcode::NotFound, 0, req_id, &[])
                                .is_err()
                            {
                                return;
                            }
                        }
                        Err(msg) => {
                            if encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            )
                            .is_err()
                            {
                                return;
                            }
                        }
                    }
                }
                Opcode::Put => {
                    read_buf.advance(FRAME_HEADER_LEN);
                    let payload = read_buf.split_to(payload_len).freeze();
                    let (key, val) = match decode_put_payload(&payload) {
                        Ok(kv) => kv,
                        Err(e) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                            continue;
                        }
                    };
                    if let Err(msg) = check_auth_bytes(security.as_ref(), &subject, Verb::Put, &key)
                    {
                        let _ = encode_frame_bytes(
                            &mut wire_buf,
                            Opcode::Error,
                            0,
                            req_id,
                            msg.as_bytes(),
                        );
                        continue;
                    }
                    let durable = (flags & FLAG_DURABLE) != 0;
                    if let Some(wb) = &write_backend {
                        if !flush_wire(&mut stream, &mut wire_buf).await {
                            return;
                        }
                        match wb.put(key, val, durable).await {
                            Ok((rev, drev)) => {
                                if encode_frame_into(&mut wire_buf, Opcode::Ok, 0, req_id, |out| {
                                    encode_write_resp_into(rev, drev, out)
                                })
                                .is_err()
                                {
                                    return;
                                }
                            }
                            Err(e) => {
                                let _ = encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::Error,
                                    0,
                                    req_id,
                                    e.as_bytes(),
                                );
                            }
                        }
                    } else {
                        match store.put(key, val) {
                            Ok(receipt) => {
                                if durable {
                                    if !flush_wire(&mut stream, &mut wire_buf).await {
                                        return;
                                    }
                                    if let Err(e) = store.wait_durable(receipt.revision).await {
                                        let msg = e.to_string();
                                        let _ = encode_frame_bytes(
                                            &mut wire_buf,
                                            Opcode::Error,
                                            0,
                                            req_id,
                                            msg.as_bytes(),
                                        );
                                        let _ = flush_wire(&mut stream, &mut wire_buf).await;
                                        return;
                                    }
                                }
                                let drev = store.durable_revision();
                                if encode_frame_into(&mut wire_buf, Opcode::Ok, 0, req_id, |out| {
                                    encode_write_resp_into(receipt.revision, drev, out)
                                })
                                .is_err()
                                {
                                    return;
                                }
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                let _ = encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::Error,
                                    0,
                                    req_id,
                                    msg.as_bytes(),
                                );
                            }
                        }
                    }
                }
                Opcode::Delete => {
                    if let Some(wb) = &write_backend {
                        read_buf.advance(FRAME_HEADER_LEN);
                        let payload = read_buf.split_to(payload_len).freeze();
                        if let Err(msg) =
                            check_auth_bytes(security.as_ref(), &subject, Verb::Delete, &payload)
                        {
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                            continue;
                        }
                        if !flush_wire(&mut stream, &mut wire_buf).await {
                            return;
                        }
                        let durable = (flags & FLAG_DURABLE) != 0;
                        match wb.delete(payload, durable).await {
                            Ok(Some((rev, drev))) => {
                                if encode_frame_into(&mut wire_buf, Opcode::Ok, 0, req_id, |out| {
                                    encode_write_resp_into(rev, drev, out)
                                })
                                .is_err()
                                {
                                    return;
                                }
                            }
                            Ok(None) => {
                                if encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::NotFound,
                                    0,
                                    req_id,
                                    &[],
                                )
                                .is_err()
                                {
                                    return;
                                }
                            }
                            Err(e) => {
                                let _ = encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::Error,
                                    0,
                                    req_id,
                                    e.as_bytes(),
                                );
                            }
                        }
                    } else {
                        let payload = &read_buf[FRAME_HEADER_LEN..frame_len];
                        let auth_res =
                            check_auth_bytes(security.as_ref(), &subject, Verb::Delete, payload);
                        let del_res = match auth_res {
                            Ok(()) => Ok(store.delete(payload)),
                            Err(msg) => Err(msg),
                        };
                        read_buf.advance(frame_len);

                        match del_res {
                            Err(msg) => {
                                let _ = encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::Error,
                                    0,
                                    req_id,
                                    msg.as_bytes(),
                                );
                            }
                            Ok(Ok(Some(receipt))) => {
                                if (flags & FLAG_DURABLE) != 0 {
                                    if !flush_wire(&mut stream, &mut wire_buf).await {
                                        return;
                                    }
                                    if let Err(e) = store.wait_durable(receipt.revision).await {
                                        let msg = e.to_string();
                                        let _ = encode_frame_bytes(
                                            &mut wire_buf,
                                            Opcode::Error,
                                            0,
                                            req_id,
                                            msg.as_bytes(),
                                        );
                                        let _ = flush_wire(&mut stream, &mut wire_buf).await;
                                        return;
                                    }
                                }
                                let drev = store.durable_revision();
                                if encode_frame_into(&mut wire_buf, Opcode::Ok, 0, req_id, |out| {
                                    encode_write_resp_into(receipt.revision, drev, out)
                                })
                                .is_err()
                                {
                                    return;
                                }
                            }
                            Ok(Ok(None)) => {
                                if encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::NotFound,
                                    0,
                                    req_id,
                                    &[],
                                )
                                .is_err()
                                {
                                    return;
                                }
                            }
                            Ok(Err(e)) => {
                                let msg = e.to_string();
                                let _ = encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::Error,
                                    0,
                                    req_id,
                                    msg.as_bytes(),
                                );
                            }
                        }
                    }
                }
                Opcode::ListPrefix => {
                    let payload = &read_buf[FRAME_HEADER_LEN..frame_len];
                    let list_res =
                        match check_auth_bytes(security.as_ref(), &subject, Verb::List, payload) {
                            Ok(()) => Ok(store.list_prefix(payload)),
                            Err(msg) => Err(msg),
                        };
                    read_buf.advance(frame_len);

                    match list_res {
                        Ok(entries) => {
                            if encode_frame_into(&mut wire_buf, Opcode::Ok, 0, req_id, |out| {
                                encode_list_resp_into(&entries, out);
                            })
                            .is_err()
                            {
                                return;
                            }
                        }
                        Err(msg) => {
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                    }
                }
                Opcode::Watch => {
                    read_buf.advance(FRAME_HEADER_LEN);
                    let payload = read_buf.split_to(payload_len).freeze();
                    if let Err(msg) =
                        check_auth_bytes(security.as_ref(), &subject, Verb::Watch, &payload)
                    {
                        let _ = encode_frame_bytes(
                            &mut wire_buf,
                            Opcode::Error,
                            0,
                            req_id,
                            msg.as_bytes(),
                        );
                        continue;
                    }
                    // Subscribe before sending initial Ok ack so no events are missed.
                    let mut watch = store.watch(payload);
                    if encode_frame_bytes(&mut wire_buf, Opcode::Ok, 0, req_id, &[]).is_err() {
                        return;
                    }
                    if !flush_wire(&mut stream, &mut wire_buf).await {
                        return;
                    }
                    // Stream events until client disconnects (also monitor incoming EOF/close
                    // so idle watch disconnects are detected promptly via io_uring/epoll).
                    let mut eof_probe = [0u8; 64];
                    loop {
                        let ev_res = tokio::select! {
                            biased;
                            ev = watch.recv() => ev,
                            read_res = stream.read(&mut eof_probe) => {
                                match read_res {
                                    Ok(0) | Err(_) => return,
                                    Ok(_) => continue,
                                }
                            }
                        };
                        match ev_res {
                            Ok(ev) => {
                                if encode_frame_into(
                                    &mut wire_buf,
                                    Opcode::WatchEvent,
                                    0,
                                    req_id,
                                    |out| encode_watch_event_into(&ev, out),
                                )
                                .is_err()
                                {
                                    return;
                                }
                                if !flush_wire(&mut stream, &mut wire_buf).await {
                                    return;
                                }
                            }
                            Err(WatchError::Lagged(n)) => {
                                let msg = format!("lagged:{n}");
                                let _ = encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::Error,
                                    0,
                                    req_id,
                                    msg.as_bytes(),
                                );
                                if !flush_wire(&mut stream, &mut wire_buf).await {
                                    return;
                                }
                            }
                            Err(WatchError::Closed) => return,
                        }
                    }
                }
                Opcode::Snapshot => {
                    read_buf.advance(frame_len);
                    if let Err(msg) = check_auth(
                        security.as_ref(),
                        &subject,
                        Verb::Cluster,
                        "cluster/snapshot",
                    ) {
                        let _ = encode_frame_bytes(
                            &mut wire_buf,
                            Opcode::Error,
                            0,
                            req_id,
                            msg.as_bytes(),
                        );
                        continue;
                    }
                    if !flush_wire(&mut stream, &mut wire_buf).await {
                        return;
                    }
                    let s = Arc::clone(&store);
                    let snap_res = tokio::task::spawn_blocking(move || s.snapshot()).await;
                    match snap_res {
                        Ok(Ok(stats)) => {
                            if encode_frame_into(&mut wire_buf, Opcode::Ok, 0, req_id, |out| {
                                encode_snapshot_stats_into(&stats, out);
                            })
                            .is_err()
                            {
                                return;
                            }
                        }
                        Ok(Err(e)) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                    }
                }
                Opcode::Status => {
                    read_buf.advance(frame_len);
                    if let Err(msg) =
                        check_auth(security.as_ref(), &subject, Verb::Cluster, "cluster/status")
                    {
                        let _ = encode_frame_bytes(
                            &mut wire_buf,
                            Opcode::Error,
                            0,
                            req_id,
                            msg.as_bytes(),
                        );
                        continue;
                    }
                    let st = store.status();
                    if encode_frame_into(&mut wire_buf, Opcode::Ok, 0, req_id, |out| {
                        encode_status_into(&st, out);
                    })
                    .is_err()
                    {
                        return;
                    }
                }
                Opcode::ClusterStatus => {
                    read_buf.advance(frame_len);
                    if let Err(msg) =
                        check_auth(security.as_ref(), &subject, Verb::Cluster, "cluster/raft")
                    {
                        let _ = encode_frame_bytes(
                            &mut wire_buf,
                            Opcode::Error,
                            0,
                            req_id,
                            msg.as_bytes(),
                        );
                        continue;
                    }
                    let txt = write_backend
                        .as_ref()
                        .and_then(|wb| wb.cluster_status())
                        .unwrap_or_else(|| "mode=single-node".to_string());
                    if encode_frame_bytes(&mut wire_buf, Opcode::Ok, 0, req_id, txt.as_bytes())
                        .is_err()
                    {
                        return;
                    }
                }
                Opcode::RollbackSave => {
                    let payload = read_buf[FRAME_HEADER_LEN..frame_len].to_vec();
                    read_buf.advance(frame_len);
                    if let Err(msg) =
                        check_auth(security.as_ref(), &subject, Verb::Put, "cluster/rollback")
                    {
                        let _ = encode_frame_bytes(
                            &mut wire_buf,
                            Opcode::Error,
                            0,
                            req_id,
                            msg.as_bytes(),
                        );
                        continue;
                    }
                    let req: RollbackSaveReq = match serde_json::from_slice(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("malformed rollback save request: {e}");
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                            continue;
                        }
                    };
                    if !flush_wire(&mut stream, &mut wire_buf).await {
                        return;
                    }
                    let s = Arc::clone(&store);
                    let res = tokio::task::spawn_blocking(move || {
                        s.save_named_snapshot_scoped(
                            &req.name,
                            req.prefix.as_deref(),
                            req.namespace.as_deref(),
                            req.note.as_deref(),
                        )
                    })
                    .await;
                    match res {
                        Ok(Ok(meta)) => match serde_json::to_vec(&meta) {
                            Ok(bytes) => {
                                if encode_frame_bytes(&mut wire_buf, Opcode::Ok, 0, req_id, &bytes)
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                let _ = encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::Error,
                                    0,
                                    req_id,
                                    msg.as_bytes(),
                                );
                            }
                        },
                        Ok(Err(e)) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                    }
                }
                Opcode::RollbackList => {
                    read_buf.advance(frame_len);
                    if let Err(msg) =
                        check_auth(security.as_ref(), &subject, Verb::Get, "cluster/rollback")
                    {
                        let _ = encode_frame_bytes(
                            &mut wire_buf,
                            Opcode::Error,
                            0,
                            req_id,
                            msg.as_bytes(),
                        );
                        continue;
                    }
                    match store.list_named_snapshots() {
                        Ok(metas) => match serde_json::to_vec(&metas) {
                            Ok(bytes) => {
                                if encode_frame_bytes(&mut wire_buf, Opcode::Ok, 0, req_id, &bytes)
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                let _ = encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::Error,
                                    0,
                                    req_id,
                                    msg.as_bytes(),
                                );
                            }
                        },
                        Err(e) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                    }
                }
                Opcode::RollbackInspect => {
                    let payload = read_buf[FRAME_HEADER_LEN..frame_len].to_vec();
                    read_buf.advance(frame_len);
                    if let Err(msg) =
                        check_auth(security.as_ref(), &subject, Verb::Get, "cluster/rollback")
                    {
                        let _ = encode_frame_bytes(
                            &mut wire_buf,
                            Opcode::Error,
                            0,
                            req_id,
                            msg.as_bytes(),
                        );
                        continue;
                    }
                    let req: RollbackNameReq = match serde_json::from_slice(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("malformed rollback inspect request: {e}");
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                            continue;
                        }
                    };
                    match store.inspect_named_snapshot(&req.name) {
                        Ok(meta) => match serde_json::to_vec(&meta) {
                            Ok(bytes) => {
                                if encode_frame_bytes(&mut wire_buf, Opcode::Ok, 0, req_id, &bytes)
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                let _ = encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::Error,
                                    0,
                                    req_id,
                                    msg.as_bytes(),
                                );
                            }
                        },
                        Err(e) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                    }
                }
                Opcode::RollbackDiff => {
                    let payload = read_buf[FRAME_HEADER_LEN..frame_len].to_vec();
                    read_buf.advance(frame_len);
                    if let Err(msg) =
                        check_auth(security.as_ref(), &subject, Verb::Get, "cluster/rollback")
                    {
                        let _ = encode_frame_bytes(
                            &mut wire_buf,
                            Opcode::Error,
                            0,
                            req_id,
                            msg.as_bytes(),
                        );
                        continue;
                    }
                    let req: RollbackNameReq = match serde_json::from_slice(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("malformed rollback diff request: {e}");
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                            continue;
                        }
                    };
                    match store.diff_named_snapshot(&req.name) {
                        Ok(diff) => match serde_json::to_vec(&diff) {
                            Ok(bytes) => {
                                if encode_frame_bytes(&mut wire_buf, Opcode::Ok, 0, req_id, &bytes)
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                let _ = encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::Error,
                                    0,
                                    req_id,
                                    msg.as_bytes(),
                                );
                            }
                        },
                        Err(e) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                    }
                }
                Opcode::RollbackApply => {
                    let payload = read_buf[FRAME_HEADER_LEN..frame_len].to_vec();
                    read_buf.advance(frame_len);
                    if let Err(msg) =
                        check_auth(security.as_ref(), &subject, Verb::Put, "cluster/rollback")
                    {
                        let _ = encode_frame_bytes(
                            &mut wire_buf,
                            Opcode::Error,
                            0,
                            req_id,
                            msg.as_bytes(),
                        );
                        continue;
                    }
                    let req: RollbackApplyReq = match serde_json::from_slice(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("malformed rollback apply request: {e}");
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                            continue;
                        }
                    };
                    if !flush_wire(&mut stream, &mut wire_buf).await {
                        return;
                    }
                    let s = Arc::clone(&store);
                    let res = tokio::task::spawn_blocking(move || {
                        s.apply_named_snapshot(&req.name, req.opts)
                    })
                    .await;
                    match res {
                        Ok(Ok(apply_res)) => match serde_json::to_vec(&apply_res) {
                            Ok(bytes) => {
                                if encode_frame_bytes(&mut wire_buf, Opcode::Ok, 0, req_id, &bytes)
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                let _ = encode_frame_bytes(
                                    &mut wire_buf,
                                    Opcode::Error,
                                    0,
                                    req_id,
                                    msg.as_bytes(),
                                );
                            }
                        },
                        Ok(Err(e)) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                    }
                }
                Opcode::RollbackDelete => {
                    let payload = read_buf[FRAME_HEADER_LEN..frame_len].to_vec();
                    read_buf.advance(frame_len);
                    if let Err(msg) = check_auth(
                        security.as_ref(),
                        &subject,
                        Verb::Delete,
                        "cluster/rollback",
                    ) {
                        let _ = encode_frame_bytes(
                            &mut wire_buf,
                            Opcode::Error,
                            0,
                            req_id,
                            msg.as_bytes(),
                        );
                        continue;
                    }
                    let req: RollbackNameReq = match serde_json::from_slice(&payload) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("malformed rollback delete request: {e}");
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                            continue;
                        }
                    };
                    if !flush_wire(&mut stream, &mut wire_buf).await {
                        return;
                    }
                    let s = Arc::clone(&store);
                    let res =
                        tokio::task::spawn_blocking(move || s.delete_named_snapshot(&req.name))
                            .await;
                    match res {
                        Ok(Ok(deleted)) => {
                            match serde_json::to_vec(&RollbackDeleteResp { deleted }) {
                                Ok(bytes) => {
                                    if encode_frame_bytes(
                                        &mut wire_buf,
                                        Opcode::Ok,
                                        0,
                                        req_id,
                                        &bytes,
                                    )
                                    .is_err()
                                    {
                                        return;
                                    }
                                }
                                Err(e) => {
                                    let msg = e.to_string();
                                    let _ = encode_frame_bytes(
                                        &mut wire_buf,
                                        Opcode::Error,
                                        0,
                                        req_id,
                                        msg.as_bytes(),
                                    );
                                }
                            }
                        }
                        Ok(Err(e)) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                        Err(e) => {
                            let msg = e.to_string();
                            let _ = encode_frame_bytes(
                                &mut wire_buf,
                                Opcode::Error,
                                0,
                                req_id,
                                msg.as_bytes(),
                            );
                        }
                    }
                }
                other => {
                    read_buf.advance(frame_len);
                    let msg = format!("unsupported request opcode: {other:?}");
                    let _ =
                        encode_frame_bytes(&mut wire_buf, Opcode::Error, 0, req_id, msg.as_bytes());
                    let _ = flush_wire(&mut stream, &mut wire_buf).await;
                    return;
                }
            }
        }

        if !flush_wire(&mut stream, &mut wire_buf).await {
            return;
        }
    }
}
enum ClientStream {
    Tcp(TcpStream),
    Tls(Box<MaybeKtlsClientStream>),
    Unix(UnixStream),
}

/// Async low-latency binary client for `tachyk serve` over UDS or TCP.
pub struct Client {
    stream: ClientStream,
    next_id: u64,
    read_buf: BytesMut,
    payload_buf: BytesMut,
    wire_buf: BytesMut,
}

static DEFAULT_CLIENT_TLS: std::sync::RwLock<Option<(Arc<rustls::ClientConfig>, String)>> =
    std::sync::RwLock::new(None);

/// Configures the process-wide default TLS 1.3 mTLS client configuration used by
/// `Client::connect` for TCP endpoints (e.g. when `--tls-ca`, `--tls-cert`, and
/// `--tls-key` are passed to `tachyk agent`, `tachyk net`, or other client commands).
pub fn set_default_client_tls(cfg: Option<(Arc<rustls::ClientConfig>, String)>) {
    if let Ok(mut guard) = DEFAULT_CLIENT_TLS.write() {
        *guard = cfg;
    }
}

fn default_client_tls() -> Option<(Arc<rustls::ClientConfig>, String)> {
    DEFAULT_CLIENT_TLS.read().ok().and_then(|g| g.clone())
}

impl Client {
    pub async fn connect(endpoint: &Endpoint) -> Result<Self, ApiError> {
        if matches!(endpoint, Endpoint::Tcp(_))
            && let Some((tls_cfg, server_name)) = default_client_tls()
        {
            return Self::connect_tls(endpoint, tls_cfg, &server_name).await;
        }
        let stream = match endpoint {
            Endpoint::Tcp(addr) => {
                let s = TcpStream::connect(addr).await?;
                kernel_tune::tune_tcp_stream(&s);
                ClientStream::Tcp(s)
            }
            Endpoint::Unix(path) => {
                let s = UnixStream::connect(path).await?;
                ClientStream::Unix(s)
            }
        };
        Ok(Self {
            stream,
            next_id: 1,
            read_buf: BytesMut::with_capacity(CONN_BUF_INIT_CAP),
            payload_buf: BytesMut::with_capacity(512),
            wire_buf: BytesMut::with_capacity(512),
        })
    }

    /// Connects to a TCP endpoint using strict TLS 1.3 mTLS.
    pub async fn connect_tls(
        endpoint: &Endpoint,
        tls_config: Arc<rustls::ClientConfig>,
        server_name: &str,
    ) -> Result<Self, ApiError> {
        Self::connect_tls_with_ktls(endpoint, tls_config, server_name, KtlsMode::Off).await
    }

    /// Connects to a TCP endpoint using strict TLS 1.3 mTLS with optional Linux kTLS offload.
    pub async fn connect_tls_with_ktls(
        endpoint: &Endpoint,
        tls_config: Arc<rustls::ClientConfig>,
        server_name: &str,
        ktls_mode: KtlsMode,
    ) -> Result<Self, ApiError> {
        let Endpoint::Tcp(addr) = endpoint else {
            return Err(ApiError::InvalidEndpoint(
                "mTLS is only supported on TCP endpoints".to_string(),
            ));
        };
        let tcp = TcpStream::connect(addr).await?;
        kernel_tune::tune_tcp_stream(&tcp);
        let sni = ServerName::try_from(server_name.to_string()).map_err(|_| {
            ApiError::InvalidEndpoint(format!("invalid TLS server name: {server_name}"))
        })?;
        let prepared = prepare_client_config_for_ktls(&tls_config, ktls_mode);
        let connector = TlsConnector::from(prepared);
        let tls = connect_maybe_ktls(&connector, sni, tcp, ktls_mode, KtlsComponent::Api).await?;
        Ok(Self {
            stream: ClientStream::Tls(Box::new(tls)),
            next_id: 1,
            read_buf: BytesMut::with_capacity(CONN_BUF_INIT_CAP),
            payload_buf: BytesMut::with_capacity(512),
            wire_buf: BytesMut::with_capacity(512),
        })
    }

    async fn roundtrip(
        &mut self,
        opcode: Opcode,
        flags: u8,
        payload: &[u8],
    ) -> Result<protocol::Frame, ApiError> {
        let req_id = self.next_id;
        self.next_id += 1;
        match &mut self.stream {
            ClientStream::Tcp(s) => {
                write_frame(s, opcode, flags, req_id, payload, &mut self.wire_buf).await?;
                let f = read_frame_buffered(s, &mut self.read_buf).await?;
                kernel_tune::set_tcp_quickack(s);
                Ok(f)
            }
            ClientStream::Tls(s) => {
                write_frame(
                    s.as_mut(),
                    opcode,
                    flags,
                    req_id,
                    payload,
                    &mut self.wire_buf,
                )
                .await?;
                let f = read_frame_buffered(s.as_mut(), &mut self.read_buf).await?;
                kernel_tune::set_tcp_quickack(s.tcp_stream());
                Ok(f)
            }
            ClientStream::Unix(s) => {
                write_frame(s, opcode, flags, req_id, payload, &mut self.wire_buf).await?;
                Ok(read_frame_buffered(s, &mut self.read_buf).await?)
            }
        }
    }

    pub async fn ping(&mut self) -> Result<(), ApiError> {
        let resp = self.roundtrip(Opcode::Ping, 0, &[]).await?;
        match resp.opcode {
            Opcode::Ok => Ok(()),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn get(&mut self, key: &[u8]) -> Result<Option<Entry>, ApiError> {
        let resp = self.roundtrip(Opcode::Get, 0, key).await?;
        match resp.opcode {
            Opcode::Ok => {
                let mut pos = 0;
                Ok(Some(decode_entry_at(&resp.payload, &mut pos)?))
            }
            Opcode::NotFound => Ok(None),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    /// Reads a key with linearizable consistency from a replicated cluster.
    pub async fn get_consistent(&mut self, key: &[u8]) -> Result<Option<Entry>, ApiError> {
        let resp = self.roundtrip(Opcode::Get, FLAG_CONSISTENT, key).await?;
        match resp.opcode {
            Opcode::Ok => {
                let mut pos = 0;
                Ok(Some(decode_entry_at(&resp.payload, &mut pos)?))
            }
            Opcode::NotFound => Ok(None),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn get_at_revision(
        &mut self,
        key: &[u8],
        revision: u64,
    ) -> Result<Option<Entry>, ApiError> {
        let mut req = BytesMut::new();
        encode_get_at_rev_payload(revision, key, &mut req);
        let resp = self.roundtrip(Opcode::Get, FLAG_AT_REVISION, &req).await?;
        match resp.opcode {
            Opcode::Ok => {
                let mut pos = 0;
                Ok(Some(decode_entry_at(&resp.payload, &mut pos)?))
            }
            Opcode::NotFound => Ok(None),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn put(
        &mut self,
        key: &[u8],
        value: &[u8],
        durable: bool,
    ) -> Result<(u64, u64), ApiError> {
        let mut req = std::mem::take(&mut self.payload_buf);
        encode_put_payload(key, value, &mut req);
        let flags = if durable { FLAG_DURABLE } else { 0 };
        let res = self.roundtrip(Opcode::Put, flags, &req).await;
        self.payload_buf = req;
        let resp = res?;
        match resp.opcode {
            Opcode::Ok => Ok(decode_write_resp(&resp.payload)?),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn delete(
        &mut self,
        key: &[u8],
        durable: bool,
    ) -> Result<Option<(u64, u64)>, ApiError> {
        let flags = if durable { FLAG_DURABLE } else { 0 };
        let resp = self.roundtrip(Opcode::Delete, flags, key).await?;
        match resp.opcode {
            Opcode::Ok => Ok(Some(decode_write_resp(&resp.payload)?)),
            Opcode::NotFound => Ok(None),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn list_prefix(&mut self, prefix: &[u8]) -> Result<Vec<Entry>, ApiError> {
        let resp = self.roundtrip(Opcode::ListPrefix, 0, prefix).await?;
        match resp.opcode {
            Opcode::Ok => Ok(decode_list_resp(&resp.payload)?),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn snapshot(&mut self) -> Result<SnapshotStats, ApiError> {
        let resp = self.roundtrip(Opcode::Snapshot, 0, &[]).await?;
        match resp.opcode {
            Opcode::Ok => Ok(decode_snapshot_stats(&resp.payload)?),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn cluster_status(&mut self) -> Result<String, ApiError> {
        let resp = self.roundtrip(Opcode::ClusterStatus, 0, &[]).await?;
        match resp.opcode {
            Opcode::Ok => Ok(String::from_utf8_lossy(&resp.payload).into_owned()),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn rollback_save(
        &mut self,
        name: &str,
        prefix: Option<&str>,
        note: Option<&str>,
    ) -> Result<NamedSnapshotMeta, ApiError> {
        self.rollback_save_scoped(name, prefix, None, note).await
    }

    pub async fn rollback_save_scoped(
        &mut self,
        name: &str,
        prefix: Option<&str>,
        namespace: Option<&str>,
        note: Option<&str>,
    ) -> Result<NamedSnapshotMeta, ApiError> {
        let req = RollbackSaveReq {
            name: name.to_string(),
            prefix: prefix.map(ToOwned::to_owned),
            namespace: namespace.map(ToOwned::to_owned),
            note: note.map(ToOwned::to_owned),
        };
        let body = serde_json::to_vec(&req)
            .map_err(|e| ApiError::Server(format!("encode rollback save: {e}")))?;
        let resp = self.roundtrip(Opcode::RollbackSave, 0, &body).await?;
        match resp.opcode {
            Opcode::Ok => serde_json::from_slice(&resp.payload)
                .map_err(|e| ApiError::Server(format!("decode rollback save: {e}"))),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn rollback_list(&mut self) -> Result<Vec<NamedSnapshotMeta>, ApiError> {
        let resp = self.roundtrip(Opcode::RollbackList, 0, &[]).await?;
        match resp.opcode {
            Opcode::Ok => serde_json::from_slice(&resp.payload)
                .map_err(|e| ApiError::Server(format!("decode rollback list: {e}"))),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn rollback_inspect(&mut self, name: &str) -> Result<NamedSnapshotMeta, ApiError> {
        let req = RollbackNameReq {
            name: name.to_string(),
        };
        let body = serde_json::to_vec(&req)
            .map_err(|e| ApiError::Server(format!("encode rollback inspect: {e}")))?;
        let resp = self.roundtrip(Opcode::RollbackInspect, 0, &body).await?;
        match resp.opcode {
            Opcode::Ok => serde_json::from_slice(&resp.payload)
                .map_err(|e| ApiError::Server(format!("decode rollback inspect: {e}"))),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn rollback_diff(&mut self, name: &str) -> Result<RollbackDiff, ApiError> {
        let req = RollbackNameReq {
            name: name.to_string(),
        };
        let body = serde_json::to_vec(&req)
            .map_err(|e| ApiError::Server(format!("encode rollback diff: {e}")))?;
        let resp = self.roundtrip(Opcode::RollbackDiff, 0, &body).await?;
        match resp.opcode {
            Opcode::Ok => serde_json::from_slice(&resp.payload)
                .map_err(|e| ApiError::Server(format!("decode rollback diff: {e}"))),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn rollback_apply(
        &mut self,
        name: &str,
        opts: RollbackApplyOptions,
    ) -> Result<RollbackApplyResult, ApiError> {
        let req = RollbackApplyReq {
            name: name.to_string(),
            opts,
        };
        let body = serde_json::to_vec(&req)
            .map_err(|e| ApiError::Server(format!("encode rollback apply: {e}")))?;
        let resp = self.roundtrip(Opcode::RollbackApply, 0, &body).await?;
        match resp.opcode {
            Opcode::Ok => serde_json::from_slice(&resp.payload)
                .map_err(|e| ApiError::Server(format!("decode rollback apply: {e}"))),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn rollback_delete(&mut self, name: &str) -> Result<bool, ApiError> {
        let req = RollbackNameReq {
            name: name.to_string(),
        };
        let body = serde_json::to_vec(&req)
            .map_err(|e| ApiError::Server(format!("encode rollback delete: {e}")))?;
        let resp = self.roundtrip(Opcode::RollbackDelete, 0, &body).await?;
        match resp.opcode {
            Opcode::Ok => {
                let parsed: RollbackDeleteResp = serde_json::from_slice(&resp.payload)
                    .map_err(|e| ApiError::Server(format!("decode rollback delete: {e}")))?;
                Ok(parsed.deleted)
            }
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    pub async fn status(&mut self) -> Result<StoreStatus, ApiError> {
        let resp = self.roundtrip(Opcode::Status, 0, &[]).await?;
        match resp.opcode {
            Opcode::Ok => Ok(decode_status(&resp.payload)?),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }

    /// Consumes this client connection and turns it into a streaming Watch subscription.
    pub async fn watch(mut self, prefix: &[u8]) -> Result<RemoteWatchStream, ApiError> {
        let resp = self.roundtrip(Opcode::Watch, 0, prefix).await?;
        match resp.opcode {
            Opcode::Ok => Ok(RemoteWatchStream {
                stream: self.stream,
                read_buf: self.read_buf,
            }),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&resp.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }
}

pub struct RemoteWatchStream {
    stream: ClientStream,
    read_buf: BytesMut,
}

impl RemoteWatchStream {
    pub async fn recv(&mut self) -> Result<WatchEvent, ApiError> {
        let frame = match &mut self.stream {
            ClientStream::Tcp(s) => read_frame_buffered(s, &mut self.read_buf).await?,
            ClientStream::Tls(s) => read_frame_buffered(s.as_mut(), &mut self.read_buf).await?,
            ClientStream::Unix(s) => read_frame_buffered(s, &mut self.read_buf).await?,
        };
        match frame.opcode {
            Opcode::WatchEvent => Ok(decode_watch_event(&frame.payload)?),
            Opcode::Error => Err(ApiError::Server(
                String::from_utf8_lossy(&frame.payload).into_owned(),
            )),
            other => Err(ApiError::UnexpectedOpcode(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use tachyk_store::StoreConfig;
    use tempfile::TempDir;
    use tokio::sync::oneshot;

    async fn run_roundtrip_suite(endpoint: Endpoint) {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        let server = Server::bind(&endpoint, store).await.unwrap();
        let actual = server.local_endpoint().unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            server
                .serve(async move {
                    let _ = rx.await;
                })
                .await
                .unwrap();
        });

        let mut client = Client::connect(&actual).await.unwrap();
        client.ping().await.unwrap();

        let (r1, _d1) = client.put(b"pods/web-1", b"v1", false).await.unwrap();
        let (r2, d2) = client.put(b"pods/web-1", b"v2", true).await.unwrap();
        assert_eq!(r1, 1);
        assert_eq!(r2, 2);
        assert!(d2 >= 2);

        let e = client.get(b"pods/web-1").await.unwrap().unwrap();
        assert_eq!(e.value, Bytes::from_static(b"v2"));
        assert_eq!(e.version, 2);

        let old = client
            .get_at_revision(b"pods/web-1", 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(old.value, Bytes::from_static(b"v1"));

        client.put(b"pods/api-1", b"ready", true).await.unwrap();
        let list = client.list_prefix(b"pods/").await.unwrap();
        assert_eq!(list.len(), 2);

        // Watch over socket
        let watcher_client = Client::connect(&actual).await.unwrap();
        let mut watch = watcher_client.watch(b"pods/").await.unwrap();
        client
            .put(b"pods/worker-1", b"running", false)
            .await
            .unwrap();
        let ev = watch.recv().await.unwrap();
        assert_eq!(ev.key, Bytes::from_static(b"pods/worker-1"));
        assert_eq!(ev.value, Some(Bytes::from_static(b"running")));

        let del = client.delete(b"pods/api-1", true).await.unwrap();
        assert!(del.is_some());
        assert!(client.get(b"pods/api-1").await.unwrap().is_none());

        let snap = client.snapshot().await.unwrap();
        assert_eq!(snap.entry_count, 2);

        let st = client.status().await.unwrap();
        assert_eq!(st.live_keys, 2);

        let _ = tx.send(());
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn api_roundtrip_over_tcp() {
        run_roundtrip_suite(Endpoint::parse("127.0.0.1:0").unwrap()).await;
    }

    #[tokio::test]
    async fn api_roundtrip_over_uds() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("tachyk.sock");
        run_roundtrip_suite(Endpoint::Unix(sock)).await;
    }
    #[tokio::test]
    async fn api_pipelined_batch_over_uds() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("pipe.sock");
        let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());
        store.put(b"k1".as_slice(), b"v1".as_slice()).unwrap();
        store.put(b"k2".as_slice(), b"v2".as_slice()).unwrap();

        let server = Server::bind(&Endpoint::Unix(sock.clone()), store)
            .await
            .unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            server
                .serve(async {
                    let _ = rx.await;
                })
                .await
                .unwrap();
        });

        let mut raw = UnixStream::connect(&sock).await.unwrap();
        let mut batch = BytesMut::new();
        encode_frame_bytes(&mut batch, Opcode::Ping, 0, 10, &[]).unwrap();
        encode_frame_bytes(&mut batch, Opcode::Get, 0, 11, b"k1").unwrap();
        encode_frame_bytes(&mut batch, Opcode::Get, 0, 12, b"missing").unwrap();
        encode_frame_bytes(&mut batch, Opcode::Get, 0, 13, b"k2").unwrap();
        raw.write_all(&batch).await.unwrap();

        let mut rbuf = BytesMut::with_capacity(4096);
        let r0 = read_frame_buffered(&mut raw, &mut rbuf).await.unwrap();
        assert_eq!(r0.request_id, 10);
        assert_eq!(r0.opcode, Opcode::Ok);
        assert_eq!(&r0.payload[..], b"PONG");

        let r1 = read_frame_buffered(&mut raw, &mut rbuf).await.unwrap();
        assert_eq!(r1.request_id, 11);
        assert_eq!(r1.opcode, Opcode::Ok);
        let mut pos = 0;
        assert_eq!(
            &decode_entry_at(&r1.payload, &mut pos).unwrap().value[..],
            b"v1"
        );

        let r2 = read_frame_buffered(&mut raw, &mut rbuf).await.unwrap();
        assert_eq!(r2.request_id, 12);
        assert_eq!(r2.opcode, Opcode::NotFound);

        let r3 = read_frame_buffered(&mut raw, &mut rbuf).await.unwrap();
        assert_eq!(r3.request_id, 13);
        assert_eq!(r3.opcode, Opcode::Ok);
        let mut pos = 0;
        assert_eq!(
            &decode_entry_at(&r3.payload, &mut pos).unwrap().value[..],
            b"v2"
        );

        drop(raw);
        let _ = tx.send(());
        srv.await.unwrap();
    }
}
