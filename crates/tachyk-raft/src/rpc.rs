use crate::model::{
    LogEntry, NodeId, RaftCommand, RaftError, RaftSnapshot, decode_entry, encode_entry, take_slice,
    take_u8, take_u32, take_u64,
};
use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::RwLock;
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tachyk_api::kernel_tune;
use tachyk_security::{
    KtlsComponent, KtlsMode, connect_maybe_ktls, prepare_client_config_for_ktls,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;

const MAX_RPC_FRAME: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub enum RaftRpc {
    PreVoteReq {
        next_term: u64,
        candidate_id: NodeId,
        last_log_index: u64,
        last_log_term: u64,
    },
    PreVoteResp {
        term: u64,
        vote_granted: bool,
    },
    RequestVoteReq {
        term: u64,
        candidate_id: NodeId,
        last_log_index: u64,
        last_log_term: u64,
    },
    RequestVoteResp {
        term: u64,
        vote_granted: bool,
    },
    AppendEntriesReq {
        term: u64,
        leader_id: NodeId,
        prev_log_index: u64,
        prev_log_term: u64,
        leader_commit: u64,
        sync_wal: bool,
        entries: Vec<LogEntry>,
    },
    AppendEntriesResp {
        term: u64,
        success: bool,
        match_index: u64,
    },
    InstallSnapshotReq {
        term: u64,
        leader_id: NodeId,
        snapshot: RaftSnapshot,
    },
    InstallSnapshotResp {
        term: u64,
        success: bool,
    },
    ForwardWriteReq {
        durable: bool,
        cmd: RaftCommand,
    },
    ForwardWriteResp {
        ok: bool,
        revision: u64,
        durable_revision: u64,
        error: String,
    },
    MembershipChangeReq {
        add: bool,
        node_id: NodeId,
        raft_addr: Option<SocketAddr>,
    },
    MembershipChangeResp {
        ok: bool,
        leader_id: Option<NodeId>,
        error: String,
    },
    ForwardReadReq {
        key: Bytes,
    },
    ForwardReadResp {
        ok: bool,
        entry: Option<tachyk_store::Entry>,
        error: String,
    },
}

pub fn encode_rpc(msg: &RaftRpc) -> Bytes {
    let mut out = BytesMut::with_capacity(128);
    out.put_u32_le(0); // length placeholder
    match msg {
        RaftRpc::PreVoteReq {
            next_term,
            candidate_id,
            last_log_index,
            last_log_term,
        } => {
            out.put_u8(1);
            out.put_u64_le(*next_term);
            out.put_u64_le(*candidate_id);
            out.put_u64_le(*last_log_index);
            out.put_u64_le(*last_log_term);
        }
        RaftRpc::PreVoteResp { term, vote_granted } => {
            out.put_u8(2);
            out.put_u64_le(*term);
            out.put_u8(u8::from(*vote_granted));
        }
        RaftRpc::RequestVoteReq {
            term,
            candidate_id,
            last_log_index,
            last_log_term,
        } => {
            out.put_u8(3);
            out.put_u64_le(*term);
            out.put_u64_le(*candidate_id);
            out.put_u64_le(*last_log_index);
            out.put_u64_le(*last_log_term);
        }
        RaftRpc::RequestVoteResp { term, vote_granted } => {
            out.put_u8(4);
            out.put_u64_le(*term);
            out.put_u8(u8::from(*vote_granted));
        }
        RaftRpc::AppendEntriesReq {
            term,
            leader_id,
            prev_log_index,
            prev_log_term,
            leader_commit,
            sync_wal,
            entries,
        } => {
            out.put_u8(5);
            out.put_u64_le(*term);
            out.put_u64_le(*leader_id);
            out.put_u64_le(*prev_log_index);
            out.put_u64_le(*prev_log_term);
            out.put_u64_le(*leader_commit);
            out.put_u8(u8::from(*sync_wal));
            out.put_u32_le(entries.len() as u32);
            for e in entries {
                encode_entry(e, &mut out);
            }
        }
        RaftRpc::AppendEntriesResp {
            term,
            success,
            match_index,
        } => {
            out.put_u8(6);
            out.put_u64_le(*term);
            out.put_u8(u8::from(*success));
            out.put_u64_le(*match_index);
        }
        RaftRpc::InstallSnapshotReq {
            term,
            leader_id,
            snapshot,
        } => {
            out.put_u8(7);
            out.put_u64_le(*term);
            out.put_u64_le(*leader_id);
            out.put_u64_le(snapshot.last_included_index);
            out.put_u64_le(snapshot.last_included_term);
            out.put_u32_le(snapshot.entries.len() as u32);
            for (k, v) in &snapshot.entries {
                out.put_u32_le(k.len() as u32);
                out.put_slice(k);
                out.put_u32_le(v.len() as u32);
                out.put_slice(v);
            }
        }
        RaftRpc::InstallSnapshotResp { term, success } => {
            out.put_u8(8);
            out.put_u64_le(*term);
            out.put_u8(u8::from(*success));
        }
        RaftRpc::ForwardWriteReq { durable, cmd } => {
            out.put_u8(9);
            out.put_u8(u8::from(*durable));
            match cmd {
                RaftCommand::Put { key, value } => {
                    out.put_u8(1);
                    out.put_u32_le(key.len() as u32);
                    out.put_slice(key);
                    out.put_u32_le(value.len() as u32);
                    out.put_slice(value);
                }
                RaftCommand::Delete { key } => {
                    out.put_u8(2);
                    out.put_u32_le(key.len() as u32);
                    out.put_slice(key);
                }
                RaftCommand::AddVoter { id, raft_addr } => {
                    out.put_u8(3);
                    out.put_u64_le(*id);
                    let s = raft_addr.to_string();
                    out.put_u32_le(s.len() as u32);
                    out.put_slice(s.as_bytes());
                }
                RaftCommand::RemoveVoter { id } => {
                    out.put_u8(4);
                    out.put_u64_le(*id);
                }
            }
        }
        RaftRpc::ForwardWriteResp {
            ok,
            revision,
            durable_revision,
            error,
        } => {
            out.put_u8(10);
            out.put_u8(u8::from(*ok));
            out.put_u64_le(*revision);
            out.put_u64_le(*durable_revision);
            out.put_u32_le(error.len() as u32);
            out.put_slice(error.as_bytes());
        }
        RaftRpc::MembershipChangeReq {
            add,
            node_id,
            raft_addr,
        } => {
            out.put_u8(11);
            out.put_u8(u8::from(*add));
            out.put_u64_le(*node_id);
            let s = raft_addr.map(|a| a.to_string()).unwrap_or_default();
            out.put_u32_le(s.len() as u32);
            out.put_slice(s.as_bytes());
        }
        RaftRpc::MembershipChangeResp {
            ok,
            leader_id,
            error,
        } => {
            out.put_u8(12);
            out.put_u8(u8::from(*ok));
            out.put_u64_le(leader_id.unwrap_or(0));
            out.put_u32_le(error.len() as u32);
            out.put_slice(error.as_bytes());
        }
        RaftRpc::ForwardReadReq { key } => {
            out.put_u8(13);
            out.put_u32_le(key.len() as u32);
            out.put_slice(key);
        }
        RaftRpc::ForwardReadResp { ok, entry, error } => {
            out.put_u8(14);
            out.put_u8(u8::from(*ok));
            if let Some(e) = entry {
                out.put_u8(1);
                out.put_u32_le(e.key.len() as u32);
                out.put_slice(&e.key);
                out.put_u32_le(e.value.len() as u32);
                out.put_slice(&e.value);
                out.put_u64_le(e.create_revision);
                out.put_u64_le(e.mod_revision);
                out.put_u64_le(e.version);
            } else {
                out.put_u8(0);
            }
            out.put_u32_le(error.len() as u32);
            out.put_slice(error.as_bytes());
        }
    }
    let body_len = (out.len() - 4) as u32;
    out[0..4].copy_from_slice(&body_len.to_le_bytes());
    out.freeze()
}

pub fn decode_rpc(data: &[u8]) -> Result<RaftRpc, RaftError> {
    let mut pos = 0usize;
    let tag = take_u8(data, &mut pos)?;
    match tag {
        1 => Ok(RaftRpc::PreVoteReq {
            next_term: take_u64(data, &mut pos)?,
            candidate_id: take_u64(data, &mut pos)?,
            last_log_index: take_u64(data, &mut pos)?,
            last_log_term: take_u64(data, &mut pos)?,
        }),
        2 => Ok(RaftRpc::PreVoteResp {
            term: take_u64(data, &mut pos)?,
            vote_granted: take_u8(data, &mut pos)? != 0,
        }),
        3 => Ok(RaftRpc::RequestVoteReq {
            term: take_u64(data, &mut pos)?,
            candidate_id: take_u64(data, &mut pos)?,
            last_log_index: take_u64(data, &mut pos)?,
            last_log_term: take_u64(data, &mut pos)?,
        }),
        4 => Ok(RaftRpc::RequestVoteResp {
            term: take_u64(data, &mut pos)?,
            vote_granted: take_u8(data, &mut pos)? != 0,
        }),
        5 => {
            let term = take_u64(data, &mut pos)?;
            let leader_id = take_u64(data, &mut pos)?;
            let prev_log_index = take_u64(data, &mut pos)?;
            let prev_log_term = take_u64(data, &mut pos)?;
            let leader_commit = take_u64(data, &mut pos)?;
            let sync_wal = take_u8(data, &mut pos)? != 0;
            let count = take_u32(data, &mut pos)? as usize;
            let mut entries = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                entries.push(decode_entry(data, &mut pos)?);
            }
            Ok(RaftRpc::AppendEntriesReq {
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                leader_commit,
                sync_wal,
                entries,
            })
        }
        6 => Ok(RaftRpc::AppendEntriesResp {
            term: take_u64(data, &mut pos)?,
            success: take_u8(data, &mut pos)? != 0,
            match_index: take_u64(data, &mut pos)?,
        }),
        7 => {
            let term = take_u64(data, &mut pos)?;
            let leader_id = take_u64(data, &mut pos)?;
            let last_included_index = take_u64(data, &mut pos)?;
            let last_included_term = take_u64(data, &mut pos)?;
            let count = take_u32(data, &mut pos)? as usize;
            let mut entries = Vec::with_capacity(count.min(65536));
            for _ in 0..count {
                let klen = take_u32(data, &mut pos)? as usize;
                let k = Bytes::copy_from_slice(take_slice(data, &mut pos, klen)?);
                let vlen = take_u32(data, &mut pos)? as usize;
                let v = Bytes::copy_from_slice(take_slice(data, &mut pos, vlen)?);
                entries.push((k, v));
            }
            Ok(RaftRpc::InstallSnapshotReq {
                term,
                leader_id,
                snapshot: RaftSnapshot {
                    last_included_index,
                    last_included_term,
                    entries,
                },
            })
        }
        8 => Ok(RaftRpc::InstallSnapshotResp {
            term: take_u64(data, &mut pos)?,
            success: take_u8(data, &mut pos)? != 0,
        }),
        9 => {
            let durable = take_u8(data, &mut pos)? != 0;
            let kind = take_u8(data, &mut pos)?;
            let cmd = match kind {
                1 => {
                    let klen = take_u32(data, &mut pos)? as usize;
                    let key = Bytes::copy_from_slice(take_slice(data, &mut pos, klen)?);
                    let vlen = take_u32(data, &mut pos)? as usize;
                    let value = Bytes::copy_from_slice(take_slice(data, &mut pos, vlen)?);
                    RaftCommand::Put { key, value }
                }
                2 => {
                    let klen = take_u32(data, &mut pos)? as usize;
                    let key = Bytes::copy_from_slice(take_slice(data, &mut pos, klen)?);
                    RaftCommand::Delete { key }
                }
                3 => {
                    let id = take_u64(data, &mut pos)?;
                    let alen = take_u32(data, &mut pos)? as usize;
                    let s = std::str::from_utf8(take_slice(data, &mut pos, alen)?)
                        .map_err(|_| RaftError::Malformed("invalid forward peer addr"))?;
                    let raft_addr = s
                        .parse()
                        .map_err(|_| RaftError::Malformed("invalid forward socket addr"))?;
                    RaftCommand::AddVoter { id, raft_addr }
                }
                4 => {
                    let id = take_u64(data, &mut pos)?;
                    RaftCommand::RemoveVoter { id }
                }
                _ => return Err(RaftError::Malformed("unknown forward cmd")),
            };
            Ok(RaftRpc::ForwardWriteReq { durable, cmd })
        }
        10 => {
            let ok = take_u8(data, &mut pos)? != 0;
            let revision = take_u64(data, &mut pos)?;
            let durable_revision = take_u64(data, &mut pos)?;
            let elen = take_u32(data, &mut pos)? as usize;
            let error = String::from_utf8_lossy(take_slice(data, &mut pos, elen)?).into_owned();
            Ok(RaftRpc::ForwardWriteResp {
                ok,
                revision,
                durable_revision,
                error,
            })
        }
        11 => {
            let add = take_u8(data, &mut pos)? != 0;
            let node_id = take_u64(data, &mut pos)?;
            let alen = take_u32(data, &mut pos)? as usize;
            let raft_addr = if alen == 0 {
                None
            } else {
                let s = std::str::from_utf8(take_slice(data, &mut pos, alen)?)
                    .map_err(|_| RaftError::Malformed("invalid membership addr"))?;
                Some(
                    s.parse()
                        .map_err(|_| RaftError::Malformed("invalid membership socket addr"))?,
                )
            };
            Ok(RaftRpc::MembershipChangeReq {
                add,
                node_id,
                raft_addr,
            })
        }
        12 => {
            let ok = take_u8(data, &mut pos)? != 0;
            let lid = take_u64(data, &mut pos)?;
            let elen = take_u32(data, &mut pos)? as usize;
            let error = String::from_utf8_lossy(take_slice(data, &mut pos, elen)?).into_owned();
            Ok(RaftRpc::MembershipChangeResp {
                ok,
                leader_id: if lid == 0 { None } else { Some(lid) },
                error,
            })
        }
        13 => {
            let len = take_u32(data, &mut pos)? as usize;
            Ok(RaftRpc::ForwardReadReq {
                key: Bytes::copy_from_slice(take_slice(data, &mut pos, len)?),
            })
        }
        14 => {
            let ok = take_u8(data, &mut pos)? != 0;
            let entry = if take_u8(data, &mut pos)? != 0 {
                let klen = take_u32(data, &mut pos)? as usize;
                let key = Bytes::copy_from_slice(take_slice(data, &mut pos, klen)?);
                let vlen = take_u32(data, &mut pos)? as usize;
                let value = Bytes::copy_from_slice(take_slice(data, &mut pos, vlen)?);
                Some(tachyk_store::Entry {
                    key,
                    value,
                    create_revision: take_u64(data, &mut pos)?,
                    mod_revision: take_u64(data, &mut pos)?,
                    version: take_u64(data, &mut pos)?,
                })
            } else {
                None
            };
            let elen = take_u32(data, &mut pos)? as usize;
            Ok(RaftRpc::ForwardReadResp {
                ok,
                entry,
                error: String::from_utf8_lossy(take_slice(data, &mut pos, elen)?).into_owned(),
            })
        }
        _ => Err(RaftError::Malformed("unknown rpc tag")),
    }
}

/// Optional hot-reloadable mTLS configuration for Raft peer-to-peer RPC transport.
#[derive(Clone)]
pub struct RaftTlsConfig {
    pub server_config: Arc<rustls::ServerConfig>,
    pub client_config: Arc<rustls::ClientConfig>,
    pub server_name: String,
}

impl RaftTlsConfig {
    pub fn with_ktls(mut self, mode: KtlsMode) -> Self {
        self.server_config =
            tachyk_security::prepare_server_config_for_ktls(&self.server_config, mode);
        self.client_config = prepare_client_config_for_ktls(&self.client_config, mode);
        self
    }
}

impl std::fmt::Debug for RaftTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RaftTlsConfig")
            .field("server_name", &self.server_name)
            .finish()
    }
}

/// Outbound Raft peer stream (plain TCP or TLS 1.3 mTLS).
pub enum PeerStream {
    Plain(TcpStream),
    Tls(Box<tachyk_security::MaybeKtlsClientStream>),
}

pub async fn read_rpc_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Result<RaftRpc, RaftError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_RPC_FRAME {
        return Err(RaftError::Malformed("invalid rpc frame length"));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    decode_rpc(&body)
}

pub async fn write_rpc_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    msg: &RaftRpc,
) -> Result<(), RaftError> {
    let raw = encode_rpc(msg);
    stream.write_all(&raw).await?;
    Ok(())
}

async fn read_peer_rpc_frame(stream: &mut PeerStream) -> Result<RaftRpc, RaftError> {
    match stream {
        PeerStream::Plain(tcp) => {
            let msg = read_rpc_frame(tcp).await?;
            kernel_tune::set_tcp_quickack(tcp);
            Ok(msg)
        }
        PeerStream::Tls(tls) => {
            let msg = read_rpc_frame(tls.as_mut()).await?;
            kernel_tune::set_tcp_quickack(tls.tcp_stream());
            Ok(msg)
        }
    }
}

async fn write_peer_rpc_frame(stream: &mut PeerStream, msg: &RaftRpc) -> Result<(), RaftError> {
    match stream {
        PeerStream::Plain(tcp) => write_rpc_frame(tcp, msg).await,
        PeerStream::Tls(tls) => write_rpc_frame(tls.as_mut(), msg).await,
    }
}

async fn connect_peer_stream(
    addr: SocketAddr,
    tls: Option<&RaftTlsConfig>,
    ktls_mode: KtlsMode,
    deadline: tokio::time::Instant,
) -> Result<PeerStream, RaftError> {
    let tcp = tokio::time::timeout_at(deadline, TcpStream::connect(addr))
        .await
        .map_err(|_| RaftError::NoQuorum)??;
    kernel_tune::tune_tcp_stream(&tcp);
    match tls {
        Some(cfg) => {
            let sni = ServerName::try_from(cfg.server_name.clone())
                .map_err(|_| RaftError::Malformed("invalid raft TLS server name"))?;
            let connector = TlsConnector::from(Arc::clone(&cfg.client_config));
            let tls_stream = tokio::time::timeout_at(
                deadline,
                connect_maybe_ktls(&connector, sni, tcp, ktls_mode, KtlsComponent::RaftClient),
            )
            .await
            .map_err(|_| RaftError::NoQuorum)??;
            Ok(PeerStream::Tls(Box::new(tls_stream)))
        }
        None => Ok(PeerStream::Plain(tcp)),
    }
}

/// Sends a single RPC to an arbitrary Raft peer address (used by CLI membership commands).
pub async fn send_one_shot_rpc(
    addr: SocketAddr,
    msg: &RaftRpc,
    timeout: Duration,
) -> Result<RaftRpc, RaftError> {
    let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| RaftError::NoQuorum)??;
    kernel_tune::tune_tcp_stream(&stream);
    tokio::time::timeout(timeout, async {
        write_rpc_frame(&mut stream, msg).await?;
        read_rpc_frame(&mut stream).await
    })
    .await
    .map_err(|_| RaftError::NoQuorum)?
}

/// Sends a single RPC, optionally over mTLS. A TLS failure never falls back to plain TCP.
pub async fn send_one_shot_rpc_with_tls(
    addr: SocketAddr,
    msg: &RaftRpc,
    timeout: Duration,
    tls: Option<(Arc<rustls::ClientConfig>, &str)>,
) -> Result<RaftRpc, RaftError> {
    send_one_shot_rpc_with_ktls(addr, msg, timeout, tls, KtlsMode::Off).await
}

/// Sends a single RPC over optional mTLS, using the selected kernel TLS mode.
pub async fn send_one_shot_rpc_with_ktls(
    addr: SocketAddr,
    msg: &RaftRpc,
    timeout: Duration,
    tls: Option<(Arc<rustls::ClientConfig>, &str)>,
    ktls_mode: KtlsMode,
) -> Result<RaftRpc, RaftError> {
    let Some((client_config, server_name)) = tls else {
        return send_one_shot_rpc(addr, msg, timeout).await;
    };
    let sni = ServerName::try_from(server_name.to_string())
        .map_err(|_| RaftError::Malformed("invalid raft TLS server name"))?;
    send_tls_one_shot(addr, msg, timeout, client_config, sni, ktls_mode).await
}

/// Sends a single RPC over mTLS, verifying the peer by its IP address.
pub async fn send_one_shot_rpc_tls(
    addr: SocketAddr,
    msg: &RaftRpc,
    timeout: Duration,
    tls_client_config: Arc<rustls::ClientConfig>,
    ktls_mode: KtlsMode,
) -> Result<RaftRpc, RaftError> {
    send_tls_one_shot(
        addr,
        msg,
        timeout,
        tls_client_config,
        ServerName::from(addr.ip()),
        ktls_mode,
    )
    .await
}

async fn send_tls_one_shot(
    addr: SocketAddr,
    msg: &RaftRpc,
    timeout: Duration,
    client_config: Arc<rustls::ClientConfig>,
    sni: ServerName<'static>,
    ktls_mode: KtlsMode,
) -> Result<RaftRpc, RaftError> {
    tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect(addr).await?;
        kernel_tune::tune_tcp_stream(&tcp);
        let connector =
            TlsConnector::from(prepare_client_config_for_ktls(&client_config, ktls_mode));
        let tls_stream =
            connect_maybe_ktls(&connector, sni, tcp, ktls_mode, KtlsComponent::RaftClient).await?;
        let mut stream = PeerStream::Tls(Box::new(tls_stream));
        write_peer_rpc_frame(&mut stream, msg).await?;
        read_peer_rpc_frame(&mut stream).await
    })
    .await
    .map_err(|_| RaftError::NoQuorum)?
}

const FORWARD_POOL_SIZE: usize = 8;

#[derive(Clone)]
struct PeerChannel {
    addr: SocketAddr,
    tls: Option<RaftTlsConfig>,
    ktls_mode: KtlsMode,
    consensus: Arc<Mutex<Option<PeerStream>>>,
    forward_sem: Arc<tokio::sync::Semaphore>,
    forward_idle: Arc<parking_lot::Mutex<Vec<PeerStream>>>,
}

impl PeerChannel {
    fn new(addr: SocketAddr, tls: Option<RaftTlsConfig>, ktls_mode: KtlsMode) -> Self {
        Self {
            addr,
            tls,
            ktls_mode,
            consensus: Arc::new(Mutex::new(None)),
            forward_sem: Arc::new(tokio::sync::Semaphore::new(FORWARD_POOL_SIZE)),
            forward_idle: Arc::new(parking_lot::Mutex::new(Vec::with_capacity(
                FORWARD_POOL_SIZE,
            ))),
        }
    }
}

/// Persistent per-peer TCP/mTLS connection pool with fast timeouts, automatic reconnect,
/// separate consensus and forwarded-write channels, and dynamic membership updates.
pub struct PeerTransport {
    conns: RwLock<HashMap<NodeId, PeerChannel>>,
    tls: Option<RaftTlsConfig>,
    ktls_mode: KtlsMode,
}

impl PeerTransport {
    pub fn new(peers: &[(NodeId, SocketAddr)]) -> Self {
        Self::new_with_tls(peers, None)
    }

    pub fn new_with_tls(peers: &[(NodeId, SocketAddr)], tls: Option<RaftTlsConfig>) -> Self {
        Self::new_with_ktls(peers, tls, KtlsMode::Off)
    }

    pub fn new_with_ktls(
        peers: &[(NodeId, SocketAddr)],
        tls: Option<RaftTlsConfig>,
        ktls_mode: KtlsMode,
    ) -> Self {
        let tls = tls.map(|t| RaftTlsConfig {
            client_config: prepare_client_config_for_ktls(&t.client_config, ktls_mode),
            ..t
        });
        let mut conns = HashMap::with_capacity(peers.len());
        for (id, addr) in peers {
            conns.insert(*id, PeerChannel::new(*addr, tls.clone(), ktls_mode));
        }
        Self {
            conns: RwLock::new(conns),
            tls,
            ktls_mode,
        }
    }

    pub fn upsert_peer(&self, id: NodeId, addr: SocketAddr) {
        let mut guard = self.conns.write();
        guard.insert(id, PeerChannel::new(addr, self.tls.clone(), self.ktls_mode));
    }

    pub fn remove_peer(&self, id: NodeId) {
        self.conns.write().remove(&id);
    }

    pub async fn send_rpc(
        &self,
        peer_id: NodeId,
        msg: &RaftRpc,
        timeout: Duration,
    ) -> Result<RaftRpc, RaftError> {
        let Some(chan) = self.conns.read().get(&peer_id).cloned() else {
            return Err(RaftError::NoQuorum);
        };
        if matches!(
            msg,
            RaftRpc::ForwardWriteReq { .. }
                | RaftRpc::MembershipChangeReq { .. }
                | RaftRpc::ForwardReadReq { .. }
        ) {
            return Self::send_forward_rpc(&chan, msg, timeout).await;
        }
        Self::send_consensus_rpc(&chan, msg, timeout).await
    }

    async fn send_consensus_rpc(
        chan: &PeerChannel,
        msg: &RaftRpc,
        timeout: Duration,
    ) -> Result<RaftRpc, RaftError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut guard = tokio::time::timeout_at(deadline, chan.consensus.lock())
            .await
            .map_err(|_| RaftError::NoQuorum)?;
        if let Some(stream) = guard.as_mut() {
            match tokio::time::timeout_at(deadline, async {
                write_peer_rpc_frame(stream, msg).await?;
                read_peer_rpc_frame(stream).await
            })
            .await
            {
                Ok(Ok(resp)) => return Ok(resp),
                _ => {
                    *guard = None;
                }
            }
        }

        // Reconnect once within the same overall deadline.
        let mut stream =
            connect_peer_stream(chan.addr, chan.tls.as_ref(), chan.ktls_mode, deadline).await?;
        let resp = tokio::time::timeout_at(deadline, async {
            write_peer_rpc_frame(&mut stream, msg).await?;
            read_peer_rpc_frame(&mut stream).await
        })
        .await
        .map_err(|_| RaftError::NoQuorum)??;
        *guard = Some(stream);
        Ok(resp)
    }

    async fn send_forward_rpc(
        chan: &PeerChannel,
        msg: &RaftRpc,
        timeout: Duration,
    ) -> Result<RaftRpc, RaftError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let _permit = tokio::time::timeout_at(deadline, chan.forward_sem.acquire())
            .await
            .map_err(|_| RaftError::NoQuorum)?
            .map_err(|_| RaftError::ShuttingDown)?;

        let idle_stream = chan.forward_idle.lock().pop();
        if let Some(mut stream) = idle_stream
            && let Ok(Ok(resp)) = tokio::time::timeout_at(deadline, async {
                write_peer_rpc_frame(&mut stream, msg).await?;
                read_peer_rpc_frame(&mut stream).await
            })
            .await
        {
            let mut idle = chan.forward_idle.lock();
            if idle.len() < FORWARD_POOL_SIZE {
                idle.push(stream);
            }
            return Ok(resp);
        }

        let mut stream =
            connect_peer_stream(chan.addr, chan.tls.as_ref(), chan.ktls_mode, deadline).await?;
        let resp = tokio::time::timeout_at(deadline, async {
            write_peer_rpc_frame(&mut stream, msg).await?;
            read_peer_rpc_frame(&mut stream).await
        })
        .await
        .map_err(|_| RaftError::NoQuorum)??;
        let mut idle = chan.forward_idle.lock();
        if idle.len() < FORWARD_POOL_SIZE {
            idle.push(stream);
        }
        Ok(resp)
    }
}
