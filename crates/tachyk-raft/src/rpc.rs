use crate::model::{
    LogEntry, NodeId, RaftCommand, RaftError, RaftSnapshot, decode_entry, encode_entry, take_slice,
    take_u8, take_u32, take_u64,
};
use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tachyk_api::kernel_tune;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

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
    }
    match msg {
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
        _ => {}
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

pub async fn read_rpc_frame(stream: &mut TcpStream) -> Result<RaftRpc, RaftError> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_RPC_FRAME {
        return Err(RaftError::Malformed("invalid rpc frame length"));
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    kernel_tune::set_tcp_quickack(stream);
    decode_rpc(&body)
}

pub async fn write_rpc_frame(stream: &mut TcpStream, msg: &RaftRpc) -> Result<(), RaftError> {
    let raw = encode_rpc(msg);
    stream.write_all(&raw).await?;
    Ok(())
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

const FORWARD_POOL_SIZE: usize = 8;

#[derive(Clone)]
struct PeerChannel {
    addr: SocketAddr,
    consensus: Arc<Mutex<Option<TcpStream>>>,
    forward_sem: Arc<tokio::sync::Semaphore>,
    forward_idle: Arc<parking_lot::Mutex<Vec<TcpStream>>>,
}

impl PeerChannel {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            consensus: Arc::new(Mutex::new(None)),
            forward_sem: Arc::new(tokio::sync::Semaphore::new(FORWARD_POOL_SIZE)),
            forward_idle: Arc::new(parking_lot::Mutex::new(Vec::with_capacity(
                FORWARD_POOL_SIZE,
            ))),
        }
    }
}

/// Persistent per-peer TCP connection pool with fast timeouts, automatic reconnect,
/// separate consensus and forwarded-write channels, and dynamic membership updates.
pub struct PeerTransport {
    conns: RwLock<HashMap<NodeId, PeerChannel>>,
}

impl PeerTransport {
    pub fn new(peers: &[(NodeId, SocketAddr)]) -> Self {
        let mut conns = HashMap::with_capacity(peers.len());
        for (id, addr) in peers {
            conns.insert(*id, PeerChannel::new(*addr));
        }
        Self {
            conns: RwLock::new(conns),
        }
    }

    pub fn upsert_peer(&self, id: NodeId, addr: SocketAddr) {
        let mut guard = self.conns.write();
        guard.insert(id, PeerChannel::new(addr));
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
                write_rpc_frame(stream, msg).await?;
                read_rpc_frame(stream).await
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
        let mut stream = tokio::time::timeout_at(deadline, TcpStream::connect(chan.addr))
            .await
            .map_err(|_| RaftError::NoQuorum)??;
        kernel_tune::tune_tcp_stream(&stream);
        let resp = tokio::time::timeout_at(deadline, async {
            write_rpc_frame(&mut stream, msg).await?;
            read_rpc_frame(&mut stream).await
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
                write_rpc_frame(&mut stream, msg).await?;
                read_rpc_frame(&mut stream).await
            })
            .await
        {
            let mut idle = chan.forward_idle.lock();
            if idle.len() < FORWARD_POOL_SIZE {
                idle.push(stream);
            }
            return Ok(resp);
        }

        let mut stream = tokio::time::timeout_at(deadline, TcpStream::connect(chan.addr))
            .await
            .map_err(|_| RaftError::NoQuorum)??;
        kernel_tune::tune_tcp_stream(&stream);
        let resp = tokio::time::timeout_at(deadline, async {
            write_rpc_frame(&mut stream, msg).await?;
            read_rpc_frame(&mut stream).await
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
