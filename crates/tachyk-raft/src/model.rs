use bytes::{BufMut, Bytes, BytesMut};
use std::fmt;
use std::net::SocketAddr;
use thiserror::Error;

pub type NodeId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    Candidate,
    Leader,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Follower => f.write_str("follower"),
            Self::Candidate => f.write_str("candidate"),
            Self::Leader => f.write_str("leader"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub id: NodeId,
    pub raft_addr: SocketAddr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RaftCommand {
    Put { key: Bytes, value: Bytes },
    Delete { key: Bytes },
    AddVoter { id: NodeId, raft_addr: SocketAddr },
    RemoveVoter { id: NodeId },
}

impl RaftCommand {
    pub fn is_conf_change(&self) -> bool {
        matches!(self, Self::AddVoter { .. } | Self::RemoveVoter { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub index: u64,
    pub term: u64,
    pub cmd: RaftCommand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftSnapshot {
    pub last_included_index: u64,
    pub last_included_term: u64,
    pub entries: Vec<(Bytes, Bytes)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterStatus {
    pub node_id: NodeId,
    pub role: Role,
    pub term: u64,
    pub leader_id: Option<NodeId>,
    pub commit_index: u64,
    pub applied_index: u64,
    pub last_log_index: u64,
    pub snapshot_index: u64,
    pub peer_health: Vec<(NodeId, bool)>,
}

impl ClusterStatus {
    pub fn format_summary(&self) -> String {
        let peers: Vec<String> = self
            .peer_health
            .iter()
            .map(|(id, ok)| format!("{id}:{}", if *ok { "up" } else { "down" }))
            .collect();
        format!(
            "mode=raft node_id={} role={} term={} leader={} commit={} applied={} last_log={} snapshot={} peers=[{}]",
            self.node_id,
            self.role,
            self.term,
            self.leader_id
                .map_or_else(|| "none".to_string(), |id| id.to_string()),
            self.commit_index,
            self.applied_index,
            self.last_log_index,
            self.snapshot_index,
            peers.join(",")
        )
    }
}

#[derive(Debug, Error)]
pub enum RaftError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store error: {0}")]
    Store(#[from] tachyk_store::StoreError),
    #[error("no raft leader currently elected")]
    NoLeader,
    #[error("no quorum available to commit write")]
    NoQuorum,
    #[error("not leader (current leader: {0:?})")]
    NotLeader(Option<NodeId>),
    #[error("raft node shutting down")]
    ShuttingDown,
    #[error("malformed raft frame: {0}")]
    Malformed(&'static str),
    #[error("membership change already in progress")]
    ConfChangeInProgress,
    #[error("invalid membership change: {0}")]
    InvalidMembership(String),
}

// --- Compact binary encoding helpers ---

pub fn encode_entry(e: &LogEntry, out: &mut BytesMut) {
    out.put_u64_le(e.index);
    out.put_u64_le(e.term);
    match &e.cmd {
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
            let addr_str = raft_addr.to_string();
            out.put_u32_le(addr_str.len() as u32);
            out.put_slice(addr_str.as_bytes());
        }
        RaftCommand::RemoveVoter { id } => {
            out.put_u8(4);
            out.put_u64_le(*id);
        }
    }
}

pub fn decode_entry(data: &[u8], pos: &mut usize) -> Result<LogEntry, RaftError> {
    let index = take_u64(data, pos)?;
    let term = take_u64(data, pos)?;
    let kind = take_u8(data, pos)?;
    let cmd = match kind {
        1 => {
            let klen = take_u32(data, pos)? as usize;
            let key = Bytes::copy_from_slice(take_slice(data, pos, klen)?);
            let vlen = take_u32(data, pos)? as usize;
            let value = Bytes::copy_from_slice(take_slice(data, pos, vlen)?);
            RaftCommand::Put { key, value }
        }
        2 => {
            let klen = take_u32(data, pos)? as usize;
            let key = Bytes::copy_from_slice(take_slice(data, pos, klen)?);
            RaftCommand::Delete { key }
        }
        3 => {
            let id = take_u64(data, pos)?;
            let alen = take_u32(data, pos)? as usize;
            let addr_str = std::str::from_utf8(take_slice(data, pos, alen)?)
                .map_err(|_| RaftError::Malformed("invalid peer addr utf8"))?;
            let raft_addr: SocketAddr = addr_str
                .parse()
                .map_err(|_| RaftError::Malformed("invalid peer socket addr"))?;
            RaftCommand::AddVoter { id, raft_addr }
        }
        4 => {
            let id = take_u64(data, pos)?;
            RaftCommand::RemoveVoter { id }
        }
        _ => return Err(RaftError::Malformed("unknown command kind")),
    };
    Ok(LogEntry { index, term, cmd })
}

pub fn take_slice<'a>(data: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], RaftError> {
    let end = pos
        .checked_add(n)
        .ok_or(RaftError::Malformed("offset overflow"))?;
    if end > data.len() {
        return Err(RaftError::Malformed("unexpected EOF"));
    }
    let s = &data[*pos..end];
    *pos = end;
    Ok(s)
}

pub fn take_u8(data: &[u8], pos: &mut usize) -> Result<u8, RaftError> {
    Ok(take_slice(data, pos, 1)?[0])
}

pub fn take_u32(data: &[u8], pos: &mut usize) -> Result<u32, RaftError> {
    Ok(u32::from_le_bytes(
        take_slice(data, pos, 4)?.try_into().expect("4"),
    ))
}

pub fn take_u64(data: &[u8], pos: &mut usize) -> Result<u64, RaftError> {
    Ok(u64::from_le_bytes(
        take_slice(data, pos, 8)?.try_into().expect("8"),
    ))
}
