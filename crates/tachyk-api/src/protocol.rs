use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize};
use std::io;
use tachyk_store::{Entry, RollbackApplyOptions, StoreStatus, WatchEvent, WatchEventKind};
use tachyk_wal::{RecoveryStats, SnapshotStats};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FRAME_HEADER_LEN: usize = 14;
/// Hard cap on any single frame payload (16 MiB) to prevent OOM from malformed/oversized frames.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

pub const FLAG_DURABLE: u8 = 0x01;
pub const FLAG_AT_REVISION: u8 = 0x02;
pub const FLAG_CONSISTENT: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Opcode {
    Ping = 1,
    Get = 2,
    Put = 3,
    Delete = 4,
    ListPrefix = 5,
    Watch = 6,
    Snapshot = 7,
    Status = 8,
    ClusterStatus = 9,
    RollbackSave = 10,
    RollbackList = 11,
    RollbackDiff = 12,
    RollbackApply = 13,
    RollbackDelete = 14,
    RollbackInspect = 15,

    Ok = 0x80,
    NotFound = 0x81,
    WatchEvent = 0x82,
    Error = 0xFF,
}

impl Opcode {
    pub fn from_u8(v: u8) -> Result<Self, ProtocolError> {
        match v {
            1 => Ok(Self::Ping),
            2 => Ok(Self::Get),
            3 => Ok(Self::Put),
            4 => Ok(Self::Delete),
            5 => Ok(Self::ListPrefix),
            6 => Ok(Self::Watch),
            7 => Ok(Self::Snapshot),
            8 => Ok(Self::Status),
            9 => Ok(Self::ClusterStatus),
            10 => Ok(Self::RollbackSave),
            11 => Ok(Self::RollbackList),
            12 => Ok(Self::RollbackDiff),
            13 => Ok(Self::RollbackApply),
            14 => Ok(Self::RollbackDelete),
            15 => Ok(Self::RollbackInspect),
            0x80 => Ok(Self::Ok),
            0x81 => Ok(Self::NotFound),
            0x82 => Ok(Self::WatchEvent),
            0xFF => Ok(Self::Error),
            other => Err(ProtocolError::InvalidOpcode(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub opcode: Opcode,
    pub flags: u8,
    pub request_id: u64,
    pub payload_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub opcode: Opcode,
    pub flags: u8,
    pub request_id: u64,
    pub payload: Bytes,
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("connection closed cleanly")]
    Closed,
    #[error("invalid opcode: {0:#04x}")]
    InvalidOpcode(u8),
    #[error("frame payload too large: {0} bytes (max {MAX_FRAME_LEN})")]
    FrameTooLarge(usize),
    #[error("malformed payload: {0}")]
    MalformedPayload(&'static str),
}

/// Inspects `buf` for a complete length-prefixed frame without copying or advancing.
/// Validates header fields (including `MAX_FRAME_LEN`) as soon as 14 bytes are available.
#[inline]
pub fn try_peek_frame(buf: &[u8]) -> Result<Option<FrameHeader>, ProtocolError> {
    if buf.len() < FRAME_HEADER_LEN {
        return Ok(None);
    }
    let payload_len = u32::from_le_bytes(buf[0..4].try_into().expect("4")) as usize;
    if payload_len > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge(payload_len));
    }
    let opcode = Opcode::from_u8(buf[4])?;
    let flags = buf[5];
    let request_id = u64::from_le_bytes(buf[6..14].try_into().expect("8"));

    if buf.len() < FRAME_HEADER_LEN + payload_len {
        return Ok(None);
    }
    Ok(Some(FrameHeader {
        opcode,
        flags,
        request_id,
        payload_len,
    }))
}

/// Reads a single frame using a persistent read buffer, avoiding per-frame allocations
/// and cutting read syscalls when header and payload arrive together.
pub async fn read_frame_buffered<R: AsyncRead + Unpin>(
    reader: &mut R,
    read_buf: &mut BytesMut,
) -> Result<Frame, ProtocolError> {
    loop {
        if let Some(hdr) = try_peek_frame(read_buf)? {
            read_buf.advance(FRAME_HEADER_LEN);
            let payload = if hdr.payload_len == 0 {
                Bytes::new()
            } else {
                read_buf.split_to(hdr.payload_len).freeze()
            };
            return Ok(Frame {
                opcode: hdr.opcode,
                flags: hdr.flags,
                request_id: hdr.request_id,
                payload,
            });
        }
        if read_buf.capacity() - read_buf.len() < 4096 {
            read_buf.reserve(8192);
        }
        let n = reader.read_buf(read_buf).await?;
        if n == 0 {
            return Err(ProtocolError::Closed);
        }
    }
}

/// Reads a single length-prefixed frame from `reader`, enforcing `MAX_FRAME_LEN` before allocating.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame, ProtocolError> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(ProtocolError::Closed),
        Err(e) => return Err(ProtocolError::Io(e)),
    }

    let payload_len = u32::from_le_bytes(hdr[0..4].try_into().expect("4")) as usize;
    if payload_len > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge(payload_len));
    }
    let opcode = Opcode::from_u8(hdr[4])?;
    let flags = hdr[5];
    let request_id = u64::from_le_bytes(hdr[6..14].try_into().expect("8"));

    let payload = if payload_len == 0 {
        Bytes::new()
    } else {
        let mut buf = BytesMut::zeroed(payload_len);
        reader.read_exact(&mut buf).await?;
        buf.freeze()
    };

    Ok(Frame {
        opcode,
        flags,
        request_id,
        payload,
    })
}

/// Appends a frame directly into `out` by reserving the 14-byte header, encoding the body
/// in-place via `write_body`, and backpatching the payload length.
#[inline]
pub fn encode_frame_into<F>(
    out: &mut BytesMut,
    opcode: Opcode,
    flags: u8,
    request_id: u64,
    write_body: F,
) -> Result<(), ProtocolError>
where
    F: FnOnce(&mut BytesMut),
{
    let start = out.len();
    out.reserve(FRAME_HEADER_LEN);
    out.put_u32_le(0);
    out.put_u8(opcode as u8);
    out.put_u8(flags);
    out.put_u64_le(request_id);
    let body_start = out.len();
    write_body(out);
    let payload_len = out.len() - body_start;
    if payload_len > MAX_FRAME_LEN {
        out.truncate(start);
        return Err(ProtocolError::FrameTooLarge(payload_len));
    }
    out[start..start + 4].copy_from_slice(&(payload_len as u32).to_le_bytes());
    Ok(())
}

/// Appends a frame with a pre-existing byte slice payload into `out`.
#[inline]
pub fn encode_frame_bytes(
    out: &mut BytesMut,
    opcode: Opcode,
    flags: u8,
    request_id: u64,
    payload: &[u8],
) -> Result<(), ProtocolError> {
    if payload.len() > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge(payload.len()));
    }
    out.reserve(FRAME_HEADER_LEN + payload.len());
    out.put_u32_le(payload.len() as u32);
    out.put_u8(opcode as u8);
    out.put_u8(flags);
    out.put_u64_le(request_id);
    out.put_slice(payload);
    Ok(())
}

/// Encodes and writes a frame in a single write buffer to minimize syscalls.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: Opcode,
    flags: u8,
    request_id: u64,
    payload: &[u8],
    scratch: &mut BytesMut,
) -> Result<(), ProtocolError> {
    scratch.clear();
    encode_frame_bytes(scratch, opcode, flags, request_id, payload)?;
    writer.write_all(scratch).await?;
    Ok(())
}

// --- Compact binary payload codecs ---

pub fn encode_put_payload(key: &[u8], value: &[u8], out: &mut BytesMut) {
    out.clear();
    out.reserve(8 + key.len() + value.len());
    out.put_u32_le(key.len() as u32);
    out.put_u32_le(value.len() as u32);
    out.put_slice(key);
    out.put_slice(value);
}

pub fn decode_put_payload(payload: &Bytes) -> Result<(Bytes, Bytes), ProtocolError> {
    if payload.len() < 8 {
        return Err(ProtocolError::MalformedPayload("put header too short"));
    }
    let klen = u32::from_le_bytes(payload[0..4].try_into().expect("4")) as usize;
    let vlen = u32::from_le_bytes(payload[4..8].try_into().expect("4")) as usize;
    if 8usize.checked_add(klen).and_then(|n| n.checked_add(vlen)) != Some(payload.len()) {
        return Err(ProtocolError::MalformedPayload("put lengths mismatch"));
    }
    let key = payload.slice(8..8 + klen);
    let val = payload.slice(8 + klen..8 + klen + vlen);
    Ok((key, val))
}

pub fn encode_get_at_rev_payload(revision: u64, key: &[u8], out: &mut BytesMut) {
    out.clear();
    out.reserve(8 + key.len());
    out.put_u64_le(revision);
    out.put_slice(key);
}

pub fn decode_get_at_rev_payload(payload: &Bytes) -> Result<(u64, Bytes), ProtocolError> {
    if payload.len() < 8 {
        return Err(ProtocolError::MalformedPayload("get_at_rev too short"));
    }
    let rev = u64::from_le_bytes(payload[0..8].try_into().expect("8"));
    Ok((rev, payload.slice(8..)))
}

#[inline]
pub fn decode_get_at_rev_slice(payload: &[u8]) -> Result<(u64, &[u8]), ProtocolError> {
    if payload.len() < 8 {
        return Err(ProtocolError::MalformedPayload("get_at_rev too short"));
    }
    let rev = u64::from_le_bytes(payload[0..8].try_into().expect("8"));
    Ok((rev, &payload[8..]))
}

#[inline]
pub fn encode_write_resp_into(revision: u64, durable_revision: u64, out: &mut BytesMut) {
    out.reserve(16);
    out.put_u64_le(revision);
    out.put_u64_le(durable_revision);
}

pub fn encode_write_resp(revision: u64, durable_revision: u64, out: &mut BytesMut) {
    out.clear();
    encode_write_resp_into(revision, durable_revision, out);
}

pub fn decode_write_resp(payload: &[u8]) -> Result<(u64, u64), ProtocolError> {
    if payload.len() != 16 {
        return Err(ProtocolError::MalformedPayload("write resp len != 16"));
    }
    let rev = u64::from_le_bytes(payload[0..8].try_into().expect("8"));
    let dur = u64::from_le_bytes(payload[8..16].try_into().expect("8"));
    Ok((rev, dur))
}

#[inline]
pub fn encode_entry_into(entry: &Entry, out: &mut BytesMut) {
    out.reserve(32 + entry.key.len() + entry.value.len());
    out.put_u64_le(entry.create_revision);
    out.put_u64_le(entry.mod_revision);
    out.put_u64_le(entry.version);
    out.put_u32_le(entry.key.len() as u32);
    out.put_u32_le(entry.value.len() as u32);
    out.put_slice(&entry.key);
    out.put_slice(&entry.value);
}

pub fn decode_entry_at(payload: &Bytes, pos: &mut usize) -> Result<Entry, ProtocolError> {
    if *pos + 32 > payload.len() {
        return Err(ProtocolError::MalformedPayload("entry header truncated"));
    }
    let p = *pos;
    let create_revision = u64::from_le_bytes(payload[p..p + 8].try_into().expect("8"));
    let mod_revision = u64::from_le_bytes(payload[p + 8..p + 16].try_into().expect("8"));
    let version = u64::from_le_bytes(payload[p + 16..p + 24].try_into().expect("8"));
    let klen = u32::from_le_bytes(payload[p + 24..p + 28].try_into().expect("4")) as usize;
    let vlen = u32::from_le_bytes(payload[p + 28..p + 32].try_into().expect("4")) as usize;
    let start = p + 32;
    let Some(end) = start.checked_add(klen).and_then(|n| n.checked_add(vlen)) else {
        return Err(ProtocolError::MalformedPayload("entry length overflow"));
    };
    if end > payload.len() {
        return Err(ProtocolError::MalformedPayload("entry body truncated"));
    }
    let key = payload.slice(start..start + klen);
    let value = payload.slice(start + klen..end);
    *pos = end;
    Ok(Entry {
        key,
        value,
        create_revision,
        mod_revision,
        version,
    })
}

pub fn encode_list_resp_into(entries: &[Entry], out: &mut BytesMut) {
    out.reserve(4 + entries.len() * 48);
    out.put_u32_le(entries.len() as u32);
    for e in entries {
        encode_entry_into(e, out);
    }
}

pub fn encode_list_resp(entries: &[Entry], out: &mut BytesMut) {
    out.clear();
    encode_list_resp_into(entries, out);
}

pub fn decode_list_resp(payload: &Bytes) -> Result<Vec<Entry>, ProtocolError> {
    if payload.len() < 4 {
        return Err(ProtocolError::MalformedPayload("list resp too short"));
    }
    let count = u32::from_le_bytes(payload[0..4].try_into().expect("4")) as usize;
    let mut pos = 4usize;
    let mut entries = Vec::with_capacity(count.min(65536));
    for _ in 0..count {
        entries.push(decode_entry_at(payload, &mut pos)?);
    }
    if pos != payload.len() {
        return Err(ProtocolError::MalformedPayload(
            "trailing bytes in list resp",
        ));
    }
    Ok(entries)
}

pub fn encode_watch_event_into(ev: &WatchEvent, out: &mut BytesMut) {
    let kind_byte = match ev.kind {
        WatchEventKind::Put => 1u8,
        WatchEventKind::Delete => 2u8,
    };
    let val_slice = ev.value.as_deref().unwrap_or(&[]);
    out.reserve(17 + ev.key.len() + val_slice.len());
    out.put_u8(kind_byte);
    out.put_u64_le(ev.revision);
    out.put_u32_le(ev.key.len() as u32);
    out.put_u32_le(val_slice.len() as u32);
    out.put_slice(&ev.key);
    out.put_slice(val_slice);
}

pub fn encode_watch_event(ev: &WatchEvent, out: &mut BytesMut) {
    out.clear();
    encode_watch_event_into(ev, out);
}

pub fn decode_watch_event(payload: &Bytes) -> Result<WatchEvent, ProtocolError> {
    if payload.len() < 17 {
        return Err(ProtocolError::MalformedPayload("watch event too short"));
    }
    let kind = match payload[0] {
        1 => WatchEventKind::Put,
        2 => WatchEventKind::Delete,
        _ => return Err(ProtocolError::MalformedPayload("invalid watch kind")),
    };
    let revision = u64::from_le_bytes(payload[1..9].try_into().expect("8"));
    let klen = u32::from_le_bytes(payload[9..13].try_into().expect("4")) as usize;
    let vlen = u32::from_le_bytes(payload[13..17].try_into().expect("4")) as usize;
    if 17usize.checked_add(klen).and_then(|n| n.checked_add(vlen)) != Some(payload.len()) {
        return Err(ProtocolError::MalformedPayload("watch event len mismatch"));
    }
    let key = payload.slice(17..17 + klen);
    let value = match kind {
        WatchEventKind::Put => Some(payload.slice(17 + klen..17 + klen + vlen)),
        WatchEventKind::Delete => None,
    };
    Ok(WatchEvent {
        kind,
        key,
        value,
        revision,
    })
}

pub fn encode_status_into(st: &StoreStatus, out: &mut BytesMut) {
    out.reserve(88);
    out.put_u64_le(st.revision);
    out.put_u64_le(st.durable_revision);
    out.put_u64_le(st.live_keys as u64);
    out.put_u64_le(st.shard_count as u64);
    out.put_u64_le(st.wal_bytes);
    out.put_u64_le(st.snapshot_revision);
    out.put_u64_le(st.recovery.snapshot_rev);
    out.put_u64_le(st.recovery.snapshot_entries as u64);
    out.put_u64_le(st.recovery.replayed_wal_entries as u64);
    out.put_u64_le(st.recovery.truncated_tail_bytes);
    out.put_u64_le(st.recovery.recovered_max_rev);
}

pub fn encode_status(st: &StoreStatus, out: &mut BytesMut) {
    out.clear();
    encode_status_into(st, out);
}

pub fn decode_status(payload: &[u8]) -> Result<StoreStatus, ProtocolError> {
    if payload.len() != 88 {
        return Err(ProtocolError::MalformedPayload(
            "status payload != 88 bytes",
        ));
    }
    let u = |i: usize| u64::from_le_bytes(payload[i * 8..(i + 1) * 8].try_into().expect("8"));
    Ok(StoreStatus {
        revision: u(0),
        durable_revision: u(1),
        live_keys: u(2) as usize,
        shard_count: u(3) as usize,
        wal_bytes: u(4),
        snapshot_revision: u(5),
        recovery: RecoveryStats {
            snapshot_rev: u(6),
            snapshot_entries: u(7) as usize,
            replayed_wal_entries: u(8) as usize,
            truncated_tail_bytes: u(9),
            recovered_max_rev: u(10),
        },
    })
}

pub fn encode_snapshot_stats_into(st: &SnapshotStats, out: &mut BytesMut) {
    out.reserve(32);
    out.put_u64_le(st.snapshot_rev);
    out.put_u64_le(st.entry_count as u64);
    out.put_u64_le(st.snapshot_bytes);
    out.put_u64_le(st.wal_bytes_after);
}

pub fn encode_snapshot_stats(st: &SnapshotStats, out: &mut BytesMut) {
    out.clear();
    encode_snapshot_stats_into(st, out);
}

pub fn decode_snapshot_stats(payload: &[u8]) -> Result<SnapshotStats, ProtocolError> {
    if payload.len() != 32 {
        return Err(ProtocolError::MalformedPayload(
            "snapshot stats != 32 bytes",
        ));
    }
    let u = |i: usize| u64::from_le_bytes(payload[i * 8..(i + 1) * 8].try_into().expect("8"));
    Ok(SnapshotStats {
        snapshot_rev: u(0),
        entry_count: u(1) as usize,
        snapshot_bytes: u(2),
        wal_bytes_after: u(3),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackSaveReq {
    pub name: String,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackNameReq {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackApplyReq {
    pub name: String,
    pub opts: RollbackApplyOptions,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackDeleteResp {
    pub deleted: bool,
}
