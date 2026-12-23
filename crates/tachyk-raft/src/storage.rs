use crate::model::{
    LogEntry, NodeId, PeerConfig, RaftError, decode_entry, encode_entry, take_slice, take_u32,
    take_u64,
};
use bytes::BytesMut;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use tachyk_wal::backend::{DEFAULT_PREALLOC_CHUNK_BYTES, WalIoBackend, prezero_extend};

const HARD_STATE_FILE: &str = "raft_hard_state.bin";
const META_FILE: &str = "raft_meta.bin";
const LOG_FILE: &str = "raft_log.wal";
const PEERS_FILE: &str = "raft_peers.bin";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HardState {
    pub current_term: u64,
    pub voted_for: Option<NodeId>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SnapshotMeta {
    pub last_included_index: u64,
    pub last_included_term: u64,
}

/// Durable Raft storage for hard-state, snapshot metadata, and CRC32-framed Raft log.
pub struct RaftStorage {
    dir: PathBuf,
    log_file: File,
    io_backend: WalIoBackend,
    write_offset: u64,
    allocated_len: u64,
    prealloc_chunk_bytes: u64,
    pub hard_state: HardState,
    pub snapshot_meta: SnapshotMeta,
    pub entries: Vec<LogEntry>,
    pub persisted_peers: Option<Vec<PeerConfig>>,
}

impl RaftStorage {
    pub fn open(dir: &Path) -> Result<Self, RaftError> {
        fs::create_dir_all(dir)?;
        let hard_state = load_hard_state(&dir.join(HARD_STATE_FILE))?;
        let snapshot_meta = load_snapshot_meta(&dir.join(META_FILE))?;
        let persisted_peers = load_peers(&dir.join(PEERS_FILE))?;

        let log_path = dir.join(LOG_FILE);
        let mut log_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&log_path)?;

        let mut raw = Vec::new();
        log_file.read_to_end(&mut raw)?;

        let mut entries = Vec::new();
        let mut pos = 0usize;
        while pos + 8 <= raw.len() {
            let len = u32::from_le_bytes(raw[pos..pos + 4].try_into().expect("4")) as usize;
            let expected_crc = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().expect("4"));
            if len == 0 || pos + 8 + len > raw.len() {
                // Clean pre-zeroed tail or torn tail on crash.
                break;
            }
            let payload = &raw[pos + 8..pos + 8 + len];
            if crc32fast::hash(payload) != expected_crc {
                // Torn/corrupted tail -> truncate cleanly.
                break;
            }
            let mut p = 0usize;
            if let Ok(entry) = decode_entry(payload, &mut p) {
                if entry.index > snapshot_meta.last_included_index {
                    entries.push(entry);
                }
                pos += 8 + len;
            } else {
                break;
            }
        }

        let write_offset = pos as u64;
        let prealloc_chunk_bytes = DEFAULT_PREALLOC_CHUNK_BYTES;
        if pos < raw.len() {
            log_file.set_len(write_offset)?;
            log_file.sync_data()?;
        }
        let mut allocated_len = write_offset;
        if prealloc_chunk_bytes > 0
            && prezero_extend(&log_file, allocated_len, prealloc_chunk_bytes).is_ok()
        {
            allocated_len += prealloc_chunk_bytes;
        }

        let io_backend = WalIoBackend::probe(true, false);

        Ok(Self {
            dir: dir.to_path_buf(),
            log_file,
            io_backend,
            write_offset,
            allocated_len,
            prealloc_chunk_bytes,
            hard_state,
            snapshot_meta,
            entries,
            persisted_peers,
        })
    }

    pub fn last_index(&self) -> u64 {
        self.entries
            .last()
            .map_or(self.snapshot_meta.last_included_index, |e| e.index)
    }

    pub fn last_term(&self) -> u64 {
        self.entries
            .last()
            .map_or(self.snapshot_meta.last_included_term, |e| e.term)
    }

    pub fn term_at(&self, index: u64) -> Option<u64> {
        if index == 0 {
            return Some(0);
        }
        if index == self.snapshot_meta.last_included_index {
            return Some(self.snapshot_meta.last_included_term);
        }
        if index < self.snapshot_meta.last_included_index {
            return None;
        }
        let offset = (index - self.snapshot_meta.last_included_index - 1) as usize;
        self.entries.get(offset).map(|e| e.term)
    }

    pub fn entry_at(&self, index: u64) -> Option<&LogEntry> {
        if index <= self.snapshot_meta.last_included_index {
            return None;
        }
        let offset = (index - self.snapshot_meta.last_included_index - 1) as usize;
        self.entries.get(offset)
    }

    pub fn entries_from(&self, start_index: u64, limit: usize) -> Vec<LogEntry> {
        if start_index <= self.snapshot_meta.last_included_index {
            return Vec::new();
        }
        let offset = (start_index - self.snapshot_meta.last_included_index - 1) as usize;
        if offset >= self.entries.len() {
            return Vec::new();
        }
        let end = (offset + limit).min(self.entries.len());
        self.entries[offset..end].to_vec()
    }

    pub fn persist_hard_state(&mut self, hs: HardState) -> Result<(), RaftError> {
        if self.hard_state == hs {
            return Ok(());
        }
        let mut buf = [0u8; 20];
        buf[0..8].copy_from_slice(&hs.current_term.to_le_bytes());
        buf[8..16].copy_from_slice(&hs.voted_for.unwrap_or(0).to_le_bytes());
        let crc = crc32fast::hash(&buf[0..16]);
        buf[16..20].copy_from_slice(&crc.to_le_bytes());
        atomic_write(&self.dir, HARD_STATE_FILE, &buf)?;
        self.hard_state = hs;
        Ok(())
    }

    pub fn append_entries(
        &mut self,
        new_entries: &[LogEntry],
        sync: bool,
    ) -> Result<(), RaftError> {
        if new_entries.is_empty() {
            return Ok(());
        }
        let mut frame_buf = BytesMut::with_capacity(new_entries.len() * 64);
        let mut payload_buf = BytesMut::with_capacity(128);
        for e in new_entries {
            payload_buf.clear();
            encode_entry(e, &mut payload_buf);
            let crc = crc32fast::hash(&payload_buf);
            frame_buf.extend_from_slice(&(payload_buf.len() as u32).to_le_bytes());
            frame_buf.extend_from_slice(&crc.to_le_bytes());
            frame_buf.extend_from_slice(&payload_buf);
            self.entries.push(e.clone());
        }
        let needed = self.write_offset + frame_buf.len() as u64;
        if self.prealloc_chunk_bytes > 0 && needed > self.allocated_len {
            let extend = self.prealloc_chunk_bytes.max(frame_buf.len() as u64);
            if prezero_extend(&self.log_file, self.allocated_len, extend).is_ok() {
                self.allocated_len += extend;
            }
        }
        self.io_backend
            .write_and_sync(&self.log_file, self.write_offset, &frame_buf, sync)?;
        self.write_offset = needed;
        Ok(())
    }

    pub fn truncate_from(&mut self, from_index: u64) -> Result<(), RaftError> {
        if from_index <= self.snapshot_meta.last_included_index {
            self.entries.clear();
        } else {
            let keep = (from_index - self.snapshot_meta.last_included_index - 1) as usize;
            if keep < self.entries.len() {
                self.entries.truncate(keep);
            } else {
                return Ok(());
            }
        }
        self.rewrite_log_file()
    }

    pub fn compact_up_to(&mut self, snap_index: u64, snap_term: u64) -> Result<(), RaftError> {
        if snap_index <= self.snapshot_meta.last_included_index {
            return Ok(());
        }
        self.entries.retain(|e| e.index > snap_index);
        let meta = SnapshotMeta {
            last_included_index: snap_index,
            last_included_term: snap_term,
        };
        let mut buf = [0u8; 20];
        buf[0..8].copy_from_slice(&meta.last_included_index.to_le_bytes());
        buf[8..16].copy_from_slice(&meta.last_included_term.to_le_bytes());
        let crc = crc32fast::hash(&buf[0..16]);
        buf[16..20].copy_from_slice(&crc.to_le_bytes());
        atomic_write(&self.dir, META_FILE, &buf)?;
        self.snapshot_meta = meta;
        self.rewrite_log_file()
    }

    pub fn save_peers(&mut self, peers: &[PeerConfig]) -> Result<(), RaftError> {
        let mut buf = BytesMut::with_capacity(8 + peers.len() * 32);
        buf.extend_from_slice(&(peers.len() as u32).to_le_bytes());
        for p in peers {
            buf.extend_from_slice(&p.id.to_le_bytes());
            let s = p.raft_addr.to_string();
            buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        }
        let crc = crc32fast::hash(&buf);
        buf.extend_from_slice(&crc.to_le_bytes());
        atomic_write(&self.dir, PEERS_FILE, &buf)?;
        self.persisted_peers = Some(peers.to_vec());
        Ok(())
    }

    fn rewrite_log_file(&mut self) -> Result<(), RaftError> {
        let mut buf = BytesMut::with_capacity(self.entries.len() * 64);
        let mut payload_buf = BytesMut::with_capacity(128);
        for e in &self.entries {
            payload_buf.clear();
            encode_entry(e, &mut payload_buf);
            let crc = crc32fast::hash(&payload_buf);
            buf.extend_from_slice(&(payload_buf.len() as u32).to_le_bytes());
            buf.extend_from_slice(&crc.to_le_bytes());
            buf.extend_from_slice(&payload_buf);
        }
        self.log_file.set_len(0)?;
        self.io_backend
            .write_and_sync(&self.log_file, 0, &buf, true)?;
        self.write_offset = buf.len() as u64;
        self.allocated_len = self.write_offset;
        if self.prealloc_chunk_bytes > 0
            && prezero_extend(
                &self.log_file,
                self.allocated_len,
                self.prealloc_chunk_bytes,
            )
            .is_ok()
        {
            self.allocated_len += self.prealloc_chunk_bytes;
        }
        Ok(())
    }
}

fn load_hard_state(path: &Path) -> Result<HardState, RaftError> {
    if !path.exists() {
        return Ok(HardState::default());
    }
    let data = fs::read(path)?;
    if data.len() != 20 {
        return Ok(HardState::default());
    }
    let expected = u32::from_le_bytes(data[16..20].try_into().expect("4"));
    if crc32fast::hash(&data[0..16]) != expected {
        return Err(RaftError::Malformed("corrupted raft_hard_state.bin"));
    }
    let term = u64::from_le_bytes(data[0..8].try_into().expect("8"));
    let voted = u64::from_le_bytes(data[8..16].try_into().expect("8"));
    Ok(HardState {
        current_term: term,
        voted_for: if voted == 0 { None } else { Some(voted) },
    })
}

fn load_snapshot_meta(path: &Path) -> Result<SnapshotMeta, RaftError> {
    if !path.exists() {
        return Ok(SnapshotMeta::default());
    }
    let data = fs::read(path)?;
    if data.len() != 20 {
        return Ok(SnapshotMeta::default());
    }
    let expected = u32::from_le_bytes(data[16..20].try_into().expect("4"));
    if crc32fast::hash(&data[0..16]) != expected {
        return Err(RaftError::Malformed("corrupted raft_meta.bin"));
    }
    Ok(SnapshotMeta {
        last_included_index: u64::from_le_bytes(data[0..8].try_into().expect("8")),
        last_included_term: u64::from_le_bytes(data[8..16].try_into().expect("8")),
    })
}

fn atomic_write(dir: &Path, filename: &str, bytes: &[u8]) -> Result<(), RaftError> {
    let tmp = dir.join(format!("{filename}.tmp"));
    let final_path = dir.join(filename);
    {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &final_path)?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn load_peers(path: &Path) -> Result<Option<Vec<PeerConfig>>, RaftError> {
    if !path.exists() {
        return Ok(None);
    }
    let data = fs::read(path)?;
    if data.len() < 8 {
        return Ok(None);
    }
    let body_len = data.len() - 4;
    let expected = u32::from_le_bytes(data[body_len..].try_into().expect("4"));
    if crc32fast::hash(&data[..body_len]) != expected {
        return Err(RaftError::Malformed("corrupted raft_peers.bin"));
    }
    let mut pos = 0usize;
    let count = take_u32(&data[..body_len], &mut pos)? as usize;
    let mut peers = Vec::with_capacity(count);
    for _ in 0..count {
        let id = take_u64(&data[..body_len], &mut pos)?;
        let len = take_u32(&data[..body_len], &mut pos)? as usize;
        let s = std::str::from_utf8(take_slice(&data[..body_len], &mut pos, len)?)
            .map_err(|_| RaftError::Malformed("invalid persisted peer addr"))?;
        let raft_addr = s
            .parse()
            .map_err(|_| RaftError::Malformed("invalid persisted peer socket addr"))?;
        peers.push(PeerConfig { id, raft_addr });
    }
    Ok(Some(peers))
}
