use bytes::Bytes;
use crc32fast::Hasher;
use std::io::{self, Read};
use thiserror::Error;

pub const WAL_MAGIC: &[u8; 4] = b"TKWL";
pub const WAL_VERSION: u32 = 1;
pub const WAL_HEADER_LEN: usize = 12;

pub const SNAPSHOT_MAGIC: &[u8; 4] = b"TKSN";
pub const SNAPSHOT_VERSION: u32 = 1;
pub const SNAPSHOT_HEADER_LEN: usize = 28;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WalOp {
    Put = 1,
    Delete = 2,
}

impl WalOp {
    fn from_u8(v: u8) -> Result<Self, FormatError> {
        match v {
            1 => Ok(Self::Put),
            2 => Ok(Self::Delete),
            other => Err(FormatError::InvalidOp(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
    pub op: WalOp,
    pub revision: u64,
    pub key: Bytes,
    pub value: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub key: Bytes,
    pub value: Bytes,
    pub create_revision: u64,
    pub mod_revision: u64,
    pub version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotData {
    pub snapshot_rev: u64,
    pub entries: Vec<SnapshotEntry>,
}

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid file magic")]
    InvalidMagic,
    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u32),
    #[error("invalid wal operation byte: {0}")]
    InvalidOp(u8),
    #[error("CRC32 mismatch: expected {expected:#010x}, got {actual:#010x}")]
    CrcMismatch { expected: u32, actual: u32 },
    #[error(
        "mid-file WAL corruption at offset {offset}: expected CRC {expected:#010x}, got {actual:#010x}"
    )]
    MidFileCorruption {
        offset: u64,
        expected: u32,
        actual: u32,
    },
    #[error("truncated frame or payload")]
    Truncated,
    #[error("record exceeds maximum supported size")]
    RecordTooLarge,
}

pub fn encode_wal_header() -> [u8; WAL_HEADER_LEN] {
    let mut header = [0u8; WAL_HEADER_LEN];
    header[0..4].copy_from_slice(WAL_MAGIC);
    header[4..8].copy_from_slice(&WAL_VERSION.to_le_bytes());
    header[8..12].copy_from_slice(&0u32.to_le_bytes());
    header
}

pub fn verify_wal_header(bytes: &[u8]) -> Result<(), FormatError> {
    if bytes.len() < WAL_HEADER_LEN {
        return Err(FormatError::Truncated);
    }
    if &bytes[0..4] != WAL_MAGIC {
        return Err(FormatError::InvalidMagic);
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().expect("slice len 4"));
    if version != WAL_VERSION {
        return Err(FormatError::UnsupportedVersion(version));
    }
    Ok(())
}

/// Appends a single CRC32-framed WAL record into `out`.
pub fn encode_wal_frame(record: &WalRecord, out: &mut Vec<u8>) -> Result<(), FormatError> {
    let key_len = u32::try_from(record.key.len()).map_err(|_| FormatError::RecordTooLarge)?;
    let val_len = u32::try_from(record.value.len()).map_err(|_| FormatError::RecordTooLarge)?;
    // op(1) + revision(8) + key_len(4) + val_len(4) + key + value
    let payload_len_usize = 1usize
        .checked_add(8)
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(record.key.len()))
        .and_then(|n| n.checked_add(record.value.len()))
        .ok_or(FormatError::RecordTooLarge)?;
    let payload_len = u32::try_from(payload_len_usize).map_err(|_| FormatError::RecordTooLarge)?;

    out.reserve(8 + payload_len_usize);
    let frame_start = out.len();
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder

    let payload_start = out.len();
    out.push(record.op as u8);
    out.extend_from_slice(&record.revision.to_le_bytes());
    out.extend_from_slice(&key_len.to_le_bytes());
    out.extend_from_slice(&val_len.to_le_bytes());
    out.extend_from_slice(&record.key);
    out.extend_from_slice(&record.value);

    let mut hasher = Hasher::new();
    hasher.update(&out[payload_start..]);
    let crc = hasher.finalize();
    out[frame_start + 4..frame_start + 8].copy_from_slice(&crc.to_le_bytes());
    Ok(())
}

fn is_valid_frame_at(data: &[u8], offset: usize) -> bool {
    if offset + 8 > data.len() {
        return false;
    }
    let payload_len =
        u32::from_le_bytes(data[offset..offset + 4].try_into().expect("slice len 4")) as usize;
    let expected_crc = u32::from_le_bytes(
        data[offset + 4..offset + 8]
            .try_into()
            .expect("slice len 4"),
    );
    let Some(frame_end) = offset
        .checked_add(8)
        .and_then(|n| n.checked_add(payload_len))
    else {
        return false;
    };
    if frame_end > data.len() || payload_len < 17 {
        return false;
    }
    let payload = &data[offset + 8..frame_end];
    let mut hasher = Hasher::new();
    hasher.update(payload);
    if hasher.finalize() != expected_crc {
        return false;
    }
    if WalOp::from_u8(payload[0]).is_err() {
        return false;
    }
    let key_len = u32::from_le_bytes(payload[9..13].try_into().expect("slice len 4")) as usize;
    let val_len = u32::from_le_bytes(payload[13..17].try_into().expect("slice len 4")) as usize;
    17usize
        .checked_add(key_len)
        .and_then(|n| n.checked_add(val_len))
        == Some(payload_len)
}

/// Decodes all valid sequential WAL frames from `data` (which must start at offset 0 of wal.log).
/// Returns `(records, valid_offset, truncated_bytes)`.
///
/// Distinguishes torn tail frames at EOF (safe to truncate) from mid-file CRC corruption
/// (where valid frames follow the corrupted frame, which returns `FormatError::MidFileCorruption`).
pub fn decode_wal_frames(data: &[u8]) -> Result<(Vec<WalRecord>, u64, u64), FormatError> {
    if data.is_empty() {
        return Ok((Vec::new(), 0, 0));
    }
    if data.len() < WAL_HEADER_LEN {
        return Ok((Vec::new(), 0, data.len() as u64));
    }
    verify_wal_header(&data[..WAL_HEADER_LEN])?;

    let mut records = Vec::new();
    let mut offset = WAL_HEADER_LEN;

    while offset < data.len() {
        let remaining = data.len() - offset;
        if remaining < 8 {
            // Torn frame header at tail
            return Ok((records, offset as u64, remaining as u64));
        }

        let payload_len =
            u32::from_le_bytes(data[offset..offset + 4].try_into().expect("slice len 4")) as usize;
        let expected_crc = u32::from_le_bytes(
            data[offset + 4..offset + 8]
                .try_into()
                .expect("slice len 4"),
        );

        // Clean logical end inside a fallocate()-preallocated zero-filled WAL segment.
        if payload_len == 0 && expected_crc == 0 {
            return Ok((records, offset as u64, 0));
        }

        let Some(frame_end) = offset
            .checked_add(8)
            .and_then(|n| n.checked_add(payload_len))
        else {
            return Ok((records, offset as u64, remaining as u64));
        };

        if frame_end > data.len() || payload_len < 17 {
            // Torn payload at tail
            return Ok((records, offset as u64, remaining as u64));
        }

        let payload = &data[offset + 8..frame_end];
        let mut hasher = Hasher::new();
        hasher.update(payload);
        let actual_crc = hasher.finalize();
        if actual_crc != expected_crc {
            // If a valid CRC-verified frame follows immediately at frame_end, this is
            // unambiguous mid-file corruption rather than an incomplete torn tail at EOF.
            if frame_end < data.len() && is_valid_frame_at(data, frame_end) {
                return Err(FormatError::MidFileCorruption {
                    offset: offset as u64,
                    expected: expected_crc,
                    actual: actual_crc,
                });
            }
            // Otherwise treat as a torn tail frame at EOF.
            return Ok((records, offset as u64, remaining as u64));
        }

        let Ok(op) = WalOp::from_u8(payload[0]) else {
            return Ok((records, offset as u64, remaining as u64));
        };
        let revision = u64::from_le_bytes(payload[1..9].try_into().expect("slice len 8"));
        let key_len = u32::from_le_bytes(payload[9..13].try_into().expect("slice len 4")) as usize;
        let val_len = u32::from_le_bytes(payload[13..17].try_into().expect("slice len 4")) as usize;

        if 17usize
            .checked_add(key_len)
            .and_then(|n| n.checked_add(val_len))
            != Some(payload_len)
        {
            return Ok((records, offset as u64, remaining as u64));
        }

        let key_start = 17;
        let val_start = key_start + key_len;
        let key = Bytes::copy_from_slice(&payload[key_start..val_start]);
        let value = Bytes::copy_from_slice(&payload[val_start..val_start + val_len]);

        records.push(WalRecord {
            op,
            revision,
            key,
            value,
        });
        offset = frame_end;
    }

    Ok((records, offset as u64, 0))
}

pub fn encode_snapshot(
    snapshot_rev: u64,
    entries: &[SnapshotEntry],
) -> Result<Vec<u8>, FormatError> {
    let mut payload = Vec::new();
    for e in entries {
        let key_len = u32::try_from(e.key.len()).map_err(|_| FormatError::RecordTooLarge)?;
        let val_len = u32::try_from(e.value.len()).map_err(|_| FormatError::RecordTooLarge)?;
        payload.extend_from_slice(&e.create_revision.to_le_bytes());
        payload.extend_from_slice(&e.mod_revision.to_le_bytes());
        payload.extend_from_slice(&e.version.to_le_bytes());
        payload.extend_from_slice(&key_len.to_le_bytes());
        payload.extend_from_slice(&val_len.to_le_bytes());
        payload.extend_from_slice(&e.key);
        payload.extend_from_slice(&e.value);
    }

    let mut hasher = Hasher::new();
    hasher.update(&payload);
    let crc = hasher.finalize();

    let mut out = Vec::with_capacity(SNAPSHOT_HEADER_LEN + payload.len());
    out.extend_from_slice(SNAPSHOT_MAGIC);
    out.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    out.extend_from_slice(&snapshot_rev.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn decode_snapshot<R: Read>(mut reader: R) -> Result<SnapshotData, FormatError> {
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf)?;
    if buf.len() < SNAPSHOT_HEADER_LEN {
        return Err(FormatError::Truncated);
    }
    if &buf[0..4] != SNAPSHOT_MAGIC {
        return Err(FormatError::InvalidMagic);
    }
    let version = u32::from_le_bytes(buf[4..8].try_into().expect("slice len 4"));
    if version != SNAPSHOT_VERSION {
        return Err(FormatError::UnsupportedVersion(version));
    }
    let snapshot_rev = u64::from_le_bytes(buf[8..16].try_into().expect("slice len 8"));
    let entry_count = u64::from_le_bytes(buf[16..24].try_into().expect("slice len 8")) as usize;
    let expected_crc = u32::from_le_bytes(buf[24..28].try_into().expect("slice len 4"));

    let payload = &buf[SNAPSHOT_HEADER_LEN..];
    let mut hasher = Hasher::new();
    hasher.update(payload);
    let actual_crc = hasher.finalize();
    if actual_crc != expected_crc {
        return Err(FormatError::CrcMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut pos = 0usize;
    for _ in 0..entry_count {
        if pos + 32 > payload.len() {
            return Err(FormatError::Truncated);
        }
        let create_revision = u64::from_le_bytes(payload[pos..pos + 8].try_into().expect("8"));
        let mod_revision = u64::from_le_bytes(payload[pos + 8..pos + 16].try_into().expect("8"));
        let version = u64::from_le_bytes(payload[pos + 16..pos + 24].try_into().expect("8"));
        let key_len =
            u32::from_le_bytes(payload[pos + 24..pos + 28].try_into().expect("4")) as usize;
        let val_len =
            u32::from_le_bytes(payload[pos + 28..pos + 32].try_into().expect("4")) as usize;
        pos += 32;

        let Some(end) = pos
            .checked_add(key_len)
            .and_then(|n| n.checked_add(val_len))
        else {
            return Err(FormatError::Truncated);
        };
        if end > payload.len() {
            return Err(FormatError::Truncated);
        }
        let key = Bytes::copy_from_slice(&payload[pos..pos + key_len]);
        let value = Bytes::copy_from_slice(&payload[pos + key_len..end]);
        pos = end;

        entries.push(SnapshotEntry {
            key,
            value,
            create_revision,
            mod_revision,
            version,
        });
    }

    Ok(SnapshotData {
        snapshot_rev,
        entries,
    })
}
