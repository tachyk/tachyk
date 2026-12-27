use crate::kms::{KEY_LEN, KmsError, KmsProvider, WrappedDek, generate_random_bytes};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};

const TAG_LEN: usize = 16;
use bytes::Bytes;
use crc32fast::Hasher;
use std::io::{self, Read};
use thiserror::Error;

pub const WAL_MAGIC: &[u8; 4] = b"TKWL";
pub const WAL_VERSION: u32 = 1;
pub const WAL_VERSION_ENCRYPTED: u32 = 2;
pub const WAL_FLAG_ENCRYPTED: u32 = 1;
pub const WAL_HEADER_LEN: usize = 12;
pub const SEGMENT_ID_LEN: usize = 16;

pub const SNAPSHOT_MAGIC: &[u8; 4] = b"TKSN";
pub const SNAPSHOT_VERSION: u32 = 1;
pub const SNAPSHOT_VERSION_ENCRYPTED: u32 = 2;
pub const SNAPSHOT_HEADER_LEN: usize = 28;
const SNAPSHOT_ENTRY_HEADER_LEN: usize = 32;

const WAL_FRAME_AAD_DOMAIN: &[u8] = b"tachyk-wal-frame-v2";
const SNAPSHOT_AAD_DOMAIN: &[u8] = b"tachyk-snap-v2";

/// Encrypted WAL frame header: ciphertext_len(4) + frame_seq(8) + nonce(12).
const ENC_FRAME_HEADER_LEN: usize = 4 + 8 + NONCE_LEN;
/// Minimum plaintext WAL record payload: op(1) + revision(8) + key_len(4) + val_len(4).
const MIN_WAL_PAYLOAD_LEN: usize = 17;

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
    #[error("encrypted WAL or snapshot requires a configured KMS provider")]
    EncryptionKeyRequired,
    #[error("KMS error: {0}")]
    Kms(#[from] KmsError),
    #[error("AEAD authentication failed at offset {offset}")]
    AuthenticationFailed { offset: u64 },
    #[error("corrupted encrypted header")]
    HeaderCorrupted,
}

/// Active per-segment AES-256-GCM encryption context for a WAL file.
pub struct WalSegmentCrypto {
    segment_id: [u8; SEGMENT_ID_LEN],
    nonce_prefix: [u8; 4],
    wrapped_dek: WrappedDek,
    aead_key: LessSafeKey,
    next_frame_seq: u64,
}

impl WalSegmentCrypto {
    /// Generates a fresh random segment ID and 256-bit DEK wrapped by `kms`.
    pub fn new_segment(kms: &dyn KmsProvider) -> Result<Self, FormatError> {
        let segment_id = generate_random_bytes::<SEGMENT_ID_LEN>()?;
        let nonce_prefix = generate_random_bytes::<4>()?;
        let dek_bytes = generate_random_bytes::<KEY_LEN>()?;
        let dek = crate::kms::ZeroizingKey::new(dek_bytes);
        let wrapped_dek = kms.wrap_dek(dek.as_bytes())?;
        let unbound = UnboundKey::new(&AES_256_GCM, dek.as_bytes())
            .map_err(|_| KmsError::CryptoFailure("invalid DEK"))?;
        Ok(Self {
            segment_id,
            nonce_prefix,
            wrapped_dek,
            aead_key: LessSafeKey::new(unbound),
            next_frame_seq: 0,
        })
    }

    fn from_header(
        segment_id: [u8; SEGMENT_ID_LEN],
        wrapped_dek: WrappedDek,
        kms: &dyn KmsProvider,
        next_frame_seq: u64,
    ) -> Result<Self, FormatError> {
        let dek = kms.unwrap_dek(&wrapped_dek)?;
        let unbound = UnboundKey::new(&AES_256_GCM, dek.as_bytes())
            .map_err(|_| KmsError::CryptoFailure("invalid unwrapped DEK"))?;
        let nonce_prefix = generate_random_bytes::<4>()?;
        Ok(Self {
            segment_id,
            nonce_prefix,
            wrapped_dek,
            aead_key: LessSafeKey::new(unbound),
            next_frame_seq,
        })
    }

    pub fn encode_header(&self) -> Result<Vec<u8>, FormatError> {
        encode_encrypted_wal_header(&self.segment_id, &self.wrapped_dek)
    }

    pub fn key_id(&self) -> &str {
        &self.wrapped_dek.key_id
    }

    fn next_nonce(&self, frame_seq: u64) -> [u8; NONCE_LEN] {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[0..4].copy_from_slice(&self.nonce_prefix);
        nonce[4..12].copy_from_slice(&frame_seq.to_le_bytes());
        nonce
    }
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

/// Encodes a v2 encrypted WAL segment header containing `segment_id` and `wrapped_dek`.
pub fn encode_encrypted_wal_header(
    segment_id: &[u8; SEGMENT_ID_LEN],
    wrapped_dek: &WrappedDek,
) -> Result<Vec<u8>, FormatError> {
    let key_id_bytes = wrapped_dek.key_id.as_bytes();
    let key_id_len = u16::try_from(key_id_bytes.len()).map_err(|_| FormatError::RecordTooLarge)?;
    let dek_len =
        u16::try_from(wrapped_dek.ciphertext.len()).map_err(|_| FormatError::RecordTooLarge)?;

    let total_len =
        WAL_HEADER_LEN + SEGMENT_ID_LEN + 4 + key_id_bytes.len() + wrapped_dek.ciphertext.len() + 4;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(WAL_MAGIC);
    out.extend_from_slice(&WAL_VERSION_ENCRYPTED.to_le_bytes());
    out.extend_from_slice(&WAL_FLAG_ENCRYPTED.to_le_bytes());
    out.extend_from_slice(segment_id);
    out.extend_from_slice(&key_id_len.to_le_bytes());
    out.extend_from_slice(&dek_len.to_le_bytes());
    out.extend_from_slice(key_id_bytes);
    out.extend_from_slice(&wrapped_dek.ciphertext);

    let mut hasher = Hasher::new();
    hasher.update(&out);
    let header_crc = hasher.finalize();
    out.extend_from_slice(&header_crc.to_le_bytes());
    Ok(out)
}

fn parse_encrypted_wal_header(
    bytes: &[u8],
) -> Result<(usize, [u8; SEGMENT_ID_LEN], WrappedDek), FormatError> {
    // Fixed portion: 12 (magic+ver+flags) + 16 (segment_id) + 4 (key_id_len+dek_len) + 4 (crc)
    let min_len = WAL_HEADER_LEN + SEGMENT_ID_LEN + 4 + 4;
    if bytes.len() < min_len {
        return Err(FormatError::Truncated);
    }
    let flags = u32::from_le_bytes(bytes[8..12].try_into().expect("slice len 4"));
    if flags & WAL_FLAG_ENCRYPTED == 0 {
        return Err(FormatError::HeaderCorrupted);
    }
    let segment_id: [u8; SEGMENT_ID_LEN] = bytes[12..28].try_into().expect("slice len 16");
    let key_id_len = u16::from_le_bytes(bytes[28..30].try_into().expect("slice len 2")) as usize;
    let dek_len = u16::from_le_bytes(bytes[30..32].try_into().expect("slice len 2")) as usize;

    let body_end = 32usize
        .checked_add(key_id_len)
        .and_then(|n| n.checked_add(dek_len))
        .ok_or(FormatError::HeaderCorrupted)?;
    let header_end = body_end
        .checked_add(4)
        .ok_or(FormatError::HeaderCorrupted)?;
    if bytes.len() < header_end {
        return Err(FormatError::Truncated);
    }

    let expected_crc =
        u32::from_le_bytes(bytes[body_end..header_end].try_into().expect("slice len 4"));
    let mut hasher = Hasher::new();
    hasher.update(&bytes[..body_end]);
    let actual_crc = hasher.finalize();
    if actual_crc != expected_crc {
        return Err(FormatError::CrcMismatch {
            expected: expected_crc,
            actual: actual_crc,
        });
    }

    let key_id = std::str::from_utf8(&bytes[32..32 + key_id_len])
        .map_err(|_| FormatError::HeaderCorrupted)?
        .to_string();
    let ciphertext = bytes[32 + key_id_len..body_end].to_vec();

    Ok((header_end, segment_id, WrappedDek { key_id, ciphertext }))
}

fn build_wal_frame_aad(
    segment_id: &[u8; SEGMENT_ID_LEN],
    frame_seq: u64,
    ciphertext_len: u32,
) -> [u8; 47] {
    let mut aad = [0u8; 47];
    aad[0..19].copy_from_slice(WAL_FRAME_AAD_DOMAIN);
    aad[19..35].copy_from_slice(segment_id);
    aad[35..43].copy_from_slice(&frame_seq.to_le_bytes());
    aad[43..47].copy_from_slice(&ciphertext_len.to_le_bytes());
    aad
}

fn encode_wal_payload(record: &WalRecord, out: &mut Vec<u8>) -> Result<(), FormatError> {
    let key_len = u32::try_from(record.key.len()).map_err(|_| FormatError::RecordTooLarge)?;
    let val_len = u32::try_from(record.value.len()).map_err(|_| FormatError::RecordTooLarge)?;
    out.push(record.op as u8);
    out.extend_from_slice(&record.revision.to_le_bytes());
    out.extend_from_slice(&key_len.to_le_bytes());
    out.extend_from_slice(&val_len.to_le_bytes());
    out.extend_from_slice(&record.key);
    out.extend_from_slice(&record.value);
    Ok(())
}

fn decode_wal_payload(payload: &[u8]) -> Result<WalRecord, FormatError> {
    if payload.len() < MIN_WAL_PAYLOAD_LEN {
        return Err(FormatError::Truncated);
    }
    let op = WalOp::from_u8(payload[0])?;
    let revision = u64::from_le_bytes(payload[1..9].try_into().expect("slice len 8"));
    let key_len = u32::from_le_bytes(payload[9..13].try_into().expect("slice len 4")) as usize;
    let val_len = u32::from_le_bytes(payload[13..17].try_into().expect("slice len 4")) as usize;

    if MIN_WAL_PAYLOAD_LEN
        .checked_add(key_len)
        .and_then(|n| n.checked_add(val_len))
        != Some(payload.len())
    {
        return Err(FormatError::Truncated);
    }

    let key_start = 17;
    let val_start = key_start + key_len;
    let key = Bytes::copy_from_slice(&payload[key_start..val_start]);
    let value = Bytes::copy_from_slice(&payload[val_start..val_start + val_len]);
    Ok(WalRecord {
        op,
        revision,
        key,
        value,
    })
}

/// Appends a single CRC32-framed plaintext WAL record into `out`.
pub fn encode_wal_frame(record: &WalRecord, out: &mut Vec<u8>) -> Result<(), FormatError> {
    let payload_len_usize = MIN_WAL_PAYLOAD_LEN
        .checked_add(record.key.len())
        .and_then(|n| n.checked_add(record.value.len()))
        .ok_or(FormatError::RecordTooLarge)?;
    let payload_len = u32::try_from(payload_len_usize).map_err(|_| FormatError::RecordTooLarge)?;

    out.reserve(8 + payload_len_usize);
    let frame_start = out.len();
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder

    let payload_start = out.len();
    encode_wal_payload(record, out)?;

    let mut hasher = Hasher::new();
    hasher.update(&out[payload_start..]);
    let crc = hasher.finalize();
    out[frame_start + 4..frame_start + 8].copy_from_slice(&crc.to_le_bytes());
    Ok(())
}

/// Appends a single AES-256-GCM authenticated encrypted WAL frame into `out`.
pub fn encode_encrypted_wal_frame(
    record: &WalRecord,
    crypto: &mut WalSegmentCrypto,
    out: &mut Vec<u8>,
) -> Result<(), FormatError> {
    let payload_len_usize = MIN_WAL_PAYLOAD_LEN
        .checked_add(record.key.len())
        .and_then(|n| n.checked_add(record.value.len()))
        .ok_or(FormatError::RecordTooLarge)?;
    let ct_len_usize = payload_len_usize
        .checked_add(TAG_LEN)
        .ok_or(FormatError::RecordTooLarge)?;
    let ct_len = u32::try_from(ct_len_usize).map_err(|_| FormatError::RecordTooLarge)?;

    let frame_seq = crypto.next_frame_seq;
    let nonce_bytes = crypto.next_nonce(frame_seq);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let aad = build_wal_frame_aad(&crypto.segment_id, frame_seq, ct_len);

    let mut in_out = Vec::with_capacity(ct_len_usize);
    encode_wal_payload(record, &mut in_out)?;
    crypto
        .aead_key
        .seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| KmsError::CryptoFailure("WAL frame AES-256-GCM encryption failed"))?;

    out.reserve(ENC_FRAME_HEADER_LEN + in_out.len());
    out.extend_from_slice(&ct_len.to_le_bytes());
    out.extend_from_slice(&frame_seq.to_le_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);

    crypto.next_frame_seq = frame_seq + 1;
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
    if frame_end > data.len() || payload_len < MIN_WAL_PAYLOAD_LEN {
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
    MIN_WAL_PAYLOAD_LEN
        .checked_add(key_len)
        .and_then(|n| n.checked_add(val_len))
        == Some(payload_len)
}

/// Decodes all valid sequential plaintext WAL frames from `data` (starting at offset 0 of wal.log).
/// Returns `(records, valid_offset, truncated_bytes)`.
///
/// Distinguishes torn tail frames at EOF (safe to truncate) from mid-file CRC corruption
/// (where valid frames follow the corrupted frame, which returns `FormatError::MidFileCorruption`).
pub fn decode_wal_frames(data: &[u8]) -> Result<(Vec<WalRecord>, u64, u64), FormatError> {
    let (records, valid_offset, truncated, _) = decode_wal_frames_with_kms(data, None)?;
    Ok((records, valid_offset, truncated))
}

/// Decodes either a v1 plaintext WAL or a v2 AES-256-GCM encrypted WAL.
/// Returns `(records, valid_offset, truncated_bytes, Option<WalSegmentCrypto>)`.
pub fn decode_wal_frames_with_kms(
    data: &[u8],
    kms: Option<&dyn KmsProvider>,
) -> Result<(Vec<WalRecord>, u64, u64, Option<WalSegmentCrypto>), FormatError> {
    if data.is_empty() {
        return Ok((Vec::new(), 0, 0, None));
    }
    if data.len() < WAL_HEADER_LEN {
        return Ok((Vec::new(), 0, data.len() as u64, None));
    }
    if &data[0..4] != WAL_MAGIC {
        return Err(FormatError::InvalidMagic);
    }
    let version = u32::from_le_bytes(data[4..8].try_into().expect("slice len 4"));
    match version {
        WAL_VERSION => {
            let (records, valid_offset, truncated) = decode_v1_wal_frames(data)?;
            Ok((records, valid_offset, truncated, None))
        }
        WAL_VERSION_ENCRYPTED => decode_v2_wal_frames(data, kms),
        other => Err(FormatError::UnsupportedVersion(other)),
    }
}

fn decode_v1_wal_frames(data: &[u8]) -> Result<(Vec<WalRecord>, u64, u64), FormatError> {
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

        if frame_end > data.len() || payload_len < MIN_WAL_PAYLOAD_LEN {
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
            if is_valid_frame_at(data, frame_end) {
                return Err(FormatError::MidFileCorruption {
                    offset: offset as u64,
                    expected: expected_crc,
                    actual: actual_crc,
                });
            }
            // Otherwise treat as a torn tail frame at EOF.
            return Ok((records, offset as u64, remaining as u64));
        }

        let Ok(record) = decode_wal_payload(payload) else {
            return Ok((records, offset as u64, remaining as u64));
        };

        records.push(record);
        offset = frame_end;
    }

    Ok((records, offset as u64, 0))
}

fn decode_v2_wal_frames(
    data: &[u8],
    kms: Option<&dyn KmsProvider>,
) -> Result<(Vec<WalRecord>, u64, u64, Option<WalSegmentCrypto>), FormatError> {
    let kms = kms.ok_or(FormatError::EncryptionKeyRequired)?;
    let (header_end, segment_id, wrapped_dek) = parse_encrypted_wal_header(data)?;
    let mut crypto = WalSegmentCrypto::from_header(segment_id, wrapped_dek, kms, 0)?;

    let mut records = Vec::new();
    let mut offset = header_end;
    let mut expected_seq = 0u64;

    while offset < data.len() {
        let remaining = data.len() - offset;
        if remaining < ENC_FRAME_HEADER_LEN {
            // Torn frame header at EOF.
            crypto.next_frame_seq = expected_seq;
            return Ok((records, offset as u64, remaining as u64, Some(crypto)));
        }

        let ct_len_u32 =
            u32::from_le_bytes(data[offset..offset + 4].try_into().expect("slice len 4"));
        let ct_len = ct_len_u32 as usize;
        let frame_seq = u64::from_le_bytes(
            data[offset + 4..offset + 12]
                .try_into()
                .expect("slice len 8"),
        );
        let nonce_bytes: [u8; NONCE_LEN] = data[offset + 12..offset + ENC_FRAME_HEADER_LEN]
            .try_into()
            .expect("slice len 12");

        // Clean logical end inside a fallocate()-preallocated zero-filled WAL segment.
        if ct_len == 0 && frame_seq == 0 && nonce_bytes == [0u8; NONCE_LEN] {
            crypto.next_frame_seq = expected_seq;
            return Ok((records, offset as u64, 0, Some(crypto)));
        }

        let Some(frame_end) = offset
            .checked_add(ENC_FRAME_HEADER_LEN)
            .and_then(|n| n.checked_add(ct_len))
        else {
            crypto.next_frame_seq = expected_seq;
            return Ok((records, offset as u64, remaining as u64, Some(crypto)));
        };

        if frame_end > data.len() {
            // Torn ciphertext at EOF.
            crypto.next_frame_seq = expected_seq;
            return Ok((records, offset as u64, remaining as u64, Some(crypto)));
        }

        if ct_len < MIN_WAL_PAYLOAD_LEN + TAG_LEN || frame_seq != expected_seq {
            return Err(FormatError::AuthenticationFailed {
                offset: offset as u64,
            });
        }

        let aad = build_wal_frame_aad(&segment_id, frame_seq, ct_len_u32);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut in_out = data[offset + ENC_FRAME_HEADER_LEN..frame_end].to_vec();
        let plaintext = crypto
            .aead_key
            .open_in_place(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| FormatError::AuthenticationFailed {
                offset: offset as u64,
            })?;

        let record = decode_wal_payload(plaintext)?;
        records.push(record);
        offset = frame_end;
        expected_seq += 1;
    }

    crypto.next_frame_seq = expected_seq;
    Ok((records, offset as u64, 0, Some(crypto)))
}

fn serialize_snapshot_entries(entries: &[SnapshotEntry]) -> Result<Vec<u8>, FormatError> {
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
    Ok(payload)
}

fn deserialize_snapshot_entries(
    payload: &[u8],
    entry_count: usize,
) -> Result<Vec<SnapshotEntry>, FormatError> {
    // Each entry occupies at least its 32-byte fixed header, so a declared count
    // larger than the payload can hold is rejected before allocating.
    if entry_count > payload.len() / SNAPSHOT_ENTRY_HEADER_LEN {
        return Err(FormatError::Truncated);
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
    Ok(entries)
}

fn build_snapshot_aad(
    snapshot_rev: u64,
    entry_count: u64,
    key_id: &str,
    wrapped_dek: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        SNAPSHOT_AAD_DOMAIN.len() + 8 + 8 + 2 + key_id.len() + 2 + wrapped_dek.len(),
    );
    aad.extend_from_slice(SNAPSHOT_AAD_DOMAIN);
    aad.extend_from_slice(&snapshot_rev.to_le_bytes());
    aad.extend_from_slice(&entry_count.to_le_bytes());
    aad.extend_from_slice(&(key_id.len() as u16).to_le_bytes());
    aad.extend_from_slice(key_id.as_bytes());
    aad.extend_from_slice(&(wrapped_dek.len() as u16).to_le_bytes());
    aad.extend_from_slice(wrapped_dek);
    aad
}

pub fn encode_snapshot(
    snapshot_rev: u64,
    entries: &[SnapshotEntry],
) -> Result<Vec<u8>, FormatError> {
    let payload = serialize_snapshot_entries(entries)?;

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

/// Encodes a v2 envelope-encrypted snapshot using a fresh random AES-256-GCM DEK wrapped by `kms`.
pub fn encode_encrypted_snapshot(
    snapshot_rev: u64,
    entries: &[SnapshotEntry],
    kms: &dyn KmsProvider,
) -> Result<Vec<u8>, FormatError> {
    let mut payload = serialize_snapshot_entries(entries)?;

    let dek_bytes = generate_random_bytes::<KEY_LEN>()?;
    let dek = crate::kms::ZeroizingKey::new(dek_bytes);
    let wrapped = kms.wrap_dek(dek.as_bytes())?;
    let unbound = UnboundKey::new(&AES_256_GCM, dek.as_bytes())
        .map_err(|_| KmsError::CryptoFailure("invalid snapshot DEK"))?;
    let aead_key = LessSafeKey::new(unbound);

    let nonce_bytes = generate_random_bytes::<NONCE_LEN>()?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let entry_count = entries.len() as u64;
    let aad = build_snapshot_aad(
        snapshot_rev,
        entry_count,
        &wrapped.key_id,
        &wrapped.ciphertext,
    );

    aead_key
        .seal_in_place_append_tag(nonce, Aad::from(aad), &mut payload)
        .map_err(|_| KmsError::CryptoFailure("snapshot AES-256-GCM encryption failed"))?;

    let key_id_bytes = wrapped.key_id.as_bytes();
    let key_id_len = u16::try_from(key_id_bytes.len()).map_err(|_| FormatError::RecordTooLarge)?;
    let dek_len =
        u16::try_from(wrapped.ciphertext.len()).map_err(|_| FormatError::RecordTooLarge)?;

    let header_len =
        4 + 4 + 8 + 8 + NONCE_LEN + 2 + 2 + key_id_bytes.len() + wrapped.ciphertext.len();
    let mut out = Vec::with_capacity(header_len + payload.len());
    out.extend_from_slice(SNAPSHOT_MAGIC);
    out.extend_from_slice(&SNAPSHOT_VERSION_ENCRYPTED.to_le_bytes());
    out.extend_from_slice(&snapshot_rev.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&key_id_len.to_le_bytes());
    out.extend_from_slice(&dek_len.to_le_bytes());
    out.extend_from_slice(key_id_bytes);
    out.extend_from_slice(&wrapped.ciphertext);
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn decode_snapshot<R: Read>(reader: R) -> Result<SnapshotData, FormatError> {
    decode_snapshot_with_kms(reader, None)
}

/// Decodes either a v1 plaintext snapshot or a v2 AES-256-GCM encrypted snapshot.
pub fn decode_snapshot_with_kms<R: Read>(
    mut reader: R,
    kms: Option<&dyn KmsProvider>,
) -> Result<SnapshotData, FormatError> {
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf)?;
    if buf.len() < 8 {
        return Err(FormatError::Truncated);
    }
    if &buf[0..4] != SNAPSHOT_MAGIC {
        return Err(FormatError::InvalidMagic);
    }
    let version = u32::from_le_bytes(buf[4..8].try_into().expect("slice len 4"));
    match version {
        SNAPSHOT_VERSION => decode_v1_snapshot(&buf),
        SNAPSHOT_VERSION_ENCRYPTED => decode_v2_snapshot(&buf, kms),
        other => Err(FormatError::UnsupportedVersion(other)),
    }
}

fn decode_v1_snapshot(buf: &[u8]) -> Result<SnapshotData, FormatError> {
    if buf.len() < SNAPSHOT_HEADER_LEN {
        return Err(FormatError::Truncated);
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

    let entries = deserialize_snapshot_entries(payload, entry_count)?;
    Ok(SnapshotData {
        snapshot_rev,
        entries,
    })
}

fn decode_v2_snapshot(
    buf: &[u8],
    kms: Option<&dyn KmsProvider>,
) -> Result<SnapshotData, FormatError> {
    let kms = kms.ok_or(FormatError::EncryptionKeyRequired)?;
    // Fixed prefix: magic(4) + ver(4) + rev(8) + count(8) + nonce(12) + key_id_len(2) + dek_len(2) = 40
    const FIXED_LEN: usize = 4 + 4 + 8 + 8 + NONCE_LEN + 2 + 2;
    if buf.len() < FIXED_LEN + TAG_LEN {
        return Err(FormatError::Truncated);
    }

    let snapshot_rev = u64::from_le_bytes(buf[8..16].try_into().expect("slice len 8"));
    let entry_count_u64 = u64::from_le_bytes(buf[16..24].try_into().expect("slice len 8"));
    let nonce_bytes: [u8; NONCE_LEN] = buf[24..36].try_into().expect("slice len 12");
    let key_id_len = u16::from_le_bytes(buf[36..38].try_into().expect("slice len 2")) as usize;
    let dek_len = u16::from_le_bytes(buf[38..40].try_into().expect("slice len 2")) as usize;

    let ct_start = FIXED_LEN
        .checked_add(key_id_len)
        .and_then(|n| n.checked_add(dek_len))
        .ok_or(FormatError::HeaderCorrupted)?;
    if buf.len() < ct_start + TAG_LEN {
        return Err(FormatError::Truncated);
    }

    let key_id = std::str::from_utf8(&buf[FIXED_LEN..FIXED_LEN + key_id_len])
        .map_err(|_| FormatError::HeaderCorrupted)?
        .to_string();
    let wrapped_ct = buf[FIXED_LEN + key_id_len..ct_start].to_vec();

    let dek = kms.unwrap_dek(&WrappedDek {
        key_id: key_id.clone(),
        ciphertext: wrapped_ct.clone(),
    })?;
    let unbound = UnboundKey::new(&AES_256_GCM, dek.as_bytes())
        .map_err(|_| KmsError::CryptoFailure("invalid snapshot DEK"))?;
    let aead_key = LessSafeKey::new(unbound);

    let aad = build_snapshot_aad(snapshot_rev, entry_count_u64, &key_id, &wrapped_ct);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = buf[ct_start..].to_vec();
    let plaintext = aead_key
        .open_in_place(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| FormatError::AuthenticationFailed {
            offset: ct_start as u64,
        })?;

    let entries = deserialize_snapshot_entries(plaintext, entry_count_u64 as usize)?;
    Ok(SnapshotData {
        snapshot_rev,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_snapshot_rejects_entry_count_larger_than_payload() {
        let mut snapshot = encode_snapshot(7, &[]).expect("encode empty snapshot");
        // Declare an entry count that cannot fit in the (empty) payload.
        snapshot[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(
            decode_snapshot(snapshot.as_slice()),
            Err(FormatError::Truncated)
        ));

        let entry = SnapshotEntry {
            key: Bytes::from_static(b"key"),
            value: Bytes::from_static(b"value"),
            create_revision: 1,
            mod_revision: 1,
            version: 1,
        };
        let valid = encode_snapshot(7, std::slice::from_ref(&entry)).expect("encode snapshot");
        let decoded = decode_snapshot(valid.as_slice()).expect("decode valid snapshot");
        assert_eq!(decoded.entries.len(), 1);
        assert_eq!(decoded.entries[0].key, entry.key);
    }
}
