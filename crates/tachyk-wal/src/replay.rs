//! Read-only, sandboxed WAL history and incident timeline replay for `tachyk-wal`.
//!
//! Supports inspecting both live/local data directories (`snapshot.bin` + `wal.log`,
//! including AES-256-GCM KMS-encrypted segments) and local PITR backup archives
//! (`manifest.json` + `snapshots/` + `segments/`) without ever mutating the source
//! directory.

use crate::format::{
    FormatError, SnapshotEntry, WalOp, WalRecord, decode_snapshot_with_kms,
    decode_wal_frames_with_kms, encode_snapshot,
};
use crate::kms::KmsProvider;
use crate::pitr::{BackupManifest, PitrError};
use crate::{SNAPSHOT_FILENAME, WAL_FILENAME};
use bytes::Bytes;
use crc32fast::Hasher as Crc32Hasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use thiserror::Error;

const MANIFEST_FILENAME: &str = "manifest.json";

#[derive(Debug, Error)]
pub enum ReplayError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("WAL format error: {0}")]
    Format(#[from] FormatError),
    #[error("PITR error: {0}")]
    Pitr(#[from] PitrError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid replay filter range: {0}")]
    InvalidRange(String),
    #[error("unsafe snapshot export path: {0}")]
    UnsafeExportPath(String),
    #[error("no WAL, snapshot, or PITR manifest found in '{0}'")]
    NoWalData(String),
    #[error(
        "CRC32 mismatch for archive object '{key}': expected {expected:#010x}, got {actual:#010x}"
    )]
    CrcMismatch {
        key: String,
        expected: u32,
        actual: u32,
    },
}

/// Options controlling read-only WAL replay and optional sandboxed snapshot export.
#[derive(Clone, Default)]
pub struct ReplayOptions {
    /// Inclusive lower MVCC revision bound for timeline events.
    pub from_rev: Option<u64>,
    /// Inclusive upper MVCC revision bound for timeline events and reconstructed state.
    pub to_rev: Option<u64>,
    /// Inclusive lower UTC Unix timestamp bound (seconds) for timeline events.
    pub from_time_unix_secs: Option<u64>,
    /// Inclusive upper UTC Unix timestamp bound (seconds) for timeline events and state.
    pub to_time_unix_secs: Option<u64>,
    /// Optional key prefix filter (applied to timeline events and exported snapshot).
    pub filter_prefix: Option<String>,
    /// Optional path to write a verified binary snapshot of the reconstructed state.
    pub export_snapshot: Option<PathBuf>,
    /// Optional KMS provider for decrypting encrypted WAL frames and snapshots.
    pub kms: Option<Arc<dyn KmsProvider>>,
}

/// A single replayed WAL mutation in the incident timeline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplayEvent {
    pub revision: u64,
    pub op: String,
    pub key: String,
    pub value_bytes: usize,
    pub value_sha256: String,
    pub value_preview: String,
    pub timestamp_unix_secs: Option<u64>,
    pub timestamp_rfc3339: Option<String>,
    pub source: String,
}

/// Summary and timeline produced by a read-only WAL replay pass.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplayReport {
    pub source_dir: String,
    pub source_kind: String,
    pub base_snapshot_rev: u64,
    pub base_snapshot_entries: usize,
    pub total_wal_records_scanned: usize,
    pub matched_events: usize,
    pub put_events: usize,
    pub delete_events: usize,
    pub truncated_tail_bytes: u64,
    pub min_revision: Option<u64>,
    pub max_revision: Option<u64>,
    pub reconstructed_revision: u64,
    pub reconstructed_live_keys: usize,
    pub exported_snapshot_path: Option<String>,
    pub exported_snapshot_crc32: Option<u32>,
    pub events: Vec<ReplayEvent>,
}

struct TaggedRecord {
    record: WalRecord,
    timestamp_unix_secs: Option<u64>,
    source: String,
}

struct LoadedWalSource {
    source_kind: String,
    base_snap_rev: u64,
    base_entries: Vec<SnapshotEntry>,
    tagged_records: Vec<TaggedRecord>,
    truncated_tail_bytes: u64,
}

/// Replays WAL history and snapshots from `dir` in strict read-only sandboxed mode.
///
/// Never modifies, truncates, or creates files inside `dir`.
pub fn replay_dir(dir: &Path, opts: &ReplayOptions) -> Result<ReplayReport, ReplayError> {
    if let (Some(lo), Some(hi)) = (opts.from_rev, opts.to_rev)
        && lo > hi
    {
        return Err(ReplayError::InvalidRange(format!(
            "--from-rev ({lo}) must be <= --to-rev ({hi})"
        )));
    }
    if let (Some(lo), Some(hi)) = (opts.from_time_unix_secs, opts.to_time_unix_secs)
        && lo > hi
    {
        return Err(ReplayError::InvalidRange(format!(
            "--from-time ({lo}) must be <= --to-time ({hi})"
        )));
    }

    if let Some(export_path) = &opts.export_snapshot {
        validate_export_path(dir, export_path)?;
    }

    let manifest_path = dir.join(MANIFEST_FILENAME);
    let snap_path = dir.join(SNAPSHOT_FILENAME);
    let wal_path = dir.join(WAL_FILENAME);

    let LoadedWalSource {
        source_kind,
        base_snap_rev,
        base_entries,
        tagged_records,
        truncated_tail_bytes,
    } = if manifest_path.is_file() {
        load_from_pitr_archive(dir, &manifest_path, opts)?
    } else if snap_path.is_file() || wal_path.is_file() {
        load_from_data_dir(dir, &snap_path, &wal_path, opts)?
    } else {
        return Err(ReplayError::NoWalData(dir.display().to_string()));
    };

    // Build sandboxed in-memory MVCC state starting from base snapshot.
    let mut state: BTreeMap<Vec<u8>, SnapshotEntry> = BTreeMap::new();
    let mut reconstructed_rev = base_snap_rev;
    for entry in &base_entries {
        state.insert(entry.key.to_vec(), entry.clone());
    }

    let prefix_bytes = opts.filter_prefix.as_deref().map(str::as_bytes);
    let mut events = Vec::new();
    let mut put_events = 0usize;
    let mut delete_events = 0usize;
    let mut min_revision: Option<u64> = None;
    let mut max_revision: Option<u64> = None;
    let total_wal_records_scanned = tagged_records.len();

    for tagged in tagged_records {
        let rec = tagged.record;
        if let Some(to_rev) = opts.to_rev
            && rec.revision > to_rev
        {
            continue;
        }
        if let Some(to_ts) = opts.to_time_unix_secs
            && let Some(rec_ts) = tagged.timestamp_unix_secs
            && rec_ts > to_ts
        {
            continue;
        }

        // Apply to sandboxed state if newer than the base snapshot revision.
        if rec.revision > base_snap_rev {
            match rec.op {
                WalOp::Put => {
                    let key_vec = rec.key.to_vec();
                    let (create_rev, version) = match state.get(&key_vec) {
                        Some(existing) => (existing.create_revision, existing.version + 1),
                        None => (rec.revision, 1),
                    };
                    state.insert(
                        key_vec,
                        SnapshotEntry {
                            key: rec.key.clone(),
                            value: rec.value.clone(),
                            create_revision: create_rev,
                            mod_revision: rec.revision,
                            version,
                        },
                    );
                }
                WalOp::Delete => {
                    state.remove(rec.key.as_ref());
                }
            }
            if rec.revision > reconstructed_rev {
                reconstructed_rev = rec.revision;
            }
        }

        // Apply timeline filters for event emission.
        if let Some(from_rev) = opts.from_rev
            && rec.revision < from_rev
        {
            continue;
        }
        if let Some(from_ts) = opts.from_time_unix_secs
            && let Some(rec_ts) = tagged.timestamp_unix_secs
            && rec_ts < from_ts
        {
            continue;
        }
        if let Some(pfx) = prefix_bytes
            && !rec.key.as_ref().starts_with(pfx)
        {
            continue;
        }

        match rec.op {
            WalOp::Put => put_events += 1,
            WalOp::Delete => delete_events += 1,
        }
        min_revision = Some(min_revision.map_or(rec.revision, |m| m.min(rec.revision)));
        max_revision = Some(max_revision.map_or(rec.revision, |m| m.max(rec.revision)));

        events.push(ReplayEvent {
            revision: rec.revision,
            op: match rec.op {
                WalOp::Put => "PUT".to_string(),
                WalOp::Delete => "DELETE".to_string(),
            },
            key: String::from_utf8_lossy(&rec.key).into_owned(),
            value_bytes: rec.value.len(),
            value_sha256: sha256_hex(&rec.value),
            value_preview: format_value_preview(&rec.value),
            timestamp_unix_secs: tagged.timestamp_unix_secs,
            timestamp_rfc3339: tagged.timestamp_unix_secs.map(format_unix_secs_rfc3339),
            source: tagged.source,
        });
    }

    // Apply optional prefix filter to reconstructed live state.
    let filtered_entries: Vec<SnapshotEntry> = state
        .into_values()
        .filter(|e| prefix_bytes.is_none_or(|pfx| e.key.as_ref().starts_with(pfx)))
        .collect();
    let reconstructed_live_keys = filtered_entries.len();

    let (exported_snapshot_path, exported_snapshot_crc32) =
        if let Some(export_path) = &opts.export_snapshot {
            let crc = write_sandboxed_snapshot(export_path, reconstructed_rev, &filtered_entries)?;
            (Some(export_path.display().to_string()), Some(crc))
        } else {
            (None, None)
        };

    Ok(ReplayReport {
        source_dir: dir.display().to_string(),
        source_kind,
        base_snapshot_rev: base_snap_rev,
        base_snapshot_entries: base_entries.len(),
        total_wal_records_scanned,
        matched_events: events.len(),
        put_events,
        delete_events,
        truncated_tail_bytes,
        min_revision,
        max_revision,
        reconstructed_revision: reconstructed_rev,
        reconstructed_live_keys,
        exported_snapshot_path,
        exported_snapshot_crc32,
        events,
    })
}

fn load_from_data_dir(
    _dir: &Path,
    snap_path: &Path,
    wal_path: &Path,
    opts: &ReplayOptions,
) -> Result<LoadedWalSource, ReplayError> {
    let kms_ref = opts.kms.as_deref();
    let mut base_snap_rev = 0u64;
    let mut base_entries = Vec::new();

    if snap_path.is_file() {
        let snap_mtime = file_mtime_unix_secs(snap_path);
        let snap_file = File::open(snap_path)?;
        let snap = decode_snapshot_with_kms(BufReader::new(snap_file), kms_ref)?;
        let rev_ok = opts.to_rev.is_none_or(|hi| snap.snapshot_rev <= hi);
        let ts_ok = match (opts.to_time_unix_secs, snap_mtime) {
            (Some(hi), Some(ts)) => ts <= hi,
            _ => true,
        };
        if rev_ok && ts_ok {
            base_snap_rev = snap.snapshot_rev;
            base_entries = snap.entries;
        }
    }

    let mut tagged = Vec::new();
    let mut truncated_tail_bytes = 0u64;
    if wal_path.is_file() {
        let wal_mtime = file_mtime_unix_secs(wal_path);
        let raw = fs::read(wal_path)?;
        if !raw.is_empty() {
            let (records, _valid_len, trunc, _crypto) = decode_wal_frames_with_kms(&raw, kms_ref)?;
            truncated_tail_bytes = trunc;
            for record in records {
                tagged.push(TaggedRecord {
                    record,
                    timestamp_unix_secs: wal_mtime,
                    source: WAL_FILENAME.to_string(),
                });
            }
        }
    }

    Ok(LoadedWalSource {
        source_kind: "data-dir".to_string(),
        base_snap_rev,
        base_entries,
        tagged_records: tagged,
        truncated_tail_bytes,
    })
}

fn load_from_pitr_archive(
    dir: &Path,
    manifest_path: &Path,
    opts: &ReplayOptions,
) -> Result<LoadedWalSource, ReplayError> {
    let kms_ref = opts.kms.as_deref();
    let raw_manifest = fs::read(manifest_path)?;
    let manifest: BackupManifest = serde_json::from_slice(&raw_manifest)?;

    // Pick the latest snapshot within to_rev and to_time bounds.
    let best_snap = manifest
        .snapshots
        .iter()
        .filter(|s| {
            opts.to_rev.is_none_or(|hi| s.revision <= hi)
                && opts
                    .to_time_unix_secs
                    .is_none_or(|hi| s.timestamp_unix_secs <= hi)
        })
        .max_by_key(|s| s.revision);

    let mut base_snap_rev = 0u64;
    let mut base_entries = Vec::new();
    if let Some(meta) = best_snap {
        let snap_bytes = fs::read(dir.join(&meta.object_key))?;
        let actual_crc = crc32_bytes(&snap_bytes);
        if actual_crc != meta.crc32 {
            return Err(ReplayError::CrcMismatch {
                key: meta.object_key.clone(),
                expected: meta.crc32,
                actual: actual_crc,
            });
        }
        let snap = decode_snapshot_with_kms(snap_bytes.as_slice(), kms_ref)?;
        base_snap_rev = snap.snapshot_rev;
        base_entries = snap.entries;
    }

    let mut segments = manifest.segments.clone();
    segments.sort_by_key(|s| (s.min_revision, s.max_revision));

    let mut tagged = Vec::new();
    let mut truncated_tail_bytes = 0u64;
    let mut seen_max_rev = 0u64;

    for seg in segments {
        if let Some(to_rev) = opts.to_rev
            && seg.min_revision > to_rev
        {
            continue;
        }
        if let Some(to_ts) = opts.to_time_unix_secs
            && seg.timestamp_unix_secs > to_ts
        {
            continue;
        }
        let seg_bytes = fs::read(dir.join(&seg.object_key))?;
        let actual_crc = crc32_bytes(&seg_bytes);
        if actual_crc != seg.crc32 {
            return Err(ReplayError::CrcMismatch {
                key: seg.object_key.clone(),
                expected: seg.crc32,
                actual: actual_crc,
            });
        }
        let (records, _valid_len, trunc, _crypto) =
            decode_wal_frames_with_kms(&seg_bytes, kms_ref)?;
        truncated_tail_bytes = truncated_tail_bytes.saturating_add(trunc);
        for rec in records {
            if rec.revision <= seen_max_rev {
                continue;
            }
            seen_max_rev = rec.revision;
            tagged.push(TaggedRecord {
                record: rec,
                timestamp_unix_secs: Some(seg.timestamp_unix_secs),
                source: seg.object_key.clone(),
            });
        }
    }

    Ok(LoadedWalSource {
        source_kind: "pitr-archive".to_string(),
        base_snap_rev,
        base_entries,
        tagged_records: tagged,
        truncated_tail_bytes,
    })
}

fn validate_export_path(source_dir: &Path, export_path: &Path) -> Result<(), ReplayError> {
    let canonical_src = fs::canonicalize(source_dir).unwrap_or_else(|_| source_dir.to_path_buf());
    let export_parent = export_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Ok(canonical_parent) = fs::canonicalize(export_parent)
        && canonical_parent.starts_with(&canonical_src)
    {
        return Err(ReplayError::UnsafeExportPath(format!(
            "refusing to write exported snapshot '{}' inside read-only source WAL directory '{}'",
            export_path.display(),
            source_dir.display()
        )));
    }
    Ok(())
}

fn write_sandboxed_snapshot(
    dest: &Path,
    snapshot_rev: u64,
    entries: &[SnapshotEntry],
) -> Result<u32, ReplayError> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = dest.with_extension("snapshot.tmp");
    let buf = encode_snapshot(snapshot_rev, entries)?;
    let crc = crc32_bytes(&buf);

    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(&buf)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, dest)?;
    Ok(crc)
}

fn file_mtime_unix_secs(path: &Path) -> Option<u64> {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
}

fn crc32_bytes(data: &[u8]) -> u32 {
    let mut hasher = Crc32Hasher::new();
    hasher.update(data);
    hasher.finalize()
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn format_value_preview(val: &Bytes) -> String {
    if val.is_empty() {
        return String::new();
    }
    if let Ok(s) = std::str::from_utf8(val)
        && s.chars()
            .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
    {
        let cleaned = s.replace(['\n', '\r', '\t'], " ");
        if cleaned.chars().count() > 64 {
            let truncated: String = cleaned.chars().take(61).collect();
            return format!("{truncated}...");
        }
        return cleaned;
    }
    let sample_len = val.len().min(12);
    let mut hex = String::with_capacity(sample_len * 2 + 12);
    hex.push_str("0x");
    for b in &val[..sample_len] {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    if val.len() > sample_len {
        hex.push_str("...");
    }
    hex
}

/// Formats a UTC Unix timestamp in seconds as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_secs_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil_from_days algorithm (Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Renders a human-readable incident timeline table from a `ReplayReport`.
pub fn format_replay_table(report: &ReplayReport) -> String {
    let mut out = String::new();
    use std::fmt::Write;
    let _ = writeln!(
        &mut out,
        "WAL Replay ({}) — source: {}",
        report.source_kind, report.source_dir
    );
    let _ = writeln!(
        &mut out,
        "  base_snapshot_rev={} ({} entries) | wal_scanned={} | matched={} (PUT={}, DELETE={}) | truncated_tail={}B",
        report.base_snapshot_rev,
        report.base_snapshot_entries,
        report.total_wal_records_scanned,
        report.matched_events,
        report.put_events,
        report.delete_events,
        report.truncated_tail_bytes,
    );
    let _ = writeln!(
        &mut out,
        "  reconstructed_rev={} | reconstructed_live_keys={}",
        report.reconstructed_revision, report.reconstructed_live_keys,
    );
    if let Some(path) = &report.exported_snapshot_path {
        let _ = writeln!(
            &mut out,
            "  exported_snapshot={} (crc32={:#010x})",
            path,
            report.exported_snapshot_crc32.unwrap_or(0),
        );
    }
    let _ = writeln!(
        &mut out,
        "{:<8} {:<6} {:<20} {:<36} {:<8} PREVIEW",
        "REV", "OP", "TIMESTAMP", "KEY", "BYTES"
    );
    let _ = writeln!(&mut out, "{}", "-".repeat(104));
    for ev in &report.events {
        let ts = ev.timestamp_rfc3339.as_deref().unwrap_or("-");
        let _ = writeln!(
            &mut out,
            "{:<8} {:<6} {:<20} {:<36} {:<8} {}",
            ev.revision, ev.op, ts, ev.key, ev.value_bytes, ev.value_preview
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{decode_snapshot, encode_wal_frame, encode_wal_header};
    use crate::kms::LocalKekProvider;
    use crate::pitr::{LocalFsBackend, archive_data_dir};
    use crate::{Wal, WalConfig};
    use tempfile::TempDir;

    #[test]
    fn replay_data_dir_is_read_only_and_filters_revisions_and_prefixes() {
        let dir = TempDir::new().unwrap();
        let export_dir = TempDir::new().unwrap();

        {
            let (wal, _) = Wal::open(dir.path(), WalConfig::default()).unwrap();
            wal.append_put(
                1,
                Bytes::from_static(b"pods/default/web-1"),
                Bytes::from_static(b"running"),
            )
            .unwrap();
            wal.append_put(
                2,
                Bytes::from_static(b"pods/prod/api-1"),
                Bytes::from_static(b"running"),
            )
            .unwrap();
            wal.append_put(
                3,
                Bytes::from_static(b"nodes/node-1"),
                Bytes::from_static(b"ready"),
            )
            .unwrap();
            wal.append_delete(4, Bytes::from_static(b"pods/default/web-1"))
                .unwrap();
            wal.flush().unwrap();
        }

        // Append a torn tail to wal.log and confirm replay reports it WITHOUT mutating wal.log.
        let wal_file = dir.path().join(WAL_FILENAME);
        let before_bytes = {
            let mut raw = fs::read(&wal_file).unwrap();
            raw.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01]);
            fs::write(&wal_file, &raw).unwrap();
            raw
        };

        let export_path = export_dir.path().join("reconstructed.snap");
        let report = replay_dir(
            dir.path(),
            &ReplayOptions {
                from_rev: Some(1),
                to_rev: Some(3),
                filter_prefix: Some("pods/".to_string()),
                export_snapshot: Some(export_path.clone()),
                ..Default::default()
            },
        )
        .unwrap();

        // Source wal.log must be completely untouched.
        assert_eq!(fs::read(&wal_file).unwrap(), before_bytes);
        assert_eq!(report.source_kind, "data-dir");
        assert_eq!(report.truncated_tail_bytes, 5);
        assert_eq!(report.matched_events, 2);
        assert_eq!(report.put_events, 2);
        assert_eq!(report.delete_events, 0);
        assert_eq!(report.reconstructed_revision, 3);
        assert_eq!(report.reconstructed_live_keys, 2);

        // Verify exported snapshot decodes cleanly and contains only filtered keys at rev 3.
        let snap = decode_snapshot(File::open(&export_path).unwrap()).unwrap();
        assert_eq!(snap.snapshot_rev, 3);
        assert_eq!(snap.entries.len(), 2);
        assert!(
            snap.entries
                .iter()
                .any(|e| e.key.as_ref() == b"pods/default/web-1")
        );
        assert!(
            snap.entries
                .iter()
                .any(|e| e.key.as_ref() == b"pods/prod/api-1")
        );

        // Refuses to export inside source WAL directory.
        let unsafe_err = replay_dir(
            dir.path(),
            &ReplayOptions {
                export_snapshot: Some(dir.path().join("oops.snap")),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(unsafe_err, ReplayError::UnsafeExportPath(_)));
    }

    #[tokio::test]
    async fn replay_pitr_archive_with_time_and_rev_bounds() {
        let data_dir = TempDir::new().unwrap();
        let backup_dir = TempDir::new().unwrap();

        {
            let (wal, _) = Wal::open(data_dir.path(), WalConfig::default()).unwrap();
            wal.append_put(
                1,
                Bytes::from_static(b"pods/default/a"),
                Bytes::from_static(b"v1"),
            )
            .unwrap();
            wal.append_put(
                2,
                Bytes::from_static(b"pods/default/b"),
                Bytes::from_static(b"v1"),
            )
            .unwrap();
            wal.flush().unwrap();
            wal.write_snapshot(
                2,
                vec![
                    SnapshotEntry {
                        key: Bytes::from_static(b"pods/default/a"),
                        value: Bytes::from_static(b"v1"),
                        create_revision: 1,
                        mod_revision: 1,
                        version: 1,
                    },
                    SnapshotEntry {
                        key: Bytes::from_static(b"pods/default/b"),
                        value: Bytes::from_static(b"v1"),
                        create_revision: 2,
                        mod_revision: 2,
                        version: 1,
                    },
                ],
            )
            .unwrap();
            wal.append_put(
                3,
                Bytes::from_static(b"pods/default/c"),
                Bytes::from_static(b"v2"),
            )
            .unwrap();
            wal.append_delete(4, Bytes::from_static(b"pods/default/a"))
                .unwrap();
            wal.flush().unwrap();
        }

        let backend = LocalFsBackend::new(backup_dir.path());
        archive_data_dir(data_dir.path(), &backend).await.unwrap();

        let report = replay_dir(
            backup_dir.path(),
            &ReplayOptions {
                from_rev: Some(3),
                to_rev: Some(4),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(report.source_kind, "pitr-archive");
        assert_eq!(report.base_snapshot_rev, 2);
        assert_eq!(report.matched_events, 2);
        assert_eq!(report.put_events, 1);
        assert_eq!(report.delete_events, 1);
        assert_eq!(report.reconstructed_revision, 4);
        // Snapshot had a, b; rev 3 added c; rev 4 deleted a -> b and c remain.
        assert_eq!(report.reconstructed_live_keys, 2);
        assert!(report.events[0].timestamp_rfc3339.is_some());
    }

    #[test]
    fn replay_encrypted_wal_with_kms() {
        let dir = TempDir::new().unwrap();
        let kms: Arc<dyn KmsProvider> =
            Arc::new(LocalKekProvider::new("test-replay-kek", [0x42; 32]).unwrap());

        {
            let cfg = WalConfig {
                kms: Some(Arc::clone(&kms)),
                ..WalConfig::default()
            };
            let (wal, _) = Wal::open(dir.path(), cfg).unwrap();
            wal.append_put(
                1,
                Bytes::from_static(b"secrets/db"),
                Bytes::from_static(b"s3cr3t"),
            )
            .unwrap();
            wal.flush().unwrap();
        }

        // Without KMS it must fail with EncryptionKeyRequired.
        let err = replay_dir(dir.path(), &ReplayOptions::default()).unwrap_err();
        assert!(matches!(
            err,
            ReplayError::Format(FormatError::EncryptionKeyRequired)
        ));

        // With KMS it replays cleanly.
        let report = replay_dir(
            dir.path(),
            &ReplayOptions {
                kms: Some(kms),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(report.matched_events, 1);
        assert_eq!(report.events[0].key, "secrets/db");
        assert_eq!(report.events[0].value_preview, "s3cr3t");
    }

    #[test]
    fn replay_rejects_invalid_ranges() {
        let dir = TempDir::new().unwrap();
        let mut buf = encode_wal_header().to_vec();
        encode_wal_frame(
            &WalRecord {
                op: WalOp::Put,
                revision: 1,
                key: Bytes::from_static(b"k"),
                value: Bytes::from_static(b"v"),
            },
            &mut buf,
        )
        .unwrap();
        fs::write(dir.path().join(WAL_FILENAME), buf).unwrap();

        let err = replay_dir(
            dir.path(),
            &ReplayOptions {
                from_rev: Some(10),
                to_rev: Some(5),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, ReplayError::InvalidRange(_)));
    }

    #[test]
    fn format_unix_secs_rfc3339_matches_known_dates() {
        assert_eq!(format_unix_secs_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_secs_rfc3339(1_766_502_000),
            "2025-12-23T15:00:00Z"
        );
    }
}
