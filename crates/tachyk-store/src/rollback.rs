use crate::{Store, StoreError};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Internal key prefix where named rollback snapshots are persisted in the store.
/// Always excluded from snapshot capture, diff, and restore so snapshot history is
/// never overwritten or deleted during a rollback.
pub const ROLLBACK_SNAPSHOT_PREFIX: &[u8] = b"snapshots/";

const SNAPSHOT_MAGIC: &[u8; 4] = b"TKSN";
const SNAPSHOT_FORMAT_VERSION: u32 = 1;
const SNAPSHOT_TRAILER_LEN: usize = 4 + 32; // CRC32 (4 bytes LE) + SHA-256 (32 bytes)
const MAX_SNAPSHOT_NAME_LEN: usize = 128;
const MAX_NAMESPACE_LEN: usize = 63;

/// Atomic Prometheus counters for named snapshot and rollback operations on a `Store`.
#[derive(Debug, Default)]
pub struct RollbackMetrics {
    pub snapshots_saved: AtomicU64,
    pub snapshots_deleted: AtomicU64,
    pub applies_success: AtomicU64,
    pub applies_dry_run: AtomicU64,
    pub applies_error: AtomicU64,
    pub keys_restored_put: AtomicU64,
    pub keys_restored_delete: AtomicU64,
    pub integrity_failures: AtomicU64,
}

impl RollbackMetrics {
    pub fn render_prometheus(&self, snapshot_count: usize) -> String {
        let mut out = String::new();
        out.push_str(
            "# HELP tachyk_rollback_snapshots_stored Number of named rollback snapshots currently stored.
",
        );
        out.push_str(
            "# TYPE tachyk_rollback_snapshots_stored gauge
",
        );
        let _ = writeln!(out, "tachyk_rollback_snapshots_stored {snapshot_count}");

        out.push_str(
            "# HELP tachyk_rollback_snapshots_saved_total Cumulative named rollback snapshots saved.
",
        );
        out.push_str(
            "# TYPE tachyk_rollback_snapshots_saved_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_rollback_snapshots_saved_total {}",
            self.snapshots_saved.load(Ordering::Relaxed)
        );

        out.push_str(
            "# HELP tachyk_rollback_snapshots_deleted_total Cumulative named rollback snapshots deleted.
",
        );
        out.push_str(
            "# TYPE tachyk_rollback_snapshots_deleted_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_rollback_snapshots_deleted_total {}",
            self.snapshots_deleted.load(Ordering::Relaxed)
        );

        out.push_str(
            "# HELP tachyk_rollback_applies_total Cumulative rollback apply operations by outcome.
",
        );
        out.push_str(
            "# TYPE tachyk_rollback_applies_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_rollback_applies_total{{result=\"success\"}} {}",
            self.applies_success.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "tachyk_rollback_applies_total{{result=\"dry_run\"}} {}",
            self.applies_dry_run.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "tachyk_rollback_applies_total{{result=\"error\"}} {}",
            self.applies_error.load(Ordering::Relaxed)
        );

        out.push_str(
            "# HELP tachyk_rollback_keys_restored_total Cumulative keys mutated during rollback applies by operation.
",
        );
        out.push_str(
            "# TYPE tachyk_rollback_keys_restored_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_rollback_keys_restored_total{{op=\"put\"}} {}",
            self.keys_restored_put.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "tachyk_rollback_keys_restored_total{{op=\"delete\"}} {}",
            self.keys_restored_delete.load(Ordering::Relaxed)
        );

        out.push_str(
            "# HELP tachyk_rollback_integrity_failures_total Cumulative snapshot CRC32/SHA-256 integrity verification failures.
",
        );
        out.push_str(
            "# TYPE tachyk_rollback_integrity_failures_total counter
",
        );
        let _ = writeln!(
            out,
            "tachyk_rollback_integrity_failures_total {}",
            self.integrity_failures.load(Ordering::Relaxed)
        );
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedSnapshotMeta {
    pub name: String,
    pub revision: u64,
    pub created_at_unix_ms: u64,
    pub prefix: String,
    #[serde(default)]
    pub namespace: String,
    pub note: String,
    pub key_count: usize,
    pub total_bytes: u64,
    #[serde(default)]
    pub crc32: u32,
    #[serde(default)]
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackDiff {
    pub snapshot_name: String,
    pub snapshot_revision: u64,
    pub current_revision: u64,
    pub prefix: String,
    #[serde(default)]
    pub namespace: String,
    /// Keys present in live state that were not in the snapshot (rollback will delete them).
    pub added: Vec<String>,
    /// Keys present in both with differing values (rollback will restore snapshot values).
    pub modified: Vec<String>,
    /// Keys present in the snapshot that are missing from live state (rollback will recreate them).
    pub deleted: Vec<String>,
    pub unchanged_count: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackApplyOptions {
    pub dry_run: bool,
    pub no_backup: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackApplyResult {
    pub snapshot_name: String,
    pub snapshot_revision: u64,
    pub dry_run: bool,
    pub backup_snapshot: Option<String>,
    pub restored_puts: usize,
    pub restored_deletes: usize,
    pub modified_restored: usize,
    pub deleted_recreated: usize,
    pub added_deleted: usize,
    pub unchanged_count: usize,
    pub revision_before: u64,
    pub revision_after: u64,
    pub elapsed_us: u64,
}

struct NamedSnapshot {
    meta: NamedSnapshotMeta,
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
}

pub fn validate_snapshot_name(name: &str) -> Result<(), StoreError> {
    if name.is_empty() || name.len() > MAX_SNAPSHOT_NAME_LEN {
        return Err(StoreError::InvalidSnapshotName(name.to_string()));
    }
    if name.starts_with('.') {
        return Err(StoreError::InvalidSnapshotName(name.to_string()));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(StoreError::InvalidSnapshotName(name.to_string()));
    }
    Ok(())
}

fn validate_snapshot_prefix(prefix: &str) -> Result<(), StoreError> {
    if prefix == "snapshots" || prefix.starts_with("snapshots/") {
        return Err(StoreError::InvalidSnapshotPrefix(prefix.to_string()));
    }
    Ok(())
}

pub fn validate_snapshot_namespace(namespace: &str) -> Result<(), StoreError> {
    if namespace.is_empty() {
        return Ok(());
    }
    if namespace.len() > MAX_NAMESPACE_LEN
        || namespace.starts_with('-')
        || namespace.ends_with('-')
        || !namespace
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(StoreError::InvalidSnapshotNamespace(namespace.to_string()));
    }
    Ok(())
}

/// Returns true when `key` belongs to Kubernetes namespace `ns`.
/// Matches both core (`k8s/v1/<resource>/<ns>/<name>`) and API-group
/// (`k8s/<group>/<version>/<resource>/<ns>/<name>`) keys.
pub fn key_matches_k8s_namespace(key: &[u8], ns: &str) -> bool {
    let Ok(s) = std::str::from_utf8(key) else {
        return false;
    };
    let Some(rest) = s.strip_prefix("k8s/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let Some(first) = parts.next() else {
        return false;
    };
    if first == "v1" {
        // k8s/v1/<resource>/<namespace>/<name>
        let _resource = parts.next();
        let Some(key_ns) = parts.next() else {
            return false;
        };
        let Some(name) = parts.next() else {
            return false;
        };
        key_ns == ns && !name.is_empty()
    } else {
        // k8s/<group>/<version>/<resource>/<namespace>/<name>
        let _version = parts.next();
        let _resource = parts.next();
        let Some(key_ns) = parts.next() else {
            return false;
        };
        let Some(name) = parts.next() else {
            return false;
        };
        key_ns == ns && !name.is_empty()
    }
}

fn key_matches_scope(key: &[u8], prefix: &[u8], namespace: &str) -> bool {
    if key.starts_with(ROLLBACK_SNAPSHOT_PREFIX) {
        return false;
    }
    if !namespace.is_empty() {
        return key_matches_k8s_namespace(key, namespace);
    }
    if !prefix.is_empty() {
        return key.starts_with(prefix);
    }
    true
}

fn snapshot_storage_key(name: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(ROLLBACK_SNAPSHOT_PREFIX.len() + name.len());
    key.extend_from_slice(ROLLBACK_SNAPSHOT_PREFIX);
    key.extend_from_slice(name.as_bytes());
    key
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn encode_snapshot(snap: &NamedSnapshot) -> Result<(Bytes, u32, String), StoreError> {
    let meta = &snap.meta;
    let est_size = 4
        + 4
        + 8 * 4
        + 16
        + meta.name.len()
        + meta.prefix.len()
        + meta.namespace.len()
        + meta.note.len()
        + (meta.total_bytes as usize)
        + snap.entries.len() * 8
        + SNAPSHOT_TRAILER_LEN;
    let mut buf = Vec::with_capacity(est_size);
    buf.extend_from_slice(SNAPSHOT_MAGIC);
    buf.extend_from_slice(&SNAPSHOT_FORMAT_VERSION.to_le_bytes());
    buf.extend_from_slice(&meta.revision.to_le_bytes());
    buf.extend_from_slice(&meta.created_at_unix_ms.to_le_bytes());
    buf.extend_from_slice(&meta.total_bytes.to_le_bytes());
    buf.extend_from_slice(&(snap.entries.len() as u64).to_le_bytes());

    write_len_bytes(&mut buf, meta.name.as_bytes())?;
    write_len_bytes(&mut buf, meta.prefix.as_bytes())?;
    write_len_bytes(&mut buf, meta.namespace.as_bytes())?;
    write_len_bytes(&mut buf, meta.note.as_bytes())?;

    for (k, v) in &snap.entries {
        write_len_bytes(&mut buf, k)?;
        write_len_bytes(&mut buf, v)?;
    }

    let crc = crc32fast::hash(&buf);
    let digest: [u8; 32] = Sha256::digest(&buf).into();
    let sha_hex = hex_encode_32(&digest);

    buf.extend_from_slice(&crc.to_le_bytes());
    buf.extend_from_slice(&digest);

    Ok((Bytes::from(buf), crc, sha_hex))
}

fn write_len_bytes(buf: &mut Vec<u8>, data: &[u8]) -> Result<(), StoreError> {
    let len = u32::try_from(data.len())
        .map_err(|_| StoreError::CorruptSnapshot("entry exceeds u32 length".to_string()))?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(data);
    Ok(())
}

fn read_u32(slice: &mut &[u8]) -> Result<u32, StoreError> {
    if slice.len() < 4 {
        return Err(StoreError::CorruptSnapshot(
            "unexpected EOF reading u32".to_string(),
        ));
    }
    let val = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
    *slice = &slice[4..];
    Ok(val)
}

fn read_u64(slice: &mut &[u8]) -> Result<u64, StoreError> {
    if slice.len() < 8 {
        return Err(StoreError::CorruptSnapshot(
            "unexpected EOF reading u64".to_string(),
        ));
    }
    let val = u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]);
    *slice = &slice[8..];
    Ok(val)
}

fn read_len_bytes<'a>(slice: &mut &'a [u8]) -> Result<&'a [u8], StoreError> {
    let len = read_u32(slice)? as usize;
    if slice.len() < len {
        return Err(StoreError::CorruptSnapshot(
            "unexpected EOF reading bytes".to_string(),
        ));
    }
    let out = &slice[..len];
    *slice = &slice[len..];
    Ok(out)
}

fn verify_and_split_trailer(bytes: &[u8]) -> Result<(&[u8], u32, String), StoreError> {
    if bytes.len() < 8 + SNAPSHOT_TRAILER_LEN {
        return Err(StoreError::CorruptSnapshot(
            "snapshot payload truncated before integrity trailer".to_string(),
        ));
    }
    let split_at = bytes.len() - SNAPSHOT_TRAILER_LEN;
    let body = &bytes[..split_at];
    let trailer = &bytes[split_at..];

    let stored_crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let computed_crc = crc32fast::hash(body);
    if stored_crc != computed_crc {
        return Err(StoreError::CorruptSnapshot(format!(
            "CRC32 mismatch: expected {stored_crc:#010x}, got {computed_crc:#010x}"
        )));
    }

    let stored_sha = &trailer[4..36];
    let computed_sha: [u8; 32] = Sha256::digest(body).into();
    if stored_sha != computed_sha.as_slice() {
        return Err(StoreError::CorruptSnapshot(
            "SHA-256 digest mismatch".to_string(),
        ));
    }

    Ok((body, stored_crc, hex_encode_32(&computed_sha)))
}

fn decode_meta(bytes: &[u8]) -> Result<(NamedSnapshotMeta, &[u8]), StoreError> {
    let (mut slice, crc32, sha256) = verify_and_split_trailer(bytes)?;
    if &slice[..4] != SNAPSHOT_MAGIC {
        return Err(StoreError::CorruptSnapshot(
            "invalid snapshot magic".to_string(),
        ));
    }
    slice = &slice[4..];
    let version = read_u32(&mut slice)?;
    if version != SNAPSHOT_FORMAT_VERSION {
        return Err(StoreError::CorruptSnapshot(format!(
            "unsupported snapshot version {version}"
        )));
    }
    let revision = read_u64(&mut slice)?;
    let created_at_unix_ms = read_u64(&mut slice)?;
    let total_bytes = read_u64(&mut slice)?;
    let key_count = read_u64(&mut slice)? as usize;
    let name = std::str::from_utf8(read_len_bytes(&mut slice)?)
        .map_err(|_| StoreError::CorruptSnapshot("invalid utf8 in snapshot name".to_string()))?
        .to_string();
    let prefix = std::str::from_utf8(read_len_bytes(&mut slice)?)
        .map_err(|_| StoreError::CorruptSnapshot("invalid utf8 in snapshot prefix".to_string()))?
        .to_string();
    let namespace = std::str::from_utf8(read_len_bytes(&mut slice)?)
        .map_err(|_| StoreError::CorruptSnapshot("invalid utf8 in snapshot namespace".to_string()))?
        .to_string();
    let note = std::str::from_utf8(read_len_bytes(&mut slice)?)
        .map_err(|_| StoreError::CorruptSnapshot("invalid utf8 in snapshot note".to_string()))?
        .to_string();

    let meta = NamedSnapshotMeta {
        name,
        revision,
        created_at_unix_ms,
        prefix,
        namespace,
        note,
        key_count,
        total_bytes,
        crc32,
        sha256,
    };
    Ok((meta, slice))
}

fn decode_snapshot(bytes: &[u8]) -> Result<NamedSnapshot, StoreError> {
    let (meta, mut rest) = decode_meta(bytes)?;
    let mut entries = BTreeMap::new();
    let mut actual_bytes = 0u64;
    for _ in 0..meta.key_count {
        let k = read_len_bytes(&mut rest)?.to_vec();
        let v = read_len_bytes(&mut rest)?.to_vec();
        actual_bytes = actual_bytes.saturating_add((k.len() + v.len()) as u64);
        entries.insert(k, v);
    }
    if !rest.is_empty() {
        return Err(StoreError::CorruptSnapshot(
            "trailing bytes in snapshot payload".to_string(),
        ));
    }
    if entries.len() != meta.key_count {
        return Err(StoreError::CorruptSnapshot(
            "duplicate keys in snapshot payload".to_string(),
        ));
    }
    if actual_bytes != meta.total_bytes {
        return Err(StoreError::CorruptSnapshot(format!(
            "total_bytes mismatch: header {}, payload {actual_bytes}",
            meta.total_bytes
        )));
    }
    Ok(NamedSnapshot { meta, entries })
}

impl Store {
    /// Captures a consistent point-in-time map of all live keys matching `prefix` or `namespace`,
    /// always excluding internal `snapshots/` metadata keys.
    fn capture_live_state(
        &self,
        prefix: &[u8],
        namespace: &str,
    ) -> (u64, BTreeMap<Vec<u8>, Vec<u8>>) {
        let capture_rev = self.revision.0.load(Ordering::Acquire);
        let mut entries = BTreeMap::new();

        for shard_lock in &self.shards {
            let shard = shard_lock.0.read();
            for (k, slot) in shard.iter() {
                if !key_matches_scope(k, prefix, namespace) {
                    continue;
                }
                let entry_opt = if self.keep_history {
                    if let Some(cur) = &slot.current
                        && cur.mod_revision <= capture_rev
                    {
                        Some(cur)
                    } else {
                        let pos = slot.history.partition_point(|v| v.revision <= capture_rev);
                        if pos > 0 {
                            slot.history[pos - 1].entry.as_ref()
                        } else {
                            None
                        }
                    }
                } else {
                    slot.current.as_ref()
                };

                if let Some(e) = entry_opt {
                    entries.insert(e.key.to_vec(), e.value.to_vec());
                }
            }
        }

        (capture_rev, entries)
    }

    fn load_named_snapshot(&self, name: &str) -> Result<NamedSnapshot, StoreError> {
        validate_snapshot_name(name)?;
        let key = snapshot_storage_key(name);
        let entry = self
            .get(&key)
            .ok_or_else(|| StoreError::SnapshotNotFound(name.to_string()))?;
        match decode_snapshot(&entry.value) {
            Ok(snap) => Ok(snap),
            Err(err @ StoreError::CorruptSnapshot(_)) => {
                self.rollback_metrics
                    .integrity_failures
                    .fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Saves a named point-in-time snapshot of live keys (optionally scoped to `prefix`),
    /// excluding internal `snapshots/` keys.
    pub fn save_named_snapshot(
        &self,
        name: &str,
        prefix: Option<&str>,
        note: Option<&str>,
    ) -> Result<NamedSnapshotMeta, StoreError> {
        self.save_named_snapshot_scoped(name, prefix, None, note)
    }

    /// Saves a named point-in-time snapshot of live keys scoped by optional `prefix` OR
    /// optional Kubernetes `namespace`, excluding internal `snapshots/` keys.
    pub fn save_named_snapshot_scoped(
        &self,
        name: &str,
        prefix: Option<&str>,
        namespace: Option<&str>,
        note: Option<&str>,
    ) -> Result<NamedSnapshotMeta, StoreError> {
        validate_snapshot_name(name)?;
        let prefix_str = prefix.unwrap_or("");
        let namespace_str = namespace.unwrap_or("");
        if !prefix_str.is_empty() && !namespace_str.is_empty() {
            return Err(StoreError::ConflictingSnapshotScope);
        }
        validate_snapshot_prefix(prefix_str)?;
        validate_snapshot_namespace(namespace_str)?;

        let storage_key = snapshot_storage_key(name);
        if self.get(&storage_key).is_some() {
            return Err(StoreError::SnapshotAlreadyExists(name.to_string()));
        }

        let (capture_rev, entries) = self.capture_live_state(prefix_str.as_bytes(), namespace_str);
        let total_bytes: u64 = entries
            .iter()
            .map(|(k, v)| (k.len() + v.len()) as u64)
            .sum();
        let mut meta = NamedSnapshotMeta {
            name: name.to_string(),
            revision: capture_rev,
            created_at_unix_ms: now_unix_ms(),
            prefix: prefix_str.to_string(),
            namespace: namespace_str.to_string(),
            note: note.unwrap_or("").to_string(),
            key_count: entries.len(),
            total_bytes,
            crc32: 0,
            sha256: String::new(),
        };
        let (payload, crc32, sha256) = encode_snapshot(&NamedSnapshot {
            meta: meta.clone(),
            entries,
        })?;
        meta.crc32 = crc32;
        meta.sha256 = sha256;

        let receipt = self.put(Bytes::from(storage_key), payload)?;
        self.wait_durable_blocking(receipt.revision)?;
        self.rollback_metrics
            .snapshots_saved
            .fetch_add(1, Ordering::Relaxed);
        Ok(meta)
    }

    /// Inspects and cryptographically verifies (CRC32 + SHA-256) a named rollback snapshot.
    pub fn inspect_named_snapshot(&self, name: &str) -> Result<NamedSnapshotMeta, StoreError> {
        let snap = self.load_named_snapshot(name)?;
        Ok(snap.meta)
    }

    /// Lists all named rollback snapshots ordered chronologically by creation time.
    pub fn list_named_snapshots(&self) -> Result<Vec<NamedSnapshotMeta>, StoreError> {
        let raw_entries = self.list_prefix(ROLLBACK_SNAPSHOT_PREFIX);
        let mut metas = Vec::with_capacity(raw_entries.len());
        for entry in raw_entries {
            let (meta, _) = match decode_meta(&entry.value) {
                Ok(v) => v,
                Err(err @ StoreError::CorruptSnapshot(_)) => {
                    self.rollback_metrics
                        .integrity_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(err);
                }
                Err(err) => return Err(err),
            };
            metas.push(meta);
        }
        metas.sort_by(|a, b| {
            a.created_at_unix_ms
                .cmp(&b.created_at_unix_ms)
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(metas)
    }

    /// Computes the exact diff between current live state and the named snapshot.
    pub fn diff_named_snapshot(&self, name: &str) -> Result<RollbackDiff, StoreError> {
        let snap = self.load_named_snapshot(name)?;
        let (current_revision, current) =
            self.capture_live_state(snap.meta.prefix.as_bytes(), &snap.meta.namespace);

        let mut added = Vec::new();
        let mut modified = Vec::new();
        let mut deleted = Vec::new();
        let mut unchanged_count = 0usize;

        for (k, snap_val) in &snap.entries {
            match current.get(k) {
                None => deleted.push(String::from_utf8_lossy(k).into_owned()),
                Some(cur_val) if cur_val != snap_val => {
                    modified.push(String::from_utf8_lossy(k).into_owned());
                }
                Some(_) => unchanged_count += 1,
            }
        }
        for k in current.keys() {
            if !snap.entries.contains_key(k) {
                added.push(String::from_utf8_lossy(k).into_owned());
            }
        }

        Ok(RollbackDiff {
            snapshot_name: snap.meta.name,
            snapshot_revision: snap.meta.revision,
            current_revision,
            prefix: snap.meta.prefix,
            namespace: snap.meta.namespace,
            added,
            modified,
            deleted,
            unchanged_count,
        })
    }

    /// Atomically restores live state to the named snapshot by applying the exact delta.
    /// Advances store revisions monotonically, emits watch events for all mutated keys,
    /// preserves `snapshots/` history, and automatically creates a `pre-rollback-<ts>`
    /// safety snapshot unless `opts.no_backup` is set.
    pub fn apply_named_snapshot(
        &self,
        name: &str,
        opts: RollbackApplyOptions,
    ) -> Result<RollbackApplyResult, StoreError> {
        match self.apply_named_snapshot_inner(name, opts) {
            Ok(res) => {
                if res.dry_run {
                    self.rollback_metrics
                        .applies_dry_run
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.rollback_metrics
                        .applies_success
                        .fetch_add(1, Ordering::Relaxed);
                    self.rollback_metrics
                        .keys_restored_put
                        .fetch_add(res.restored_puts as u64, Ordering::Relaxed);
                    self.rollback_metrics
                        .keys_restored_delete
                        .fetch_add(res.restored_deletes as u64, Ordering::Relaxed);
                }
                Ok(res)
            }
            Err(err) => {
                self.rollback_metrics
                    .applies_error
                    .fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
        }
    }

    fn apply_named_snapshot_inner(
        &self,
        name: &str,
        opts: RollbackApplyOptions,
    ) -> Result<RollbackApplyResult, StoreError> {
        let started = Instant::now();
        let snap = self.load_named_snapshot(name)?;

        if opts.dry_run {
            let (current_rev, current) =
                self.capture_live_state(snap.meta.prefix.as_bytes(), &snap.meta.namespace);
            let mut modified_restored = 0usize;
            let mut deleted_recreated = 0usize;
            let mut added_deleted = 0usize;
            let mut unchanged_count = 0usize;

            for (k, snap_val) in &snap.entries {
                match current.get(k) {
                    None => deleted_recreated += 1,
                    Some(cur_val) if cur_val != snap_val => modified_restored += 1,
                    Some(_) => unchanged_count += 1,
                }
            }
            for k in current.keys() {
                if !snap.entries.contains_key(k) {
                    added_deleted += 1;
                }
            }

            return Ok(RollbackApplyResult {
                snapshot_name: snap.meta.name,
                snapshot_revision: snap.meta.revision,
                dry_run: true,
                backup_snapshot: None,
                restored_puts: modified_restored + deleted_recreated,
                restored_deletes: added_deleted,
                modified_restored,
                deleted_recreated,
                added_deleted,
                unchanged_count,
                revision_before: current_rev,
                revision_after: current_rev,
                elapsed_us: started.elapsed().as_micros() as u64,
            });
        }

        let _guard = self
            .rollback_lock
            .get_or_init(|| parking_lot::Mutex::new(()))
            .lock();

        // Reload after acquiring lock in case snapshot was deleted or mutated concurrently.
        let snap = self.load_named_snapshot(name)?;
        let revision_before = self.current_revision();

        let backup_snapshot = if !opts.no_backup {
            let base = format!("pre-rollback-{}", now_unix_ms());
            let mut candidate = base.clone();
            let mut suffix = 1u32;
            while self.get(&snapshot_storage_key(&candidate)).is_some() {
                candidate = format!("{base}-{suffix}");
                suffix += 1;
            }
            let note = format!("automatic safety backup before rollback to '{name}'");
            let prefix_opt = if snap.meta.prefix.is_empty() {
                None
            } else {
                Some(snap.meta.prefix.as_str())
            };
            let ns_opt = if snap.meta.namespace.is_empty() {
                None
            } else {
                Some(snap.meta.namespace.as_str())
            };
            self.save_named_snapshot_scoped(&candidate, prefix_opt, ns_opt, Some(&note))?;
            Some(candidate)
        } else {
            None
        };

        let (_, current) =
            self.capture_live_state(snap.meta.prefix.as_bytes(), &snap.meta.namespace);
        let mut modified_restored = 0usize;
        let mut deleted_recreated = 0usize;
        let mut added_deleted = 0usize;
        let mut unchanged_count = 0usize;
        let mut last_rev: Option<u64> = None;

        for (k, snap_val) in &snap.entries {
            match current.get(k) {
                None => {
                    let receipt =
                        self.put(Bytes::copy_from_slice(k), Bytes::copy_from_slice(snap_val))?;
                    last_rev = Some(receipt.revision);
                    deleted_recreated += 1;
                }
                Some(cur_val) if cur_val != snap_val => {
                    let receipt =
                        self.put(Bytes::copy_from_slice(k), Bytes::copy_from_slice(snap_val))?;
                    last_rev = Some(receipt.revision);
                    modified_restored += 1;
                }
                Some(_) => {
                    unchanged_count += 1;
                }
            }
        }

        for k in current.keys() {
            if !snap.entries.contains_key(k)
                && let Some(receipt) = self.delete(k)?
            {
                last_rev = Some(receipt.revision);
                added_deleted += 1;
            }
        }

        if let Some(rev) = last_rev {
            self.wait_durable_blocking(rev)?;
        }

        let revision_after = self.current_revision();
        Ok(RollbackApplyResult {
            snapshot_name: snap.meta.name,
            snapshot_revision: snap.meta.revision,
            dry_run: false,
            backup_snapshot,
            restored_puts: modified_restored + deleted_recreated,
            restored_deletes: added_deleted,
            modified_restored,
            deleted_recreated,
            added_deleted,
            unchanged_count,
            revision_before,
            revision_after,
            elapsed_us: started.elapsed().as_micros() as u64,
        })
    }

    /// Deletes a named rollback snapshot. Returns `true` if it existed and was removed.
    pub fn delete_named_snapshot(&self, name: &str) -> Result<bool, StoreError> {
        validate_snapshot_name(name)?;
        let key = snapshot_storage_key(name);
        match self.delete(&key)? {
            Some(receipt) => {
                self.wait_durable_blocking(receipt.revision)?;
                self.rollback_metrics
                    .snapshots_deleted
                    .fetch_add(1, Ordering::Relaxed);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Renders Prometheus text exposition metrics for named snapshots and atomic rollback.
    pub fn render_rollback_prometheus_metrics(&self) -> String {
        let stored_count = self.list_prefix(ROLLBACK_SNAPSHOT_PREFIX).len();
        self.rollback_metrics.render_prometheus(stored_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{StoreConfig, WatchEventKind};
    use tempfile::TempDir;

    #[test]
    fn save_list_inspect_diff_apply_and_undo_via_safety_backup() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        store
            .put(Bytes::from_static(b"pods/web-1"), Bytes::from_static(b"v1"))
            .unwrap();
        store
            .put(Bytes::from_static(b"pods/api-1"), Bytes::from_static(b"v1"))
            .unwrap();
        store
            .put(
                Bytes::from_static(b"config/db"),
                Bytes::from_static(b"primary"),
            )
            .unwrap();

        let meta = store
            .save_named_snapshot("before-upgrade", None, Some("pre v2 deploy"))
            .unwrap();
        assert_eq!(meta.name, "before-upgrade");
        assert_eq!(meta.key_count, 3);
        assert_eq!(meta.note, "pre v2 deploy");
        assert_eq!(meta.sha256.len(), 64);
        assert_ne!(meta.crc32, 0);

        // Inspect verifies CRC32 + SHA-256 and returns identical metadata.
        let inspected = store.inspect_named_snapshot("before-upgrade").unwrap();
        assert_eq!(inspected, meta);

        // Mutate state: modify 1, delete 1, add 1, leave 1 unchanged.
        store
            .put(
                Bytes::from_static(b"pods/web-1"),
                Bytes::from_static(b"v2-broken"),
            )
            .unwrap();
        store.delete(b"pods/api-1").unwrap();
        store
            .put(
                Bytes::from_static(b"pods/canary-1"),
                Bytes::from_static(b"bad"),
            )
            .unwrap();

        let diff = store.diff_named_snapshot("before-upgrade").unwrap();
        assert_eq!(diff.added, vec!["pods/canary-1"]);
        assert_eq!(diff.modified, vec!["pods/web-1"]);
        assert_eq!(diff.deleted, vec!["pods/api-1"]);
        assert_eq!(diff.unchanged_count, 1);

        // Dry-run does not change state or revision.
        let rev_before_dry = store.current_revision();
        let dry = store
            .apply_named_snapshot(
                "before-upgrade",
                RollbackApplyOptions {
                    dry_run: true,
                    no_backup: false,
                },
            )
            .unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.restored_puts, 2);
        assert_eq!(dry.restored_deletes, 1);
        assert_eq!(dry.unchanged_count, 1);
        assert_eq!(store.current_revision(), rev_before_dry);
        assert_eq!(
            store.get(b"pods/web-1").unwrap().value,
            Bytes::from_static(b"v2-broken")
        );

        // Attach a watcher before applying rollback to verify watch event emission.
        let mut watch = store.watch(Bytes::from_static(b"pods/"));
        let res = store
            .apply_named_snapshot("before-upgrade", RollbackApplyOptions::default())
            .unwrap();
        assert!(!res.dry_run);
        assert!(res.revision_after > res.revision_before);
        assert_eq!(res.modified_restored, 1);
        assert_eq!(res.deleted_recreated, 1);
        assert_eq!(res.added_deleted, 1);
        assert_eq!(res.unchanged_count, 1);
        let safety_name = res.backup_snapshot.expect("safety backup created");
        assert!(safety_name.starts_with("pre-rollback-"));

        // Verify live state matches snapshot.
        assert_eq!(
            store.get(b"pods/web-1").unwrap().value,
            Bytes::from_static(b"v1")
        );
        assert_eq!(
            store.get(b"pods/api-1").unwrap().value,
            Bytes::from_static(b"v1")
        );
        assert!(store.get(b"pods/canary-1").is_none());
        assert_eq!(
            store.get(b"config/db").unwrap().value,
            Bytes::from_static(b"primary")
        );

        // Verify watch events were emitted with strictly monotonic revisions.
        let mut seen = Vec::new();
        while let Ok(Some(ev)) = watch.try_recv() {
            seen.push(ev);
        }
        assert_eq!(seen.len(), 3);
        for w in seen.windows(2) {
            assert!(w[1].revision > w[0].revision);
        }
        assert!(
            seen.iter().any(
                |e| e.key == Bytes::from_static(b"pods/web-1") && e.kind == WatchEventKind::Put
            )
        );
        assert!(
            seen.iter().any(
                |e| e.key == Bytes::from_static(b"pods/api-1") && e.kind == WatchEventKind::Put
            )
        );
        assert!(
            seen.iter()
                .any(|e| e.key == Bytes::from_static(b"pods/canary-1")
                    && e.kind == WatchEventKind::Delete)
        );

        // Rollback of a rollback using the automatic safety snapshot restores v2-broken state.
        let undo = store
            .apply_named_snapshot(
                &safety_name,
                RollbackApplyOptions {
                    dry_run: false,
                    no_backup: true,
                },
            )
            .unwrap();
        assert!(undo.revision_after > res.revision_after);
        assert_eq!(
            store.get(b"pods/web-1").unwrap().value,
            Bytes::from_static(b"v2-broken")
        );
        assert!(store.get(b"pods/api-1").is_none());
        assert_eq!(
            store.get(b"pods/canary-1").unwrap().value,
            Bytes::from_static(b"bad")
        );

        // Delete snapshots and verify Prometheus metrics.
        assert!(store.delete_named_snapshot(&safety_name).unwrap());
        assert!(!store.delete_named_snapshot("does-not-exist").unwrap());
        let prom = store.render_rollback_prometheus_metrics();
        assert!(prom.contains("tachyk_rollback_snapshots_saved_total 2"));
        assert!(prom.contains("tachyk_rollback_snapshots_deleted_total 1"));
        assert!(prom.contains("tachyk_rollback_applies_total{result=\"success\"} 2"));
        assert!(prom.contains("tachyk_rollback_applies_total{result=\"dry_run\"} 1"));
        assert!(prom.contains("tachyk_rollback_snapshots_stored 1"));
    }

    #[test]
    fn namespace_and_prefix_scoping_isolate_other_keys() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        store
            .put(
                Bytes::from_static(b"k8s/v1/pods/prod/web"),
                Bytes::from_static(b"v1"),
            )
            .unwrap();
        store
            .put(
                Bytes::from_static(b"k8s/apps/v1/deployments/prod/web"),
                Bytes::from_static(b"replicas=3"),
            )
            .unwrap();
        store
            .put(
                Bytes::from_static(b"k8s/v1/pods/staging/web"),
                Bytes::from_static(b"staging-v1"),
            )
            .unwrap();

        let meta = store
            .save_named_snapshot_scoped("prod-v1", None, Some("prod"), Some("prod only"))
            .unwrap();
        assert_eq!(meta.namespace, "prod");
        assert_eq!(meta.key_count, 2);

        // Mutate both prod and staging.
        store
            .put(
                Bytes::from_static(b"k8s/v1/pods/prod/web"),
                Bytes::from_static(b"v2-bad"),
            )
            .unwrap();
        store
            .put(
                Bytes::from_static(b"k8s/v1/pods/staging/web"),
                Bytes::from_static(b"staging-v2"),
            )
            .unwrap();

        let diff = store.diff_named_snapshot("prod-v1").unwrap();
        assert_eq!(diff.namespace, "prod");
        assert_eq!(diff.modified, vec!["k8s/v1/pods/prod/web"]);
        assert!(diff.added.is_empty());

        store
            .apply_named_snapshot(
                "prod-v1",
                RollbackApplyOptions {
                    dry_run: false,
                    no_backup: true,
                },
            )
            .unwrap();

        // Prod rolled back, staging untouched.
        assert_eq!(
            store.get(b"k8s/v1/pods/prod/web").unwrap().value,
            Bytes::from_static(b"v1")
        );
        assert_eq!(
            store.get(b"k8s/v1/pods/staging/web").unwrap().value,
            Bytes::from_static(b"staging-v2")
        );
    }

    #[test]
    fn corrupted_snapshot_is_rejected_and_increments_metric() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        store
            .put(Bytes::from_static(b"k/1"), Bytes::from_static(b"good"))
            .unwrap();
        store
            .save_named_snapshot("clean", None, Some("integrity test"))
            .unwrap();

        // Tamper with a single byte inside the stored snapshot payload.
        let key = snapshot_storage_key("clean");
        let mut raw = store.get(&key).unwrap().value.to_vec();
        let mid = raw.len() / 2;
        raw[mid] ^= 0xFF;
        store.put(Bytes::from(key), Bytes::from(raw)).unwrap();

        let err = store.inspect_named_snapshot("clean").unwrap_err();
        assert!(matches!(err, StoreError::CorruptSnapshot(_)));
        let err_apply = store
            .apply_named_snapshot("clean", RollbackApplyOptions::default())
            .unwrap_err();
        assert!(matches!(err_apply, StoreError::CorruptSnapshot(_)));

        let prom = store.render_rollback_prometheus_metrics();
        assert!(prom.contains("tachyk_rollback_integrity_failures_total 2"));
        assert!(prom.contains("tachyk_rollback_applies_total{result=\"error\"} 1"));
    }

    #[test]
    fn validation_rejects_invalid_names_prefixes_namespaces_and_conflicts() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        assert!(matches!(
            store.save_named_snapshot("../evil", None, None),
            Err(StoreError::InvalidSnapshotName(_))
        ));
        assert!(matches!(
            store.save_named_snapshot(".hidden", None, None),
            Err(StoreError::InvalidSnapshotName(_))
        ));
        assert!(matches!(
            store.save_named_snapshot("bad", Some("snapshots/"), None),
            Err(StoreError::InvalidSnapshotPrefix(_))
        ));
        assert!(matches!(
            store.save_named_snapshot_scoped("bad-ns", None, Some("Bad_NS"), None),
            Err(StoreError::InvalidSnapshotNamespace(_))
        ));
        assert!(matches!(
            store.save_named_snapshot_scoped("both", Some("k8s/"), Some("prod"), None),
            Err(StoreError::ConflictingSnapshotScope)
        ));
    }
}
