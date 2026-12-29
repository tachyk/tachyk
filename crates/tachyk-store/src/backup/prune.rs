//! Policy-based backup pruning with tiered retention, dry-run, Object Lock
//! awareness, and PITR archive (snapshot + WAL segment) retention.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::retention::{
    KeepReason, RetentionCandidate, RetentionPolicy, parse_utc_timestamp,
    timestamp_from_backup_name,
};
use super::s3::{S3Client, S3Location};
use super::{BackupError, BackupTarget, is_backup_filename};

/// Options for [`prune_backups_with_policy`].
#[derive(Debug, Clone, Default)]
pub struct PruneOptions {
    pub policy: RetentionPolicy,
    /// Report what would be deleted without deleting anything.
    pub dry_run: bool,
}

/// A backup that was kept, with the rules that kept it.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KeptBackup {
    pub location: String,
    pub reasons: Vec<KeepReason>,
}

/// A backup that was not deleted because it is protected by Object Lock.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LockedBackup {
    pub location: String,
    pub mode: Option<String>,
    pub retain_until: Option<String>,
    pub legal_hold: bool,
}

/// Result summary returned after pruning old backups.
#[derive(Debug, Clone, Serialize)]
pub struct PruneSummary {
    pub kept: usize,
    pub deleted: usize,
    pub deleted_locations: Vec<String>,
    /// Archive kind: `archive` or `pitr`.
    pub kind: String,
    pub dry_run: bool,
    pub policy: RetentionPolicy,
    pub kept_backups: Vec<KeptBackup>,
    /// PITR WAL segments kept because a retained snapshot needs them.
    pub kept_segments: Vec<String>,
    /// PITR WAL segments deleted (or that would be deleted in dry-run).
    pub deleted_segments: Vec<String>,
    /// Backups or segments skipped because Object Lock protects them.
    pub skipped_locked: Vec<LockedBackup>,
}

impl PruneSummary {
    fn new(kind: &str, opts: &PruneOptions) -> Self {
        Self {
            kept: 0,
            deleted: 0,
            deleted_locations: Vec::new(),
            kind: kind.to_string(),
            dry_run: opts.dry_run,
            policy: opts.policy,
            kept_backups: Vec::new(),
            kept_segments: Vec::new(),
            deleted_segments: Vec::new(),
            skipped_locked: Vec::new(),
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn system_time_unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Prunes backups according to the retention policy in `opts`.
///
/// Detects PITR archives (a `manifest.json` catalog next to `snapshots/` and
/// `segments/`) and otherwise prunes `tachyk backup create` archives.
pub async fn prune_backups_with_policy(
    target: &BackupTarget,
    opts: &PruneOptions,
    s3_client: Option<&S3Client>,
) -> Result<PruneSummary, BackupError> {
    opts.policy.validate()?;
    if let Some(pitr) = PitrLocation::detect(target, s3_client).await? {
        return prune_pitr(&pitr, opts, s3_client).await;
    }
    prune_archives(target, opts, s3_client).await
}

struct ArchiveEntry {
    location: String,
    /// Object key (S3) or path (local).
    key: String,
    timestamp: u64,
}

async fn list_archive_entries(
    target: &BackupTarget,
    s3_client: Option<&S3Client>,
) -> Result<Vec<ArchiveEntry>, BackupError> {
    let mut out = Vec::new();
    match target {
        BackupTarget::Local(dir) => {
            if !dir.exists() {
                return Ok(out);
            }
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if !is_backup_filename(&name) {
                    continue;
                }
                let mtime = system_time_unix(entry.metadata()?.modified().unwrap_or(UNIX_EPOCH));
                out.push(ArchiveEntry {
                    location: path.display().to_string(),
                    key: path.display().to_string(),
                    timestamp: timestamp_from_backup_name(&name).unwrap_or(mtime),
                });
            }
        }
        BackupTarget::S3(loc) => {
            let client = s3_client.ok_or_else(|| {
                BackupError::S3("S3 client is required for s3:// prune target".into())
            })?;
            for o in client.list_objects(&loc.bucket, &loc.key).await? {
                if !is_backup_filename(&o.key) {
                    continue;
                }
                let name = o.key.rsplit('/').next().unwrap_or(&o.key);
                let ts = timestamp_from_backup_name(name)
                    .or_else(|| parse_utc_timestamp(&o.last_modified))
                    .unwrap_or(0);
                out.push(ArchiveEntry {
                    location: format!("s3://{}/{}", loc.bucket, o.key),
                    key: o.key,
                    timestamp: ts,
                });
            }
        }
    }
    Ok(out)
}

async fn locked_object(
    client: &S3Client,
    bucket: &str,
    key: &str,
    location: &str,
    now: u64,
) -> Result<Option<LockedBackup>, BackupError> {
    let status = client.object_lock_status(bucket, key).await?;
    if status.is_locked_at(now) {
        Ok(Some(LockedBackup {
            location: location.to_string(),
            mode: status.mode,
            retain_until: status.retain_until,
            legal_hold: status.legal_hold,
        }))
    } else {
        Ok(None)
    }
}

async fn prune_archives(
    target: &BackupTarget,
    opts: &PruneOptions,
    s3_client: Option<&S3Client>,
) -> Result<PruneSummary, BackupError> {
    let entries = list_archive_entries(target, s3_client).await?;
    let candidates: Vec<RetentionCandidate> = entries
        .iter()
        .map(|e| RetentionCandidate {
            id: e.key.clone(),
            timestamp_unix_secs: e.timestamp,
        })
        .collect();
    let decisions = super::retention::evaluate_retention(&candidates, &opts.policy);
    let mut summary = PruneSummary::new("archive", opts);

    let lock_aware = match (target, s3_client) {
        (BackupTarget::S3(loc), Some(client)) => {
            client.bucket_object_lock_enabled(&loc.bucket).await?
        }
        _ => false,
    };
    let now = now_unix_secs();

    for d in &decisions {
        let entry = entries
            .iter()
            .find(|e| e.key == d.id)
            .expect("decision id comes from entries");
        if d.keep {
            summary.kept_backups.push(KeptBackup {
                location: entry.location.clone(),
                reasons: d.reasons.clone(),
            });
            continue;
        }
        match target {
            BackupTarget::Local(_) => {
                if !opts.dry_run {
                    fs::remove_file(&entry.key)?;
                }
                summary.deleted_locations.push(entry.location.clone());
            }
            BackupTarget::S3(loc) => {
                let client = s3_client.expect("S3 client checked while listing");
                if lock_aware
                    && let Some(locked) =
                        locked_object(client, &loc.bucket, &entry.key, &entry.location, now).await?
                {
                    summary.skipped_locked.push(locked);
                    continue;
                }
                if !opts.dry_run {
                    client.delete_object(&loc.bucket, &entry.key).await?;
                }
                summary.deleted_locations.push(entry.location.clone());
            }
        }
    }
    summary.kept = summary.kept_backups.len();
    summary.deleted = summary.deleted_locations.len();
    Ok(summary)
}

// PITR archives

enum PitrLocation {
    Local(PathBuf),
    S3(S3Location),
}

impl PitrLocation {
    async fn detect(
        target: &BackupTarget,
        s3_client: Option<&S3Client>,
    ) -> Result<Option<Self>, BackupError> {
        match target {
            BackupTarget::Local(path) => {
                let raw = path.to_string_lossy();
                let dir = PathBuf::from(raw.strip_prefix("file://").unwrap_or(&raw));
                if !dir.is_dir() {
                    return Ok(None);
                }
                let manifest = dir.join("manifest.json");
                if manifest.is_file()
                    && looks_like_pitr_manifest(&fs::read(&manifest)?)
                    && (dir.join("snapshots").is_dir() || dir.join("segments").is_dir())
                {
                    return Ok(Some(Self::Local(dir)));
                }
                Ok(None)
            }
            BackupTarget::S3(loc) => {
                let client = s3_client.ok_or_else(|| {
                    BackupError::S3("S3 client is required for s3:// prune target".into())
                })?;
                let key = pitr_key(&loc.key, "manifest.json");
                match client.get_object(&loc.bucket, &key).await {
                    Ok(bytes) if looks_like_pitr_manifest(&bytes) => {
                        Ok(Some(Self::S3(loc.clone())))
                    }
                    _ => Ok(None),
                }
            }
        }
    }
}

fn looks_like_pitr_manifest(bytes: &[u8]) -> bool {
    serde_json::from_slice::<tachyk_wal::pitr::BackupManifest>(bytes)
        .map(|m| m.version > 0)
        .unwrap_or(false)
}

fn pitr_key(prefix: &str, key: &str) -> String {
    let prefix = prefix.trim_matches('/');
    if prefix.is_empty() {
        key.to_string()
    } else {
        format!("{prefix}/{key}")
    }
}

/// Decides which PITR snapshots and WAL segments survive `policy`.
///
/// Snapshots are selected by the retention policy. A WAL segment is kept when
/// any retained snapshot needs it to replay forward, that is when the segment
/// ends after the oldest retained snapshot revision. Segments archived after
/// the newest snapshot also end after it and are kept. When the catalog holds
/// no snapshots at all, the policy is applied to segments directly. When
/// snapshots exist but none is retained, all segments are removed.
pub fn plan_pitr_retention(
    manifest: &tachyk_wal::pitr::BackupManifest,
    policy: &RetentionPolicy,
) -> (
    Vec<super::retention::RetentionDecision>,
    BTreeSet<String>,
    BTreeSet<String>,
) {
    plan_pitr_retention_with_protected(manifest, policy, &BTreeSet::new())
}

/// Like [`plan_pitr_retention`], additionally treating the snapshots in
/// `protected` (for example snapshots that Object Lock keeps alive although the
/// policy would drop them) as retained, so the WAL segments they need to replay
/// forward are kept as well.
pub fn plan_pitr_retention_with_protected(
    manifest: &tachyk_wal::pitr::BackupManifest,
    policy: &RetentionPolicy,
    protected: &BTreeSet<String>,
) -> (
    Vec<super::retention::RetentionDecision>,
    BTreeSet<String>,
    BTreeSet<String>,
) {
    let snap_candidates: Vec<RetentionCandidate> = manifest
        .snapshots
        .iter()
        .map(|s| RetentionCandidate {
            id: s.object_key.clone(),
            timestamp_unix_secs: s.timestamp_unix_secs,
        })
        .collect();
    let decisions = super::retention::evaluate_retention(&snap_candidates, policy);
    let retained_keys: BTreeSet<String> = decisions
        .iter()
        .filter(|d| d.keep)
        .map(|d| d.id.clone())
        .chain(
            manifest
                .snapshots
                .iter()
                .filter(|s| protected.contains(&s.object_key))
                .map(|s| s.object_key.clone()),
        )
        .collect();

    let mut kept_segments = BTreeSet::new();
    let mut deleted_segments = BTreeSet::new();
    if manifest.snapshots.is_empty() {
        let seg_candidates: Vec<RetentionCandidate> = manifest
            .segments
            .iter()
            .map(|s| RetentionCandidate {
                id: s.object_key.clone(),
                timestamp_unix_secs: s.timestamp_unix_secs,
            })
            .collect();
        for d in super::retention::evaluate_retention(&seg_candidates, policy) {
            if d.keep {
                kept_segments.insert(d.id);
            } else {
                deleted_segments.insert(d.id);
            }
        }
        return (decisions, kept_segments, deleted_segments);
    }

    let floor = manifest
        .snapshots
        .iter()
        .filter(|s| retained_keys.contains(&s.object_key))
        .map(|s| s.revision)
        .min();
    for seg in &manifest.segments {
        let needed = match floor {
            Some(floor) => seg.max_revision > floor,
            None => false,
        };
        if needed {
            kept_segments.insert(seg.object_key.clone());
        } else {
            deleted_segments.insert(seg.object_key.clone());
        }
    }
    (decisions, kept_segments, deleted_segments)
}

/// Deletes one PITR object. Returns false when Object Lock protects it.
#[allow(clippy::too_many_arguments)]
async fn remove_pitr_object(
    loc: &PitrLocation,
    s3_client: Option<&S3Client>,
    key: &str,
    location: &str,
    lock_aware: bool,
    now: u64,
    dry_run: bool,
    skipped: &mut Vec<LockedBackup>,
) -> Result<bool, BackupError> {
    match loc {
        PitrLocation::Local(dir) => {
            let path: &Path = &dir.join(key);
            if !dry_run && path.exists() {
                fs::remove_file(path)?;
            }
            Ok(true)
        }
        PitrLocation::S3(s3) => {
            let client = s3_client.expect("S3 client checked during detection");
            let full = pitr_key(&s3.key, key);
            if lock_aware
                && let Some(locked) =
                    locked_object(client, &s3.bucket, &full, location, now).await?
            {
                skipped.push(locked);
                return Ok(false);
            }
            if !dry_run {
                client.delete_object(&s3.bucket, &full).await?;
            }
            Ok(true)
        }
    }
}

async fn prune_pitr(
    loc: &PitrLocation,
    opts: &PruneOptions,
    s3_client: Option<&S3Client>,
) -> Result<PruneSummary, BackupError> {
    let manifest_bytes = match loc {
        PitrLocation::Local(dir) => fs::read(dir.join("manifest.json"))?,
        PitrLocation::S3(s3) => {
            let client = s3_client.expect("S3 client checked during detection");
            client
                .get_object(&s3.bucket, &pitr_key(&s3.key, "manifest.json"))
                .await?
        }
    };
    let mut manifest: tachyk_wal::pitr::BackupManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| BackupError::Archive(format!("invalid PITR manifest.json: {e}")))?;

    let mut summary = PruneSummary::new("pitr", opts);
    let display = |key: &str| -> String {
        match loc {
            PitrLocation::Local(dir) => dir.join(key).display().to_string(),
            PitrLocation::S3(s3) => format!("s3://{}/{}", s3.bucket, pitr_key(&s3.key, key)),
        }
    };

    let lock_aware = match loc {
        PitrLocation::S3(s3) => {
            s3_client
                .expect("S3 client checked during detection")
                .bucket_object_lock_enabled(&s3.bucket)
                .await?
        }
        PitrLocation::Local(_) => false,
    };
    let now = now_unix_secs();

    // Snapshots the policy would drop but Object Lock protects stay in place; find
    // them before planning so the WAL segments they need are kept too.
    let mut locked_snaps: BTreeMap<String, LockedBackup> = BTreeMap::new();
    if let (true, PitrLocation::S3(s3)) = (lock_aware, loc) {
        let client = s3_client.expect("S3 client checked during detection");
        let policy_decisions = super::retention::evaluate_retention(
            &manifest
                .snapshots
                .iter()
                .map(|s| RetentionCandidate {
                    id: s.object_key.clone(),
                    timestamp_unix_secs: s.timestamp_unix_secs,
                })
                .collect::<Vec<_>>(),
            &opts.policy,
        );
        for d in policy_decisions.iter().filter(|d| !d.keep) {
            let full = pitr_key(&s3.key, &d.id);
            if let Some(locked) =
                locked_object(client, &s3.bucket, &full, &display(&d.id), now).await?
            {
                locked_snaps.insert(d.id.clone(), locked);
            }
        }
    }
    let protected: BTreeSet<String> = locked_snaps.keys().cloned().collect();
    let (decisions, kept_segments, deleted_segments) =
        plan_pitr_retention_with_protected(&manifest, &opts.policy, &protected);

    let mut removed_snaps = BTreeSet::new();
    for d in &decisions {
        let location = display(&d.id);
        if d.keep {
            summary.kept_backups.push(KeptBackup {
                location,
                reasons: d.reasons.clone(),
            });
            continue;
        }
        let removed = if let Some(locked) = locked_snaps.remove(&d.id) {
            summary.skipped_locked.push(locked);
            false
        } else {
            let mut skipped = Vec::new();
            let removed = remove_pitr_object(
                loc,
                s3_client,
                &d.id,
                &location,
                lock_aware,
                now,
                opts.dry_run,
                &mut skipped,
            )
            .await?;
            summary.skipped_locked.append(&mut skipped);
            removed
        };
        if removed {
            removed_snaps.insert(d.id.clone());
            summary.deleted_locations.push(location);
        } else {
            // Locked snapshots stay listed in the catalog.
            summary.kept_backups.push(KeptBackup {
                location,
                reasons: Vec::new(),
            });
        }
    }

    let mut removed_segments = BTreeSet::new();
    for key in &kept_segments {
        summary.kept_segments.push(display(key));
    }
    for key in &deleted_segments {
        let location = display(key);
        let mut skipped = Vec::new();
        let removed = remove_pitr_object(
            loc,
            s3_client,
            key,
            &location,
            lock_aware,
            now,
            opts.dry_run,
            &mut skipped,
        )
        .await?;
        summary.skipped_locked.append(&mut skipped);
        if removed {
            removed_segments.insert(key.clone());
            summary.deleted_segments.push(location);
        } else {
            summary.kept_segments.push(location);
        }
    }

    if !opts.dry_run && (!removed_snaps.is_empty() || !removed_segments.is_empty()) {
        manifest
            .snapshots
            .retain(|s| !removed_snaps.contains(&s.object_key));
        manifest
            .segments
            .retain(|s| !removed_segments.contains(&s.object_key));
        let bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| BackupError::Serialization(e.to_string()))?;
        match loc {
            PitrLocation::Local(dir) => {
                let tmp = dir.join("manifest.json.tachyk-prune.tmp");
                fs::write(&tmp, &bytes)?;
                fs::rename(&tmp, dir.join("manifest.json"))?;
            }
            PitrLocation::S3(s3) => {
                let client = s3_client.expect("S3 client checked during detection");
                client
                    .put_object(
                        &s3.bucket,
                        &pitr_key(&s3.key, "manifest.json"),
                        bytes,
                        "application/json",
                    )
                    .await?;
            }
        }
    }

    summary.kept = summary.kept_backups.len();
    summary.deleted = summary.deleted_locations.len();
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tachyk_wal::pitr::{ArchivedSegmentMeta, ArchivedSnapshotMeta, BackupManifest};

    fn snap(key: &str, revision: u64, ts: u64) -> ArchivedSnapshotMeta {
        ArchivedSnapshotMeta {
            revision,
            timestamp_unix_secs: ts,
            crc32: 0,
            bytes: 0,
            object_key: key.to_string(),
        }
    }

    fn seg(key: &str, min: u64, max: u64, ts: u64) -> ArchivedSegmentMeta {
        ArchivedSegmentMeta {
            min_revision: min,
            max_revision: max,
            timestamp_unix_secs: ts,
            crc32: 0,
            bytes: 0,
            object_key: key.to_string(),
        }
    }

    fn catalog() -> BackupManifest {
        let t = |s: &str| super::super::retention::parse_utc_timestamp(s).unwrap();
        BackupManifest {
            version: 1,
            snapshots: vec![
                snap("snapshots/snap-10", 10, t("2026-12-01T00:00:00Z")),
                snap("snapshots/snap-20", 20, t("2026-12-10T00:00:00Z")),
                snap("snapshots/snap-30", 30, t("2026-12-20T00:00:00Z")),
                snap("snapshots/snap-40", 40, t("2026-12-29T00:00:00Z")),
            ],
            segments: vec![
                seg("segments/wal-1-10", 1, 10, t("2026-12-01T00:00:00Z")),
                seg("segments/wal-11-20", 11, 20, t("2026-12-10T00:00:00Z")),
                seg("segments/wal-21-30", 21, 30, t("2026-12-20T00:00:00Z")),
                seg("segments/wal-31-40", 31, 40, t("2026-12-29T00:00:00Z")),
                seg("segments/wal-41-45", 41, 45, t("2026-12-29T06:00:00Z")),
            ],
        }
    }

    #[test]
    fn pitr_keeps_segments_needed_by_oldest_retained_snapshot() {
        let m = catalog();
        let policy = RetentionPolicy {
            keep_last: Some(2),
            ..Default::default()
        };
        let (decisions, kept, deleted) = plan_pitr_retention(&m, &policy);
        let kept_snaps: Vec<&str> = decisions
            .iter()
            .filter(|d| d.keep)
            .map(|d| d.id.as_str())
            .collect();
        assert_eq!(kept_snaps, vec!["snapshots/snap-40", "snapshots/snap-30"]);
        // Oldest retained snapshot is rev 30: segments ending at or before 30 are obsolete.
        assert_eq!(
            kept.iter().map(String::as_str).collect::<Vec<_>>(),
            vec!["segments/wal-31-40", "segments/wal-41-45"]
        );
        assert_eq!(
            deleted.iter().map(String::as_str).collect::<Vec<_>>(),
            vec![
                "segments/wal-1-10",
                "segments/wal-11-20",
                "segments/wal-21-30"
            ]
        );
    }

    #[test]
    fn pitr_locked_snapshot_keeps_its_wal_segments() {
        let m = catalog();
        let policy = RetentionPolicy::count(1);
        let (_, kept_without, _) = plan_pitr_retention(&m, &policy);
        assert!(!kept_without.contains("segments/wal-11-20"));

        // snap-10 is older than the policy allows but Object Lock keeps it alive.
        let protected: BTreeSet<String> = ["snapshots/snap-10".to_string()].into_iter().collect();
        let (_, kept, deleted) = plan_pitr_retention_with_protected(&m, &policy, &protected);
        for key in [
            "segments/wal-11-20",
            "segments/wal-21-30",
            "segments/wal-31-40",
            "segments/wal-41-45",
        ] {
            assert!(kept.contains(key), "{key} must survive for locked snap-10");
        }
        assert!(deleted.contains("segments/wal-1-10"));
    }

    #[test]
    fn pitr_tiered_policy_selects_snapshots_by_calendar_bucket() {
        let m = catalog();
        let policy = RetentionPolicy {
            keep_weekly: Some(2),
            ..Default::default()
        };
        let (decisions, kept, _) = plan_pitr_retention(&m, &policy);
        let kept_snaps: Vec<&str> = decisions
            .iter()
            .filter(|d| d.keep)
            .map(|d| d.id.as_str())
            .collect();
        // 2026-12-29 is in ISO week 53, 2026-12-20 in week 51.
        assert_eq!(kept_snaps, vec!["snapshots/snap-40", "snapshots/snap-30"]);
        assert!(kept.contains("segments/wal-41-45"));
    }

    #[tokio::test]
    async fn local_archive_prune_dry_run_and_tiered_delete() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "tachyk-backup-20261229T100000Z.tar.gz",
            "tachyk-backup-20261229T101000Z.tar.gz",
            "tachyk-backup-20261228T100000Z.tar.gz.enc",
            "tachyk-backup-20261220T100000Z.tar.gz",
            "tachyk-backup-20261210T100000Z.tar.gz",
        ] {
            fs::write(dir.path().join(name), b"x").unwrap();
        }
        fs::write(dir.path().join("notes.txt"), b"keep me").unwrap();
        let target = BackupTarget::Local(dir.path().to_path_buf());
        let opts = PruneOptions {
            policy: RetentionPolicy {
                keep_last: Some(1),
                keep_daily: Some(2),
                ..Default::default()
            },
            dry_run: true,
        };
        let dry = prune_backups_with_policy(&target, &opts, None)
            .await
            .unwrap();
        assert_eq!(dry.kind, "archive");
        assert!(dry.dry_run);
        assert_eq!(dry.kept, 2);
        assert_eq!(dry.deleted, 3);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 6);

        let real = prune_backups_with_policy(
            &target,
            &PruneOptions {
                dry_run: false,
                ..opts
            },
            None,
        )
        .await
        .unwrap();
        assert_eq!(real.deleted, 3);
        let mut left: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(
            left,
            vec![
                "notes.txt",
                "tachyk-backup-20261228T100000Z.tar.gz.enc",
                "tachyk-backup-20261229T101000Z.tar.gz"
            ]
        );
    }
}

#[cfg(test)]
mod pitr_restore_tests {
    use super::*;
    use tachyk_wal::WalSnapshotEntry;
    use tachyk_wal::pitr::{LocalFsBackend, archive_data_dir_at, restore_to_revision};
    use tachyk_wal::{Wal, WalConfig};

    fn entry(rev: u64, k: &'static [u8], v: &'static [u8]) -> WalSnapshotEntry {
        WalSnapshotEntry {
            key: bytes::Bytes::from_static(k),
            value: bytes::Bytes::from_static(v),
            create_revision: rev,
            mod_revision: rev,
            version: 1,
        }
    }

    fn manifest(dir: &Path) -> tachyk_wal::pitr::BackupManifest {
        serde_json::from_slice(&fs::read(dir.join("manifest.json")).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn local_pitr_prune_keeps_restore_from_retained_snapshots_working() {
        let src = tempfile::tempdir().unwrap();
        let backup = tempfile::tempdir().unwrap();
        let backend = LocalFsBackend::new(backup.path());
        let (wal, _) = Wal::open(src.path(), WalConfig::default()).unwrap();
        let day = 86_400u64;
        let base = super::super::retention::parse_utc_timestamp("2026-12-20T03:00:00Z").unwrap();

        // Day 1: revisions 1-2, snapshot at 2.
        wal.append_put(
            1,
            bytes::Bytes::from_static(b"k1"),
            bytes::Bytes::from_static(b"v1"),
        )
        .unwrap();
        let t = wal
            .append_put(
                2,
                bytes::Bytes::from_static(b"k2"),
                bytes::Bytes::from_static(b"v2"),
            )
            .unwrap();
        wal.wait_durable(t.revision).await.unwrap();
        wal.write_snapshot(2, vec![entry(1, b"k1", b"v1"), entry(2, b"k2", b"v2")])
            .unwrap();
        archive_data_dir_at(src.path(), &backend, base)
            .await
            .unwrap();

        // Day 2: revisions 3-4.
        wal.append_put(
            3,
            bytes::Bytes::from_static(b"k3"),
            bytes::Bytes::from_static(b"v3"),
        )
        .unwrap();
        let t = wal
            .append_put(
                4,
                bytes::Bytes::from_static(b"k4"),
                bytes::Bytes::from_static(b"v4"),
            )
            .unwrap();
        wal.wait_durable(t.revision).await.unwrap();
        archive_data_dir_at(src.path(), &backend, base + day)
            .await
            .unwrap();

        // Day 3: snapshot at 4, revisions 5-6.
        wal.write_snapshot(
            4,
            vec![
                entry(1, b"k1", b"v1"),
                entry(2, b"k2", b"v2"),
                entry(3, b"k3", b"v3"),
                entry(4, b"k4", b"v4"),
            ],
        )
        .unwrap();
        archive_data_dir_at(src.path(), &backend, base + 2 * day)
            .await
            .unwrap();
        wal.append_put(
            5,
            bytes::Bytes::from_static(b"k5"),
            bytes::Bytes::from_static(b"v5"),
        )
        .unwrap();
        let t = wal
            .append_put(
                6,
                bytes::Bytes::from_static(b"k6"),
                bytes::Bytes::from_static(b"v6"),
            )
            .unwrap();
        wal.wait_durable(t.revision).await.unwrap();
        archive_data_dir_at(src.path(), &backend, base + 2 * day + 600)
            .await
            .unwrap();

        let before = manifest(backup.path());
        assert_eq!(before.snapshots.len(), 2);
        assert_eq!(before.segments.len(), 2);

        let target = BackupTarget::Local(backup.path().to_path_buf());
        // keep-daily=1 keeps only the newest snapshot (rev 4, day 3).
        let opts = PruneOptions {
            policy: RetentionPolicy {
                keep_daily: Some(1),
                ..Default::default()
            },
            dry_run: false,
        };
        let summary = prune_backups_with_policy(&target, &opts, None)
            .await
            .unwrap();
        assert_eq!(summary.kind, "pitr");
        assert_eq!(summary.kept, 1, "{summary:?}");
        assert_eq!(summary.deleted, 1, "{summary:?}");

        let after = manifest(backup.path());
        assert_eq!(after.snapshots.len(), 1);
        assert_eq!(after.snapshots[0].revision, 4);
        // Segment 3-4 ends at the retained snapshot and is obsolete; 5-6 is needed.
        assert_eq!(after.segments.len(), 1);
        assert_eq!(after.segments[0].min_revision, 5);
        for s in &after.snapshots {
            assert!(backup.path().join(&s.object_key).is_file());
        }
        for s in &after.segments {
            assert!(backup.path().join(&s.object_key).is_file());
        }
        assert!(!backup.path().join(&before.snapshots[0].object_key).exists());

        let restored = tempfile::tempdir().unwrap();
        let r = restore_to_revision(&backend, restored.path(), 6)
            .await
            .unwrap();
        assert_eq!(r.restored_snapshot_rev, 4);
        assert_eq!(r.restored_max_rev, 6);
        assert_eq!(r.replayed_wal_records, 2);
        let (_w, rec) = Wal::open(restored.path(), WalConfig::default()).unwrap();
        assert_eq!(rec.stats.recovered_max_rev, 6);
    }
}
