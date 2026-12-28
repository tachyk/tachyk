use crate::{
    NamedSnapshotMeta, ROLLBACK_SNAPSHOT_PREFIX, Store, StoreError, validate_snapshot_name,
};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Reserved store key holding the monotonic schema version counter (`0..=N`).
pub const SCHEMA_VERSION_KEY: &[u8] = b"system/schema_version";

/// Reserved key prefix storing per-migration execution records (`system/schema_migrations/000001`).
pub const SCHEMA_HISTORY_PREFIX: &[u8] = b"system/schema_migrations/";

/// Reserved key prefix for internal store system metadata.
pub const SYSTEM_KEY_PREFIX: &[u8] = b"system/";

const SCHEMA_METADATA_KEY: &[u8] = b"system/schema_metadata";
const HYGIENE_STATE_KEY: &[u8] = b"system/hygiene_state";
const K8S_SCHEMA_INDEX_KEY: &[u8] = b"system/k8s_schema_index";

/// Outcome reported by an individual `StoreMigration::apply` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationOutcome {
    pub keys_scanned: usize,
    pub keys_updated: usize,
    pub details: String,
}

/// A single numbered, idempotent Raft store migration.
pub trait StoreMigration: Send + Sync {
    /// Monotonic 1-based migration identifier.
    fn id(&self) -> u64;
    /// Short kebab-case identifier for logs and CLI output.
    fn name(&self) -> &'static str;
    /// Human-readable description of what this migration validates or transforms.
    fn description(&self) -> &'static str;
    /// Execute the migration against `store`. Must be safe and idempotent.
    fn apply(&self, store: &Store) -> Result<MigrationOutcome, StoreError>;
}

/// Metadata describing a single registered migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationDescriptor {
    pub id: u64,
    pub name: String,
    pub description: String,
}

/// Persisted execution record stored under `system/schema_migrations/<id:06>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationRecord {
    pub id: u64,
    pub name: String,
    pub description: String,
    pub applied_at_unix_ms: u64,
    pub keys_scanned: usize,
    pub keys_updated: usize,
    pub details: String,
    pub revision: u64,
    #[serde(default)]
    pub snapshot_name: Option<String>,
}

/// Options controlling `Store::run_migrations`.
#[derive(Debug, Clone, Default)]
pub struct MigrationOptions {
    /// Target schema version (defaults to the registry's latest version).
    pub target_version: Option<u64>,
    /// Preview pending migrations without mutating the store or creating a snapshot.
    pub dry_run: bool,
    /// Skip automatic pre-migration safety snapshot creation.
    pub no_snapshot: bool,
    /// Optional upgrade label used to name the safety snapshot `pre-upgrade-<label>`.
    /// When omitted, snapshots are named `pre-migration-v<target>-<unix_ms>`.
    pub snapshot_label: Option<String>,
}

/// Read-only status summary returned by `Store::migration_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationStatus {
    pub current_version: u64,
    pub latest_version: u64,
    pub pending_count: usize,
    pub up_to_date: bool,
    pub applied: Vec<MigrationRecord>,
    pub pending: Vec<MigrationDescriptor>,
}

/// Preview returned by `Store::plan_migrations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPlan {
    pub current_version: u64,
    pub target_version: u64,
    pub latest_version: u64,
    pub up_to_date: bool,
    pub will_create_snapshot: bool,
    pub pending: Vec<MigrationDescriptor>,
}

/// Detailed execution report returned by `Store::run_migrations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationReport {
    pub version_before: u64,
    pub version_after: u64,
    pub target_version: u64,
    pub already_up_to_date: bool,
    pub dry_run: bool,
    pub snapshot_name: Option<String>,
    pub snapshot_sha256: Option<String>,
    pub applied: Vec<MigrationRecord>,
    pub pending: Vec<MigrationDescriptor>,
    pub elapsed_us: u64,
}

/// Ordered registry of numbered migrations `1..=N`.
pub struct MigrationRegistry {
    migrations: Vec<Box<dyn StoreMigration>>,
}

impl MigrationRegistry {
    /// Builds a validated registry whose migration IDs are strictly consecutive `1..=N`.
    pub fn new(migrations: Vec<Box<dyn StoreMigration>>) -> Result<Self, StoreError> {
        for (idx, m) in migrations.iter().enumerate() {
            let expected = (idx as u64) + 1;
            if m.id() != expected {
                return Err(StoreError::InvalidMigrationRegistry(format!(
                    "expected migration id {expected} at index {idx}, found {} ('{}')",
                    m.id(),
                    m.name()
                )));
            }
            if m.name().trim().is_empty() {
                return Err(StoreError::InvalidMigrationRegistry(format!(
                    "migration id {} has an empty name",
                    m.id()
                )));
            }
        }
        Ok(Self { migrations })
    }

    /// Returns the built-in tachyk store migration registry.
    pub fn builtin() -> Self {
        let list: Vec<Box<dyn StoreMigration>> = vec![
            Box::new(InitSchemaMetadataMigration),
            Box::new(VerifySnapshotAndSystemHygieneMigration),
            Box::new(NormalizeK8sResourceMetadataMigration),
        ];
        Self::new(list).expect("builtin migration registry must be strictly contiguous 1..=N")
    }

    pub fn latest_version(&self) -> u64 {
        self.migrations.len() as u64
    }

    pub fn descriptors(&self) -> Vec<MigrationDescriptor> {
        self.migrations
            .iter()
            .map(|m| MigrationDescriptor {
                id: m.id(),
                name: m.name().to_string(),
                description: m.description().to_string(),
            })
            .collect()
    }

    fn slice_pending(&self, current: u64, target: u64) -> &[Box<dyn StoreMigration>] {
        if current >= target {
            return &[];
        }
        let start = current as usize;
        let end = target as usize;
        &self.migrations[start..end]
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn migration_record_key(id: u64) -> Vec<u8> {
    format!("system/schema_migrations/{id:06}").into_bytes()
}

fn choose_safety_snapshot_name(
    store: &Store,
    target: u64,
    label: Option<&str>,
) -> Result<String, StoreError> {
    let ts = now_unix_ms();
    let base = if let Some(lbl) = label {
        let trimmed = lbl.trim();
        let candidate = format!("pre-upgrade-{trimmed}");
        validate_snapshot_name(&candidate)?;
        candidate
    } else {
        format!("pre-migration-v{target}-{ts}")
    };

    let storage_key = format!("snapshots/{base}");
    if store.get_raw(storage_key.as_bytes()).is_none() {
        return Ok(base);
    }

    for suffix in 1u64..=1000 {
        let candidate = if label.is_some() {
            format!("{base}-{ts}-{suffix}")
        } else {
            format!("{base}-{suffix}")
        };
        validate_snapshot_name(&candidate)?;
        let key = format!("snapshots/{candidate}");
        if store.get_raw(key.as_bytes()).is_none() {
            return Ok(candidate);
        }
    }
    Err(StoreError::SnapshotAlreadyExists(base))
}

impl Store {
    /// Returns the persisted schema version counter (`0` on a fresh store).
    pub fn schema_version(&self) -> Result<u64, StoreError> {
        let Some(entry) = self.get_raw(SCHEMA_VERSION_KEY) else {
            return Ok(0);
        };
        let raw = std::str::from_utf8(&entry.value).map_err(|e| {
            StoreError::CorruptSchemaVersion(format!("non-UTF-8 schema version: {e}"))
        })?;
        raw.trim().parse::<u64>().map_err(|e| {
            StoreError::CorruptSchemaVersion(format!(
                "invalid schema version '{}': {e}",
                raw.trim()
            ))
        })
    }

    /// Returns all persisted per-migration execution records sorted by migration ID.
    pub fn migration_history(&self) -> Result<Vec<MigrationRecord>, StoreError> {
        let mut records = Vec::new();
        for entry in self.list_prefix_raw(SCHEMA_HISTORY_PREFIX) {
            let rec: MigrationRecord = serde_json::from_slice(&entry.value).map_err(|e| {
                StoreError::CorruptSchemaVersion(format!(
                    "corrupt migration record '{}': {e}",
                    String::from_utf8_lossy(&entry.key)
                ))
            })?;
            records.push(rec);
        }
        records.sort_by_key(|r| r.id);
        Ok(records)
    }

    /// Returns current schema migration status against the built-in registry.
    pub fn migration_status(&self) -> Result<MigrationStatus, StoreError> {
        self.migration_status_with_registry(&MigrationRegistry::builtin())
    }

    /// Returns current schema migration status against a custom registry.
    pub fn migration_status_with_registry(
        &self,
        registry: &MigrationRegistry,
    ) -> Result<MigrationStatus, StoreError> {
        let current = self.schema_version()?;
        let latest = registry.latest_version();
        let applied = self.migration_history()?;
        let pending: Vec<MigrationDescriptor> = registry
            .slice_pending(current, latest)
            .iter()
            .map(|m| MigrationDescriptor {
                id: m.id(),
                name: m.name().to_string(),
                description: m.description().to_string(),
            })
            .collect();
        Ok(MigrationStatus {
            current_version: current,
            latest_version: latest,
            pending_count: pending.len(),
            up_to_date: current >= latest,
            applied,
            pending,
        })
    }

    /// Plans pending migrations up to `target` (or latest) using the built-in registry.
    pub fn plan_migrations(&self, target: Option<u64>) -> Result<MigrationPlan, StoreError> {
        self.plan_migrations_with_registry(&MigrationRegistry::builtin(), target)
    }

    /// Plans pending migrations up to `target` (or latest) using a custom registry.
    pub fn plan_migrations_with_registry(
        &self,
        registry: &MigrationRegistry,
        target: Option<u64>,
    ) -> Result<MigrationPlan, StoreError> {
        let current = self.schema_version()?;
        let latest = registry.latest_version();
        let target_version = target.unwrap_or(latest);
        if target_version > latest {
            return Err(StoreError::InvalidMigrationTarget {
                target: target_version,
                latest,
            });
        }
        let pending: Vec<MigrationDescriptor> = registry
            .slice_pending(current, target_version)
            .iter()
            .map(|m| MigrationDescriptor {
                id: m.id(),
                name: m.name().to_string(),
                description: m.description().to_string(),
            })
            .collect();
        let up_to_date = pending.is_empty();
        Ok(MigrationPlan {
            current_version: current,
            target_version,
            latest_version: latest,
            up_to_date,
            will_create_snapshot: !up_to_date,
            pending,
        })
    }

    /// Runs all pending built-in store migrations strictly in order `(current + 1)..=target`.
    pub fn run_migrations(&self, opts: MigrationOptions) -> Result<MigrationReport, StoreError> {
        self.run_migrations_with_registry(&MigrationRegistry::builtin(), opts)
    }

    /// Runs all pending store migrations from `registry` strictly in order `(current + 1)..=target`.
    ///
    /// - If `current >= target`, returns immediately without creating a snapshot or mutating keys.
    /// - Before running any pending migration, captures and verifies a named safety snapshot
    ///   (unless `opts.no_snapshot` or `opts.dry_run` is set).
    /// - Persists `system/schema_version` immediately after each migration succeeds.
    /// - On failure at migration `k`, stops immediately with `system/schema_version` preserved
    ///   at `k - 1`, allowing a subsequent retry to resume cleanly at `k` or an operator to
    ///   restore the automatic safety snapshot via `apply_named_snapshot`.
    pub fn run_migrations_with_registry(
        &self,
        registry: &MigrationRegistry,
        opts: MigrationOptions,
    ) -> Result<MigrationReport, StoreError> {
        let started = Instant::now();
        let current = self.schema_version()?;
        let latest = registry.latest_version();
        let target_version = opts.target_version.unwrap_or(latest);
        if target_version > latest {
            return Err(StoreError::InvalidMigrationTarget {
                target: target_version,
                latest,
            });
        }

        let pending_slice = registry.slice_pending(current, target_version);
        let pending_desc: Vec<MigrationDescriptor> = pending_slice
            .iter()
            .map(|m| MigrationDescriptor {
                id: m.id(),
                name: m.name().to_string(),
                description: m.description().to_string(),
            })
            .collect();

        if pending_slice.is_empty() {
            return Ok(MigrationReport {
                version_before: current,
                version_after: current,
                target_version,
                already_up_to_date: true,
                dry_run: opts.dry_run,
                snapshot_name: None,
                snapshot_sha256: None,
                applied: Vec::new(),
                pending: Vec::new(),
                elapsed_us: started.elapsed().as_micros() as u64,
            });
        }

        if opts.dry_run {
            return Ok(MigrationReport {
                version_before: current,
                version_after: current,
                target_version,
                already_up_to_date: false,
                dry_run: true,
                snapshot_name: None,
                snapshot_sha256: None,
                applied: Vec::new(),
                pending: pending_desc,
                elapsed_us: started.elapsed().as_micros() as u64,
            });
        }

        let (snapshot_name, snapshot_sha256) = if opts.no_snapshot {
            (None, None)
        } else {
            let snap_name =
                choose_safety_snapshot_name(self, target_version, opts.snapshot_label.as_deref())?;
            let note = format!(
                "automatic safety snapshot before schema migration v{current} -> v{target_version}"
            );
            let _saved: NamedSnapshotMeta =
                self.save_named_snapshot(&snap_name, None, Some(&note))?;
            // Re-verify CRC32 + SHA-256 integrity immediately after persistence.
            let verified = self.inspect_named_snapshot(&snap_name)?;
            (Some(verified.name), Some(verified.sha256))
        };

        let mut last_committed = current;
        let mut applied = Vec::with_capacity(pending_slice.len());

        for migration in pending_slice {
            let outcome = match migration.apply(self) {
                Ok(o) => o,
                Err(err) => {
                    return Err(StoreError::MigrationFailed {
                        id: migration.id(),
                        name: migration.name().to_string(),
                        current_version: last_committed,
                        snapshot_name: snapshot_name.clone(),
                        reason: err.to_string(),
                    });
                }
            };

            let rec = MigrationRecord {
                id: migration.id(),
                name: migration.name().to_string(),
                description: migration.description().to_string(),
                applied_at_unix_ms: now_unix_ms(),
                keys_scanned: outcome.keys_scanned,
                keys_updated: outcome.keys_updated,
                details: outcome.details,
                revision: self.current_revision(),
                snapshot_name: snapshot_name.clone(),
            };
            let rec_bytes = serde_json::to_vec(&rec).map_err(|e| StoreError::MigrationFailed {
                id: migration.id(),
                name: migration.name().to_string(),
                current_version: last_committed,
                snapshot_name: snapshot_name.clone(),
                reason: format!("failed to serialize migration record: {e}"),
            })?;
            self.put(
                Bytes::from(migration_record_key(migration.id())),
                Bytes::from(rec_bytes),
            )?;
            let receipt = self.put(
                Bytes::from_static(SCHEMA_VERSION_KEY),
                Bytes::from(migration.id().to_string()),
            )?;
            let mut rec_with_rev = rec;
            rec_with_rev.revision = receipt.revision;
            last_committed = migration.id();
            applied.push(rec_with_rev);
        }

        Ok(MigrationReport {
            version_before: current,
            version_after: last_committed,
            target_version,
            already_up_to_date: false,
            dry_run: false,
            snapshot_name,
            snapshot_sha256,
            applied,
            pending: Vec::new(),
            elapsed_us: started.elapsed().as_micros() as u64,
        })
    }
}

// ============================================================================
// Built-in numbered migrations (1..=3)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SchemaMetadataDoc {
    format_version: u32,
    engine: String,
    initialized_at_unix_ms: u64,
}

/// Migration #1: initialize and normalize the store schema metadata marker.
struct InitSchemaMetadataMigration;

impl StoreMigration for InitSchemaMetadataMigration {
    fn id(&self) -> u64 {
        1
    }

    fn name(&self) -> &'static str {
        "init-schema-metadata"
    }

    fn description(&self) -> &'static str {
        "Initialize and normalize the reserved system/schema_metadata marker"
    }

    fn apply(&self, store: &Store) -> Result<MigrationOutcome, StoreError> {
        if let Some(existing) = store.get_raw(SCHEMA_METADATA_KEY)
            && let Ok(doc) = serde_json::from_slice::<SchemaMetadataDoc>(&existing.value)
            && doc.format_version >= 1
            && !doc.engine.is_empty()
        {
            return Ok(MigrationOutcome {
                keys_scanned: 1,
                keys_updated: 0,
                details: "system/schema_metadata already initialized".to_string(),
            });
        }

        let doc = SchemaMetadataDoc {
            format_version: 1,
            engine: "tachyk-store".to_string(),
            initialized_at_unix_ms: now_unix_ms(),
        };
        let payload = serde_json::to_vec(&doc).expect("SchemaMetadataDoc serialization");
        store.put(
            Bytes::from_static(SCHEMA_METADATA_KEY),
            Bytes::from(payload),
        )?;
        Ok(MigrationOutcome {
            keys_scanned: 1,
            keys_updated: 1,
            details: "initialized system/schema_metadata (format_version=1)".to_string(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct HygieneStateDoc {
    snapshots_verified: usize,
    system_keys: usize,
    #[serde(default)]
    checked_at_unix_ms: u64,
}

/// Migration #2: verify all stored rollback snapshots (CRC32 + SHA-256) and index system key hygiene.
struct VerifySnapshotAndSystemHygieneMigration;

impl StoreMigration for VerifySnapshotAndSystemHygieneMigration {
    fn id(&self) -> u64 {
        2
    }

    fn name(&self) -> &'static str {
        "verify-snapshot-and-system-hygiene"
    }

    fn description(&self) -> &'static str {
        "Verify CRC32/SHA-256 integrity of all stored rollback snapshots and record system key hygiene"
    }

    fn apply(&self, store: &Store) -> Result<MigrationOutcome, StoreError> {
        let snapshot_entries = store.list_prefix_raw(ROLLBACK_SNAPSHOT_PREFIX);
        let mut verified_count = 0usize;
        for entry in &snapshot_entries {
            let Some(name_bytes) = entry.key.strip_prefix(ROLLBACK_SNAPSHOT_PREFIX) else {
                continue;
            };
            let name = std::str::from_utf8(name_bytes).map_err(|e| {
                StoreError::CorruptSnapshot(format!("non-UTF-8 snapshot key name: {e}"))
            })?;
            // Re-verifies CRC32 and SHA-256 payload digests.
            store.inspect_named_snapshot(name)?;
            verified_count += 1;
        }

        let system_entries = store.list_prefix_raw(SYSTEM_KEY_PREFIX);
        let scanned = snapshot_entries.len() + system_entries.len();

        let needs_update = match store.get_raw(HYGIENE_STATE_KEY) {
            Some(existing) => match serde_json::from_slice::<HygieneStateDoc>(&existing.value) {
                Ok(doc) => {
                    doc.snapshots_verified != verified_count
                        || doc.system_keys != system_entries.len()
                }
                Err(_) => true,
            },
            None => true,
        };

        if needs_update {
            let doc = HygieneStateDoc {
                snapshots_verified: verified_count,
                system_keys: system_entries.len(),
                checked_at_unix_ms: now_unix_ms(),
            };
            let payload = serde_json::to_vec(&doc).expect("HygieneStateDoc serialization");
            store.put(Bytes::from_static(HYGIENE_STATE_KEY), Bytes::from(payload))?;
        }

        Ok(MigrationOutcome {
            keys_scanned: scanned,
            keys_updated: usize::from(needs_update),
            details: format!(
                "verified {verified_count} snapshot(s) and {} system key(s)",
                system_entries.len()
            ),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct K8sSchemaIndexDoc {
    total_k8s_keys: usize,
    normalized_keys: usize,
    groups: BTreeMap<String, usize>,
}

fn canonicalize_k8s_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    let mut prev_slash = false;
    for ch in key.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    while out.ends_with('/') && out.len() > 4 {
        out.pop();
    }
    out
}

fn k8s_group_version_bucket(canonical_key: &str) -> String {
    let Some(rest) = canonical_key.strip_prefix("k8s/") else {
        return "other".to_string();
    };
    let mut parts = rest.split('/');
    let Some(first) = parts.next() else {
        return "other".to_string();
    };
    if first == "v1" {
        "v1".to_string()
    } else if let Some(ver) = parts.next() {
        format!("{first}/{ver}")
    } else {
        first.to_string()
    }
}

/// Migration #3: normalize non-canonical `k8s/` key paths and build the `system/k8s_schema_index` summary.
struct NormalizeK8sResourceMetadataMigration;

impl StoreMigration for NormalizeK8sResourceMetadataMigration {
    fn id(&self) -> u64 {
        3
    }

    fn name(&self) -> &'static str {
        "normalize-k8s-resource-metadata"
    }

    fn description(&self) -> &'static str {
        "Normalize non-canonical k8s/ key paths and record API group/version inventory in system/k8s_schema_index"
    }

    fn apply(&self, store: &Store) -> Result<MigrationOutcome, StoreError> {
        let entries = store.list_prefix_raw(b"k8s/");
        let mut normalized_keys = 0usize;
        let mut groups: BTreeMap<String, usize> = BTreeMap::new();

        for entry in &entries {
            let Ok(key_str) = std::str::from_utf8(&entry.key) else {
                continue;
            };
            let canonical = canonicalize_k8s_key(key_str);
            let final_key = if canonical != key_str
                && canonical.starts_with("k8s/")
                && store.get_raw(canonical.as_bytes()).is_none()
            {
                store.put(Bytes::from(canonical.clone()), entry.value.clone())?;
                store.delete(&entry.key)?;
                normalized_keys += 1;
                canonical
            } else {
                key_str.to_string()
            };

            let bucket = k8s_group_version_bucket(&final_key);
            *groups.entry(bucket).or_insert(0) += 1;
        }

        let doc = K8sSchemaIndexDoc {
            total_k8s_keys: entries.len(),
            normalized_keys,
            groups,
        };
        let needs_index_write = match store.get_raw(K8S_SCHEMA_INDEX_KEY) {
            Some(existing) => serde_json::from_slice::<K8sSchemaIndexDoc>(&existing.value)
                .map(|prev| prev != doc)
                .unwrap_or(true),
            None => true,
        };

        if needs_index_write {
            let payload = serde_json::to_vec(&doc).expect("K8sSchemaIndexDoc serialization");
            store.put(
                Bytes::from_static(K8S_SCHEMA_INDEX_KEY),
                Bytes::from(payload),
            )?;
        }

        let keys_updated = normalized_keys + usize::from(needs_index_write);
        Ok(MigrationOutcome {
            keys_scanned: entries.len(),
            keys_updated,
            details: format!(
                "scanned {} k8s key(s), normalized {normalized_keys} path(s), {} API group bucket(s)",
                entries.len(),
                doc.groups.len()
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{RollbackApplyOptions, StoreConfig};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tempfile::TempDir;

    struct CountingMigration {
        id: u64,
        name: &'static str,
        key: &'static [u8],
        val: &'static [u8],
        runs: Arc<AtomicUsize>,
    }

    impl StoreMigration for CountingMigration {
        fn id(&self) -> u64 {
            self.id
        }
        fn name(&self) -> &'static str {
            self.name
        }
        fn description(&self) -> &'static str {
            "test counting migration"
        }
        fn apply(&self, store: &Store) -> Result<MigrationOutcome, StoreError> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            store.put(Bytes::from_static(self.key), Bytes::from_static(self.val))?;
            Ok(MigrationOutcome {
                keys_scanned: 1,
                keys_updated: 1,
                details: format!("wrote {}", String::from_utf8_lossy(self.key)),
            })
        }
    }

    struct FlakyMigration {
        id: u64,
        should_fail: Arc<AtomicBool>,
        runs: Arc<AtomicUsize>,
    }

    impl StoreMigration for FlakyMigration {
        fn id(&self) -> u64 {
            self.id
        }
        fn name(&self) -> &'static str {
            "flaky-step"
        }
        fn description(&self) -> &'static str {
            "fails once then succeeds on retry"
        }
        fn apply(&self, store: &Store) -> Result<MigrationOutcome, StoreError> {
            self.runs.fetch_add(1, Ordering::SeqCst);
            if self.should_fail.swap(false, Ordering::SeqCst) {
                return Err(StoreError::Replication(
                    "simulated transient failure".into(),
                ));
            }
            store.put(
                Bytes::from_static(b"app/migrated-by-flaky"),
                Bytes::from_static(b"ok"),
            )?;
            Ok(MigrationOutcome {
                keys_scanned: 1,
                keys_updated: 1,
                details: "recovered on retry".into(),
            })
        }
    }

    #[test]
    fn fresh_store_runs_builtin_migrations_and_is_idempotent() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        store
            .put(
                Bytes::from_static(b"k8s//v1/configmaps/default/demo/"),
                Bytes::from_static(br#"{"kind":"ConfigMap","metadata":{"name":"demo"}}"#),
            )
            .unwrap();

        assert_eq!(store.schema_version().unwrap(), 0);
        let plan = store.plan_migrations(None).unwrap();
        assert_eq!(plan.current_version, 0);
        assert_eq!(plan.target_version, 3);
        assert_eq!(plan.pending.len(), 3);
        assert!(plan.will_create_snapshot);

        // Dry-run does not mutate state or create a snapshot.
        let dry = store
            .run_migrations(MigrationOptions {
                dry_run: true,
                ..Default::default()
            })
            .unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.version_after, 0);
        assert!(dry.snapshot_name.is_none());
        assert_eq!(store.schema_version().unwrap(), 0);
        assert!(store.list_named_snapshots().unwrap().is_empty());

        // Real apply runs 1..=3 and creates a verified safety snapshot.
        let report = store
            .run_migrations(MigrationOptions {
                snapshot_label: Some("v0.6.0".into()),
                ..Default::default()
            })
            .unwrap();
        assert!(!report.already_up_to_date);
        assert_eq!(report.version_before, 0);
        assert_eq!(report.version_after, 3);
        assert_eq!(report.applied.len(), 3);
        let snap = report.snapshot_name.as_deref().expect("safety snapshot");
        assert_eq!(snap, "pre-upgrade-v0.6.0");
        assert!(report.snapshot_sha256.is_some());
        assert_eq!(store.schema_version().unwrap(), 3);

        // Non-canonical k8s key was normalized.
        assert!(store.get(b"k8s/v1/configmaps/default/demo").is_some());
        assert!(store.get(b"k8s//v1/configmaps/default/demo/").is_none());

        // Repeated run is a pure no-op and creates no redundant snapshot.
        let snap_count_before = store.list_named_snapshots().unwrap().len();
        let second = store.run_migrations(MigrationOptions::default()).unwrap();
        assert!(second.already_up_to_date);
        assert!(second.applied.is_empty());
        assert!(second.snapshot_name.is_none());
        assert_eq!(
            store.list_named_snapshots().unwrap().len(),
            snap_count_before
        );

        let status = store.migration_status().unwrap();
        assert!(status.up_to_date);
        assert_eq!(status.applied.len(), 3);
        assert!(status.pending.is_empty());
    }

    #[test]
    fn failure_at_migration_k_preserves_counter_and_resumes_cleanly() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();

        let runs_1 = Arc::new(AtomicUsize::new(0));
        let runs_2 = Arc::new(AtomicUsize::new(0));
        let runs_3 = Arc::new(AtomicUsize::new(0));
        let fail_2 = Arc::new(AtomicBool::new(true));

        let registry = MigrationRegistry::new(vec![
            Box::new(CountingMigration {
                id: 1,
                name: "step-one",
                key: b"app/step1",
                val: b"done1",
                runs: runs_1.clone(),
            }),
            Box::new(FlakyMigration {
                id: 2,
                should_fail: fail_2.clone(),
                runs: runs_2.clone(),
            }),
            Box::new(CountingMigration {
                id: 3,
                name: "step-three",
                key: b"app/step3",
                val: b"done3",
                runs: runs_3.clone(),
            }),
        ])
        .unwrap();

        let err = store
            .run_migrations_with_registry(&registry, MigrationOptions::default())
            .unwrap_err();
        match err {
            StoreError::MigrationFailed {
                id,
                current_version,
                snapshot_name,
                ..
            } => {
                assert_eq!(id, 2);
                assert_eq!(current_version, 1);
                assert!(snapshot_name.is_some());
            }
            other => panic!("expected MigrationFailed, got {other:?}"),
        }

        // Counter stayed at 1; migration 1 ran once, migration 2 failed once, migration 3 never ran.
        assert_eq!(store.schema_version().unwrap(), 1);
        assert_eq!(runs_1.load(Ordering::SeqCst), 1);
        assert_eq!(runs_2.load(Ordering::SeqCst), 1);
        assert_eq!(runs_3.load(Ordering::SeqCst), 0);

        // Retry resumes strictly at migration 2 without re-running migration 1.
        let resumed = store
            .run_migrations_with_registry(&registry, MigrationOptions::default())
            .unwrap();
        assert_eq!(resumed.version_before, 1);
        assert_eq!(resumed.version_after, 3);
        assert_eq!(resumed.applied.len(), 2);
        assert_eq!(resumed.applied[0].id, 2);
        assert_eq!(resumed.applied[1].id, 3);
        assert_eq!(runs_1.load(Ordering::SeqCst), 1);
        assert_eq!(runs_2.load(Ordering::SeqCst), 2);
        assert_eq!(runs_3.load(Ordering::SeqCst), 1);
        assert_eq!(store.schema_version().unwrap(), 3);
        assert_eq!(
            store.get(b"app/migrated-by-flaky").unwrap().value,
            Bytes::from_static(b"ok")
        );
    }

    #[test]
    fn safety_snapshot_restores_pre_migration_state_and_counter() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        store
            .put(
                Bytes::from_static(b"k8s//v1/configmaps/prod/cfg"),
                Bytes::from_static(b"original"),
            )
            .unwrap();

        let report = store.run_migrations(MigrationOptions::default()).unwrap();
        let snap_name = report.snapshot_name.expect("automatic safety snapshot");
        assert_eq!(store.schema_version().unwrap(), 3);
        assert!(store.get(b"k8s/v1/configmaps/prod/cfg").is_some());

        // Verify snapshot integrity and roll back atomically.
        let meta = store.inspect_named_snapshot(&snap_name).unwrap();
        assert_eq!(meta.name, snap_name);

        let rb = store
            .apply_named_snapshot(
                &snap_name,
                RollbackApplyOptions {
                    dry_run: false,
                    no_backup: true,
                },
            )
            .unwrap();
        assert!(rb.restored_puts > 0 || rb.restored_deletes > 0);
        // Both data and schema version counter are restored to pre-migration state.
        assert_eq!(store.schema_version().unwrap(), 0);
        assert_eq!(
            store.get(b"k8s//v1/configmaps/prod/cfg").unwrap().value,
            Bytes::from_static(b"original")
        );
        assert!(store.get(b"k8s/v1/configmaps/prod/cfg").is_none());
    }

    #[test]
    fn rejects_non_contiguous_registry_and_unknown_target() {
        let runs = Arc::new(AtomicUsize::new(0));
        let bad = MigrationRegistry::new(vec![Box::new(CountingMigration {
            id: 2,
            name: "gap",
            key: b"k",
            val: b"v",
            runs,
        })]);
        assert!(matches!(bad, Err(StoreError::InvalidMigrationRegistry(_))));

        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let err = store.plan_migrations(Some(999)).unwrap_err();
        assert!(matches!(
            err,
            StoreError::InvalidMigrationTarget { target: 999, .. }
        ));
    }
}
