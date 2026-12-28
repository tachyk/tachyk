use bytes::Bytes;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tachyk_store::{
    MigrationOptions, MigrationOutcome, MigrationRegistry, RollbackApplyOptions,
    SCHEMA_VERSION_KEY, Store, StoreConfig, StoreError, StoreMigration,
};
use tempfile::TempDir;

struct StepMigration {
    id: u64,
    name: &'static str,
    runs: Arc<AtomicUsize>,
    fail_once: Option<Arc<AtomicBool>>,
}

impl StoreMigration for StepMigration {
    fn id(&self) -> u64 {
        self.id
    }
    fn name(&self) -> &'static str {
        self.name
    }
    fn description(&self) -> &'static str {
        "integration test step"
    }
    fn apply(&self, store: &Store) -> Result<MigrationOutcome, StoreError> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        if let Some(flag) = &self.fail_once
            && flag.swap(false, Ordering::SeqCst)
        {
            return Err(StoreError::Replication("transient I/O error".into()));
        }
        let key = format!("test/step-{}", self.id);
        store.put(Bytes::from(key), Bytes::from_static(b"applied"))?;
        Ok(MigrationOutcome {
            keys_scanned: 1,
            keys_updated: 1,
            details: format!("applied step {}", self.id),
        })
    }
}

#[test]
fn schema_version_and_history_persist_across_reopen() {
    let dir = TempDir::new().unwrap();
    {
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        let rep = store
            .run_migrations(MigrationOptions {
                target_version: Some(2),
                snapshot_label: Some("v0.5-to-v0.6".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(rep.version_after, 2);
        assert_eq!(
            rep.snapshot_name.as_deref(),
            Some("pre-upgrade-v0.5-to-v0.6")
        );
        store.flush().unwrap();
    }

    // Reopen from disk and resume only migration #3.
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    assert_eq!(store.schema_version().unwrap(), 2);
    assert_eq!(store.migration_history().unwrap().len(), 2);

    let rep = store
        .run_migrations(MigrationOptions {
            no_snapshot: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(rep.version_before, 2);
    assert_eq!(rep.version_after, 3);
    assert_eq!(rep.applied.len(), 1);
    assert_eq!(rep.applied[0].id, 3);
    assert!(rep.snapshot_name.is_none());
    assert_eq!(store.migration_history().unwrap().len(), 3);
}

#[test]
fn corrupt_snapshot_halts_builtin_migration_2_preserving_counter_at_1() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    store
        .put(
            Bytes::from_static(b"snapshots/corrupted-snap"),
            Bytes::from_static(b"not-a-valid-TKSN-payload"),
        )
        .unwrap();

    let err = store
        .run_migrations(MigrationOptions {
            no_snapshot: true,
            ..Default::default()
        })
        .unwrap_err();
    match err {
        StoreError::MigrationFailed {
            id,
            current_version,
            ..
        } => {
            assert_eq!(id, 2);
            assert_eq!(current_version, 1);
        }
        other => panic!("expected MigrationFailed at id=2, got {other:?}"),
    }
    assert_eq!(store.schema_version().unwrap(), 1);

    // Removing the corrupt snapshot lets retry resume cleanly at #2 and finish #3.
    store.delete(b"snapshots/corrupted-snap").unwrap();
    let resumed = store
        .run_migrations(MigrationOptions {
            no_snapshot: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(resumed.version_before, 1);
    assert_eq!(resumed.version_after, 3);
    assert_eq!(resumed.applied.len(), 2);
    assert_eq!(resumed.applied[0].id, 2);
    assert_eq!(resumed.applied[1].id, 3);
}

#[test]
fn namespace_rollback_preserves_system_schema_version() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    store
        .put(
            Bytes::from_static(b"k8s/v1/configmaps/payments/cfg"),
            Bytes::from_static(b"v1"),
        )
        .unwrap();
    store
        .save_named_snapshot_scoped("payments-snap", None, Some("payments"), None)
        .unwrap();

    store
        .run_migrations(MigrationOptions {
            no_snapshot: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(store.schema_version().unwrap(), 3);

    store
        .put(
            Bytes::from_static(b"k8s/v1/configmaps/payments/cfg"),
            Bytes::from_static(b"v2"),
        )
        .unwrap();

    // Rolling back only the `payments` namespace must NOT touch `system/schema_version`.
    store
        .apply_named_snapshot(
            "payments-snap",
            RollbackApplyOptions {
                dry_run: false,
                no_backup: true,
            },
        )
        .unwrap();
    assert_eq!(
        store.get(b"k8s/v1/configmaps/payments/cfg").unwrap().value,
        Bytes::from_static(b"v1")
    );
    assert_eq!(store.schema_version().unwrap(), 3);
}

#[test]
fn corrupt_schema_version_key_is_rejected() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    store
        .put(
            Bytes::from_static(SCHEMA_VERSION_KEY),
            Bytes::from_static(b"not-a-number"),
        )
        .unwrap();
    assert!(matches!(
        store.schema_version(),
        Err(StoreError::CorruptSchemaVersion(_))
    ));
}

#[test]
fn partial_step_by_step_resume_never_reexecutes_completed_steps() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    let r1 = Arc::new(AtomicUsize::new(0));
    let r2 = Arc::new(AtomicUsize::new(0));
    let r3 = Arc::new(AtomicUsize::new(0));
    let fail3 = Arc::new(AtomicBool::new(true));

    let reg = MigrationRegistry::new(vec![
        Box::new(StepMigration {
            id: 1,
            name: "m1",
            runs: r1.clone(),
            fail_once: None,
        }),
        Box::new(StepMigration {
            id: 2,
            name: "m2",
            runs: r2.clone(),
            fail_once: None,
        }),
        Box::new(StepMigration {
            id: 3,
            name: "m3",
            runs: r3.clone(),
            fail_once: Some(fail3),
        }),
    ])
    .unwrap();

    // Run to v1 first.
    let rep1 = store
        .run_migrations_with_registry(
            &reg,
            MigrationOptions {
                target_version: Some(1),
                no_snapshot: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(rep1.version_after, 1);

    // Run to v3 -> fails at 3 after committing 2.
    let err = store
        .run_migrations_with_registry(
            &reg,
            MigrationOptions {
                target_version: Some(3),
                ..Default::default()
            },
        )
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::MigrationFailed {
            id: 3,
            current_version: 2,
            ..
        }
    ));
    assert_eq!(r1.load(Ordering::SeqCst), 1);
    assert_eq!(r2.load(Ordering::SeqCst), 1);
    assert_eq!(r3.load(Ordering::SeqCst), 1);

    // Retry -> only runs 3.
    let rep3 = store
        .run_migrations_with_registry(&reg, MigrationOptions::default())
        .unwrap();
    assert_eq!(rep3.version_before, 2);
    assert_eq!(rep3.version_after, 3);
    assert_eq!(r1.load(Ordering::SeqCst), 1);
    assert_eq!(r2.load(Ordering::SeqCst), 1);
    assert_eq!(r3.load(Ordering::SeqCst), 2);
}
