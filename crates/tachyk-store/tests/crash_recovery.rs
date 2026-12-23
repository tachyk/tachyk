use bytes::Bytes;
use std::fs::OpenOptions;
use std::io::Write;
use std::process::Command;
use tachyk_store::{Store, StoreConfig};
use tachyk_wal::WAL_FILENAME;
use tempfile::TempDir;

const CHILD_ENV: &str = "TACHYK_CRASH_CHILD_DIR";

/// Spawns a real child process that writes 200 committed entries, updates 20, deletes 10,
/// waits for durability, and immediately terminates abruptly via `std::process::abort()`
/// (SIGABRT — no Drop, no graceful shutdown). The parent then reopens the store and verifies
/// 0 committed entries were lost.
#[test]
fn crash_recovery_zero_data_loss_after_abort() {
    if let Ok(dir) = std::env::var(CHILD_ENV) {
        let store = Store::open(&dir, StoreConfig::default()).expect("child open store");
        let mut last_rev = 0;
        for i in 0..200u32 {
            let receipt = store
                .put(format!("pods/ns/pod-{i:04}"), format!("spec-v1-{i}"))
                .expect("child put");
            last_rev = receipt.revision;
        }
        for i in 0..20u32 {
            let receipt = store
                .put(format!("pods/ns/pod-{i:04}"), format!("spec-v2-{i}"))
                .expect("child update");
            last_rev = receipt.revision;
        }
        for i in 190..200u32 {
            let receipt = store
                .delete(format!("pods/ns/pod-{i:04}").as_bytes())
                .expect("child delete")
                .expect("key existed");
            last_rev = receipt.revision;
        }
        // Guarantee durability for all 230 mutations, then crash hard without Drop!
        store
            .wait_durable_blocking(last_rev)
            .expect("child wait_durable");
        std::process::abort();
    }

    let dir = TempDir::new().unwrap();
    let exe = std::env::current_exe().unwrap();
    let status = Command::new(exe)
        .arg("--exact")
        .arg("crash_recovery_zero_data_loss_after_abort")
        .arg("--nocapture")
        .env(CHILD_ENV, dir.path())
        .status()
        .expect("spawn crash child");

    assert!(
        !status.success(),
        "expected child process to terminate abnormally via abort()"
    );

    // Reopen store after hard crash and verify 0 committed entries lost.
    let recovered = Store::open(dir.path(), StoreConfig::default()).unwrap();
    assert_eq!(recovered.current_revision(), 230);
    assert_eq!(recovered.durable_revision(), 230);
    assert_eq!(recovered.live_keys(), 190);

    for i in 0..20u32 {
        let e = recovered
            .get(format!("pods/ns/pod-{i:04}").as_bytes())
            .expect("updated key missing after crash");
        assert_eq!(e.value, Bytes::from(format!("spec-v2-{i}")));
        assert_eq!(e.version, 2);
    }
    for i in 20..190u32 {
        let e = recovered
            .get(format!("pods/ns/pod-{i:04}").as_bytes())
            .expect("key missing after crash");
        assert_eq!(e.value, Bytes::from(format!("spec-v1-{i}")));
        assert_eq!(e.version, 1);
    }
    for i in 190..200u32 {
        assert!(
            recovered
                .get(format!("pods/ns/pod-{i:04}").as_bytes())
                .is_none(),
            "deleted key resurrected after crash"
        );
    }
}

/// Verifies snapshot + post-snapshot WAL replay + torn-tail corruption recovery.
#[test]
fn crash_recovery_snapshot_and_torn_tail() {
    let dir = TempDir::new().unwrap();
    {
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        for i in 0..100u32 {
            store
                .put(format!("cfg/item-{i:03}"), format!("val-{i}"))
                .unwrap();
        }
        let snap_stats = store.snapshot().unwrap();
        assert_eq!(snap_stats.snapshot_rev, 100);
        assert_eq!(snap_stats.entry_count, 100);

        for i in 100..150u32 {
            store
                .put(format!("cfg/item-{i:03}"), format!("val-{i}"))
                .unwrap();
        }
        store.flush().unwrap();
    }

    // Inject a torn/corrupt tail frame at the end of wal.log
    let wal_path = dir.path().join(WAL_FILENAME);
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[0xFF, 0x00, 0x00, 0x00, 0x12, 0x34, 0x56, 0x78, 0x01, 0x99])
            .unwrap();
        f.sync_all().unwrap();
    }

    let reopened = Store::open(dir.path(), StoreConfig::default()).unwrap();
    let st = reopened.status();
    assert_eq!(st.live_keys, 150);
    assert_eq!(st.revision, 150);
    assert_eq!(st.snapshot_revision, 100);
    assert_eq!(st.recovery.snapshot_entries, 100);
    assert_eq!(st.recovery.replayed_wal_entries, 50);
    assert_eq!(st.recovery.truncated_tail_bytes, 10);

    for i in 0..150u32 {
        let e = reopened
            .get(format!("cfg/item-{i:03}").as_bytes())
            .expect("entry missing after snapshot+WAL+torn-tail recovery");
        assert_eq!(e.value, Bytes::from(format!("val-{i}")));
    }
}
