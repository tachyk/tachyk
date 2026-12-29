use bytes::Bytes;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tachyk_store::{Store, StoreConfig, WatchError};
use tachyk_wal::format::encode_snapshot;
use tachyk_wal::{SNAPSHOT_FILENAME, WAL_FILENAME, WalSnapshotEntry};
use tempfile::TempDir;

const SIGKILL_CHILD_DIR_ENV: &str = "TACHYK_SIGKILL_CHILD_DIR";
const SIGKILL_ORACLE_ENV: &str = "TACHYK_SIGKILL_ORACLE";

/// Repeatedly spawns a child process that writes concurrently across 4 threads, logs every
/// durably confirmed (rev, key, value) to an external oracle AFTER `wait_durable_blocking`,
/// and kills it with `SIGKILL` (`Child::kill()`) at random moments while writes are in flight.
/// Runs 25 crash-restart cycles against the same data directory and asserts 0 lost committed entries.
#[test]
fn hardening_repeated_sigkill_under_concurrent_write_load() {
    if let (Ok(dir), Ok(oracle_path)) = (
        std::env::var(SIGKILL_CHILD_DIR_ENV),
        std::env::var(SIGKILL_ORACLE_ENV),
    ) {
        let store = Arc::new(Store::open(&dir, StoreConfig::default()).expect("child open store"));
        let oracle_file = Arc::new(Mutex::new(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&oracle_path)
                .expect("open oracle"),
        ));

        let mut handles = Vec::new();
        for tid in 0..4u32 {
            let s = Arc::clone(&store);
            let o = Arc::clone(&oracle_file);
            handles.push(thread::spawn(move || {
                let mut seq = 0u64;
                loop {
                    let key = format!("ns/t{tid}/k{:03}", seq % 64);
                    let val = format!("v-{tid}-{seq}");
                    let receipt = s.put(key.clone(), val.clone()).expect("put");
                    s.wait_durable_blocking(receipt.revision)
                        .expect("wait_durable");
                    {
                        let mut f = o.lock();
                        let line = format!("OK\t{}\t{}\t{}\tEND\n", receipt.revision, key, val);
                        f.write_all(line.as_bytes()).expect("write oracle");
                        f.flush().expect("flush oracle");
                    }
                    seq += 1;
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        return;
    }

    let dir = TempDir::new().unwrap();
    let data_dir = dir.path().join("data");
    let exe = std::env::current_exe().unwrap();

    let cycles = 25usize;
    let mut rng_state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_delay_ms = || -> u64 {
        // Simple deterministic xorshift64 for reproducible randomized kill intervals (15..=50 ms)
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        15 + (rng_state % 36)
    };

    let mut total_oracle_entries = 0usize;
    let mut expected: HashMap<String, (u64, String)> = HashMap::new();

    for cycle in 0..cycles {
        let cycle_oracle = dir.path().join(format!("oracle_cycle_{cycle:02}.log"));
        let mut child = Command::new(&exe)
            .arg("--exact")
            .arg("hardening_repeated_sigkill_under_concurrent_write_load")
            .arg("--nocapture")
            .env(SIGKILL_CHILD_DIR_ENV, &data_dir)
            .env(SIGKILL_ORACLE_ENV, &cycle_oracle)
            .spawn()
            .expect("spawn sigkill child");

        // Start the kill interval only after this cycle has recorded durable writes.
        // A fixed delay from process start can kill the child during startup or
        // recovery on a slow runner, leaving too few committed writes.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let committed = match fs::read(&cycle_oracle) {
                Ok(content) => String::from_utf8_lossy(&content)
                    .split_inclusive('\n')
                    .filter(|line| line.starts_with("OK\t") && line.ends_with("\tEND\n"))
                    .count(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
                Err(e) => panic!("cycle {cycle}: cannot read oracle: {e}"),
            };
            if committed >= 5 {
                break;
            }
            let exited = child.try_wait().expect("poll sigkill child");
            if exited.is_some() || Instant::now() >= deadline {
                let _ = child.kill();
                let status = child.wait().expect("wait sigkill child");
                panic!(
                    "cycle {cycle}: child recorded only {committed} durable writes before SIGKILL (status: {status})"
                );
            }
            thread::sleep(Duration::from_millis(2));
        }

        thread::sleep(Duration::from_millis(next_delay_ms()));
        // Hard SIGKILL (kill -9) while all 4 threads are actively writing & fdatasyncing!
        let _ = child.kill();
        let status = child.wait().expect("wait killed child");
        assert!(
            !status.success(),
            "cycle {cycle}: child must terminate via SIGKILL"
        );

        // Parse only complete framed oracle lines from this cycle (ignores partial line torn by SIGKILL)
        if cycle_oracle.exists() {
            let content = fs::read_to_string(&cycle_oracle).unwrap();
            for line in content.lines() {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() == 5
                    && parts[0] == "OK"
                    && parts[4] == "END"
                    && let Ok(rev) = parts[1].parse::<u64>()
                {
                    total_oracle_entries += 1;
                    let entry = expected
                        .entry(parts[2].to_string())
                        .or_insert((0, String::new()));
                    if rev > entry.0 {
                        *entry = (rev, parts[3].to_string());
                    }
                }
            }
        }

        // Reopen store after SIGKILL and assert 0 lost committed entries!
        let recovered = Store::open(&data_dir, StoreConfig::default())
            .unwrap_or_else(|e| panic!("cycle {cycle}: recovery failed: {e}"));

        for (k, (oracle_rev, oracle_val)) in &expected {
            let got = recovered.get(k.as_bytes()).unwrap_or_else(|| {
                panic!("cycle {cycle}: committed key {k} (rev {oracle_rev}) lost after SIGKILL!")
            });
            assert!(
                got.mod_revision >= *oracle_rev,
                "cycle {cycle}: key {k} regressed from rev {oracle_rev} to {}",
                got.mod_revision
            );
            if got.mod_revision == *oracle_rev {
                assert_eq!(
                    got.value,
                    Bytes::from(oracle_val.clone()),
                    "cycle {cycle}: value mismatch for {k} at rev {oracle_rev}"
                );
            }
        }
    }

    assert!(
        total_oracle_entries > 100,
        "expected substantial concurrent committed writes across 25 SIGKILL cycles, got {total_oracle_entries}"
    );
}

/// Verifies crash safety during both phases of snapshot + WAL compaction:
/// 1) Crash while writing snapshot.tmp (corrupt/partial tmp left behind)
/// 2) Crash right after atomic rename to snapshot.bin, before wal.log compaction finishes
#[test]
fn hardening_crash_during_snapshot_and_compaction() {
    let dir = TempDir::new().unwrap();
    {
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        for i in 0..80u32 {
            store
                .put(format!("deploy/app-{i:03}"), format!("rev1-{i}"))
                .unwrap();
        }
        store.flush().unwrap();
    }

    // Case 1: Crash during snapshot.tmp write (existing WAL intact, corrupt snapshot.tmp left)
    fs::write(dir.path().join("snapshot.tmp"), b"PARTIAL_CORRUPT_SNAP").unwrap();
    {
        let recovered = Store::open(dir.path(), StoreConfig::default()).unwrap();
        assert_eq!(recovered.live_keys(), 80);
        assert_eq!(recovered.current_revision(), 80);
        assert!(!dir.path().join("snapshot.tmp").exists());
    }

    // Case 2: Crash AFTER snapshot.bin rename at rev 50, BEFORE wal.log was compacted (wal.log still has 1..=80 + partial wal.tmp)
    let snap_entries: Vec<WalSnapshotEntry> = (0..50u32)
        .map(|i| WalSnapshotEntry {
            key: Bytes::from(format!("deploy/app-{i:03}")),
            value: Bytes::from(format!("rev1-{i}")),
            create_revision: u64::from(i + 1),
            mod_revision: u64::from(i + 1),
            version: 1,
        })
        .collect();
    let encoded_snap = encode_snapshot(50, &snap_entries).unwrap();
    fs::write(dir.path().join(SNAPSHOT_FILENAME), &encoded_snap).unwrap();
    fs::write(dir.path().join("wal.tmp"), b"TRUNCATED_WAL_TMP").unwrap();

    let recovered = Store::open(dir.path(), StoreConfig::default()).unwrap();
    assert!(!dir.path().join("wal.tmp").exists());
    assert_eq!(recovered.live_keys(), 80);
    assert_eq!(recovered.current_revision(), 80);
    for i in 0..80u32 {
        let e = recovered
            .get(format!("deploy/app-{i:03}").as_bytes())
            .expect("entry missing after interrupted compaction");
        assert_eq!(e.value, Bytes::from(format!("rev1-{i}")));
    }
}

/// Fires a 10,000-event burst with a slow subscriber (not draining) and a fast subscriber.
/// Asserts that the hot path never blocks/deadlocks, the slow subscriber receives WatchError::Lagged,
/// and both subscribers cleanly receive subsequent events after the burst.
#[tokio::test]
async fn hardening_watch_backpressure_and_lagged_subscriber() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(
        dir.path(),
        StoreConfig {
            watch_capacity: 128,
            keep_history: false,
            ..StoreConfig::default()
        },
    )
    .unwrap();

    let mut slow_watch = store.watch("burst/");
    let mut fast_watch = store.watch("burst/");

    let fast_task = tokio::spawn(async move {
        let mut received = 0usize;
        let mut lagged = 0u64;
        loop {
            match fast_watch.recv().await {
                Ok(ev) => {
                    received += 1;
                    if ev.key == Bytes::from_static(b"burst/sentinel") {
                        break;
                    }
                }
                Err(WatchError::Lagged(n)) => lagged += n,
                Err(WatchError::Closed) => break,
            }
        }
        (received, lagged)
    });

    // Yield once so fast_task is polling
    tokio::task::yield_now().await;

    let t0 = Instant::now();
    for i in 0..10_000u32 {
        store
            .put(format!("burst/k-{i:05}"), format!("v-{i}"))
            .unwrap();
    }
    let burst_elapsed = t0.elapsed();
    assert!(
        burst_elapsed < Duration::from_secs(5),
        "hot path blocked under slow watcher: took {burst_elapsed:?}"
    );

    // Slow subscriber must report explicit Lagged error rather than blocking the producer.
    let slow_err = slow_watch.recv().await.unwrap_err();
    match slow_err {
        WatchError::Lagged(n) => assert!(n > 0, "expected positive lag count"),
        other => panic!("expected WatchError::Lagged, got {other:?}"),
    }

    // Emit a post-burst sentinel and verify both watchers recover cleanly.
    store.put("burst/sentinel", "done").unwrap();

    // Drain slow watcher until sentinel arrives
    let mut saw_sentinel = false;
    for _ in 0..256 {
        match slow_watch.recv().await {
            Ok(ev) if ev.key == Bytes::from_static(b"burst/sentinel") => {
                saw_sentinel = true;
                break;
            }
            Ok(_) | Err(WatchError::Lagged(_)) => continue,
            Err(WatchError::Closed) => break,
        }
    }
    assert!(saw_sentinel, "slow watcher failed to recover after lag");

    let (fast_received, _fast_lagged) = fast_task.await.unwrap();
    assert!(fast_received > 0);
}

/// Tests empty values, UTF-8/emoji/binary keys, 4 MiB payload round-trip + WAL recovery,
/// and explicit detection of mid-file CRC corruption.
#[test]
fn hardening_edge_cases_large_payloads_special_keys_and_mid_file_corruption() {
    let dir = TempDir::new().unwrap();
    let big_val = Bytes::from(vec![0x5Au8; 4 * 1024 * 1024]); // 4 MiB
    let utf8_key = "pods/🚀/ключ-ümlaut-测试";
    let binary_key = vec![b'b', b'i', b'n', 0x00, b'k', b'e', b'y', 0xFF, 0xFE, 0x01];

    {
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        store.put("empty-value-key", Bytes::new()).unwrap();
        store.put(utf8_key, "hello-welt-привет").unwrap();
        store
            .put(binary_key.clone(), vec![0x00u8, 0x01, 0x02, 0xFF])
            .unwrap();
        store.put("large-4mib", big_val.clone()).unwrap();
        for i in 0..10u32 {
            store.put(format!("tail/{i}"), format!("ok-{i}")).unwrap();
        }
        store.flush().unwrap();
    }

    // Reopen and verify exact byte-for-byte recovery
    {
        let reopened = Store::open(dir.path(), StoreConfig::default()).unwrap();
        assert_eq!(reopened.get(b"empty-value-key").unwrap().value.len(), 0);
        assert_eq!(
            reopened.get(utf8_key.as_bytes()).unwrap().value,
            Bytes::from_static("hello-welt-привет".as_bytes())
        );
        assert_eq!(
            reopened.get(&binary_key).unwrap().value,
            Bytes::from_static(&[0x00, 0x01, 0x02, 0xFF])
        );
        let got_big = reopened.get(b"large-4mib").unwrap();
        assert_eq!(got_big.value.len(), 4 * 1024 * 1024);
        assert_eq!(got_big.value, big_val);
    }

    // Inject a mid-file bitflip inside the first frame (followed by valid frames)
    let wal_path = dir.path().join(WAL_FILENAME);
    let mut wal_bytes = fs::read(&wal_path).unwrap();
    wal_bytes[12 + 8 + 18] ^= 0x80; // flip bit in first frame payload
    fs::write(&wal_path, &wal_bytes).unwrap();

    let res = Store::open(dir.path(), StoreConfig::default());
    assert!(
        res.is_err(),
        "Store::open must return an error on mid-file CRC corruption instead of silently truncating"
    );
}
