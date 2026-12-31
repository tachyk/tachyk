//! Integration tests against a real local MinIO server with S3 Object Lock.
//!
//! The tests start the MinIO binary given by `TACHYK_TEST_MINIO_BIN` (default
//! `/tmp/minio`) on a free loopback port and stop it afterwards. When the binary
//! is missing they print a skip note and return.

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::s3::{ObjectLockMode, ObjectLockRetention};
use super::*;
use crate::{Store, StoreConfig};

const ACCESS_KEY: &str = "gb311minio";
const SECRET_KEY: &str = "gb311minio-secret";

struct Minio {
    child: Child,
    endpoint: String,
    _dir: tempfile::TempDir,
}

impl Drop for Minio {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn minio_binary() -> Option<PathBuf> {
    let path = std::env::var_os("TACHYK_TEST_MINIO_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/minio"));
    path.is_file().then_some(path)
}

async fn start_minio() -> Option<Minio> {
    let Some(bin) = minio_binary() else {
        eprintln!("skipping: MinIO binary not found (set TACHYK_TEST_MINIO_BIN)");
        return None;
    };
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = tempfile::tempdir().unwrap();
    let mut minio = Minio {
        child: Command::new(bin)
            .args([
                "server",
                dir.path().to_str().unwrap(),
                "--address",
                &format!("127.0.0.1:{port}"),
            ])
            .env("MINIO_ROOT_USER", ACCESS_KEY)
            .env("MINIO_ROOT_PASSWORD", SECRET_KEY)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start minio"),
        endpoint: String::new(),
        _dir: dir,
    };
    let endpoint = format!("http://127.0.0.1:{port}");
    let http = reqwest::Client::new();
    for _ in 0..100 {
        if http
            .get(format!("{endpoint}/minio/health/live"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            minio.endpoint = endpoint;
            return Some(minio);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("minio did not become ready");
}

fn client(endpoint: &str) -> S3Client {
    S3Client::new(
        S3ClientConfig {
            endpoint: Some(endpoint.to_string()),
            region: "us-east-1".into(),
            force_path_style: Some(true),
            timeout: Duration::from_secs(10),
            ..S3ClientConfig::default()
        },
        S3Credentials::new(ACCESS_KEY, SECRET_KEY, None).unwrap(),
    )
    .unwrap()
}

/// Creates a bucket, optionally with Object Lock enabled.
async fn create_bucket(s3: &S3Client, bucket: &str, object_lock: bool) {
    let (url, host, uri) = s3.build_url(bucket, "").unwrap();
    let extra = if object_lock {
        vec![("x-amz-bucket-object-lock-enabled", "true".to_string())]
    } else {
        Vec::new()
    };
    let headers = s3
        .sign_request_with_headers(
            "PUT",
            &host,
            &uri,
            &BTreeMap::new(),
            &[],
            None,
            &extra,
            SystemTime::now(),
        )
        .unwrap();
    // The health endpoint can answer before the object layer is initialized;
    // retry while MinIO reports XMinioServerNotInitialized.
    let http = reqwest::Client::new();
    let mut status;
    let mut body;
    let mut attempt = 0;
    loop {
        let resp = http
            .put(&url)
            .headers(headers.clone())
            .send()
            .await
            .unwrap();
        status = resp.status();
        body = resp.text().await.unwrap_or_default().replace('\n', " ");
        attempt += 1;
        if status.as_u16() != 503 || !body.contains("XMinioServerNotInitialized") || attempt >= 100
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(
        status.is_success(),
        "create bucket {bucket}: HTTP {status}: {body}"
    );
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn source_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
    store
        .put(
            b"k8s/v1/pods/default/web-0".as_slice(),
            b"{\"v\":1}".as_slice(),
        )
        .unwrap();
    store.snapshot().unwrap();
    drop(store);
    dir
}

fn opts(lock: Option<ObjectLockRetention>) -> BackupOptions {
    BackupOptions {
        encryption_key: None,
        cipher: BackupCipher::Aes256Gcm,
        extra_paths: Vec::new(),
        object_lock: lock,
    }
}

/// Uploads a plain backup object with a chosen timestamp in its name.
async fn put_named(
    s3: &S3Client,
    bucket: &str,
    stamp: &str,
    lock: Option<ObjectLockRetention>,
) -> String {
    let key = format!("tiered/tachyk-backup-{stamp}.tar.gz");
    match lock {
        Some(l) => s3
            .put_object_with_lock(bucket, &key, b"payload".to_vec(), "application/gzip", &l)
            .await
            .unwrap(),
        None => s3
            .put_object(bucket, &key, b"payload".to_vec(), "application/gzip")
            .await
            .unwrap(),
    }
    key
}

async fn keys(s3: &S3Client, bucket: &str, prefix: &str) -> Vec<String> {
    let mut k: Vec<String> = s3
        .list_objects(bucket, prefix)
        .await
        .unwrap()
        .into_iter()
        .map(|o| o.key)
        .collect();
    k.sort();
    k
}

#[tokio::test]
async fn minio_object_lock_headers_prune_and_restore() {
    let Some(minio) = start_minio().await else {
        return;
    };
    let s3 = client(&minio.endpoint);
    create_bucket(&s3, "locked", true).await;
    create_bucket(&s3, "plain", false).await;

    assert!(s3.bucket_object_lock_enabled("locked").await.unwrap());
    assert!(!s3.bucket_object_lock_enabled("plain").await.unwrap());

    // Uploading with --object-lock-days to a bucket without Object Lock fails clearly.
    let src = source_dir();
    let err = create_backup(
        src.path(),
        &BackupTarget::parse("s3://plain/dr/").unwrap(),
        &opts(Some(ObjectLockRetention::for_days(
            ObjectLockMode::Governance,
            1,
            now(),
        ))),
        Some(&s3),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, BackupError::ObjectLockNotEnabled(_)), "{err}");
    assert!(
        err.to_string()
            .contains("does not have S3 Object Lock enabled")
    );
    assert!(keys(&s3, "plain", "dr/").await.is_empty());

    // Real backups with GOVERNANCE and COMPLIANCE retention carry lock headers.
    let gov_until = ObjectLockRetention::for_days(ObjectLockMode::Governance, 2, now());
    let gov = create_backup(
        src.path(),
        &BackupTarget::parse("s3://locked/real/gov.tar.gz").unwrap(),
        &opts(Some(gov_until)),
        Some(&s3),
    )
    .await
    .unwrap();
    let comp = create_backup(
        src.path(),
        &BackupTarget::parse("s3://locked/real/comp.tar.gz").unwrap(),
        &opts(Some(ObjectLockRetention::for_days(
            ObjectLockMode::Compliance,
            3,
            now(),
        ))),
        Some(&s3),
    )
    .await
    .unwrap();
    assert!(gov.destination.ends_with("real/gov.tar.gz"));
    assert!(comp.destination.ends_with("real/comp.tar.gz"));
    let st = s3
        .object_lock_status("locked", "real/gov.tar.gz")
        .await
        .unwrap();
    assert_eq!(st.mode.as_deref(), Some("GOVERNANCE"));
    assert_eq!(
        retention::parse_utc_timestamp(st.retain_until.as_deref().unwrap()),
        Some(gov_until.retain_until_unix_secs)
    );
    let st = s3
        .object_lock_status("locked", "real/comp.tar.gz")
        .await
        .unwrap();
    assert_eq!(st.mode.as_deref(), Some("COMPLIANCE"));
    assert!(st.is_locked_at(now()));

    // Tiered set: newest per day over several days, plus older locked backups.
    let lock = Some(ObjectLockRetention::for_days(
        ObjectLockMode::Governance,
        1,
        now(),
    ));
    let names = [
        ("20261229T100000Z", None),
        ("20261229T090000Z", None),
        ("20261228T100000Z", None),
        ("20261227T100000Z", lock),
        ("20261220T100000Z", lock),
        ("20261210T100000Z", None),
    ];
    for (stamp, l) in names {
        put_named(&s3, "locked", stamp, l).await;
    }
    let target = BackupTarget::parse("s3://locked/tiered/").unwrap();
    let policy = RetentionPolicy {
        keep_last: Some(1),
        keep_daily: Some(2),
        ..Default::default()
    };

    let dry = prune_backups_with_policy(
        &target,
        &PruneOptions {
            policy,
            dry_run: true,
        },
        Some(&s3),
    )
    .await
    .unwrap();
    assert_eq!(dry.kept, 2, "{dry:?}");
    assert_eq!(dry.deleted, 2, "{dry:?}");
    assert_eq!(dry.skipped_locked.len(), 2, "{dry:?}");
    assert_eq!(keys(&s3, "locked", "tiered/").await.len(), 6);

    let pruned = prune_backups_with_policy(
        &target,
        &PruneOptions {
            policy,
            dry_run: false,
        },
        Some(&s3),
    )
    .await
    .unwrap();
    assert_eq!(pruned.deleted, 2, "{pruned:?}");
    assert_eq!(pruned.skipped_locked.len(), 2, "{pruned:?}");
    assert!(
        pruned
            .skipped_locked
            .iter()
            .all(|l| l.mode.as_deref() == Some("GOVERNANCE"))
    );
    assert_eq!(
        keys(&s3, "locked", "tiered/").await,
        vec![
            "tiered/tachyk-backup-20261220T100000Z.tar.gz",
            "tiered/tachyk-backup-20261227T100000Z.tar.gz",
            "tiered/tachyk-backup-20261228T100000Z.tar.gz",
            "tiered/tachyk-backup-20261229T100000Z.tar.gz",
        ]
    );

    // Count-based prune also refuses to hide locked objects behind delete markers.
    // Count-based prune orders by LastModified; whichever unlocked objects it
    // selects, the two locked objects must survive and stay visible.
    let count = prune_backups(&target, 1, Some(&s3)).await.unwrap();
    let locked_left = [
        "tiered/tachyk-backup-20261220T100000Z.tar.gz",
        "tiered/tachyk-backup-20261227T100000Z.tar.gz",
    ];
    for l in locked_left {
        assert!(
            !count.deleted_locations.iter().any(|d| d.ends_with(l)),
            "{count:?}"
        );
    }
    assert_eq!(count.deleted + count.skipped_locked.len(), 3, "{count:?}");
    let after = keys(&s3, "locked", "tiered/").await;
    for l in locked_left {
        assert!(after.iter().any(|k| k == l), "{after:?}");
    }
    let listed = list_backups(&target, Some(&s3)).await.unwrap();
    assert_eq!(listed.len(), after.len(), "{listed:?}");
    assert_eq!(listed.len(), 4 - count.deleted, "{listed:?}");

    // A retained, locked real backup still restores byte-for-byte usable state.
    let restore_dir = tempfile::tempdir().unwrap();
    let out = restore_dir.path().join("restored");
    let summary = restore_backup(
        &BackupTarget::parse("s3://locked/real/comp.tar.gz").unwrap(),
        &out,
        None,
        false,
        Some(&s3),
    )
    .await
    .unwrap();
    assert!(summary.restored_files > 0);
    let restored = Store::open(&out, StoreConfig::default()).unwrap();
    assert_eq!(
        restored
            .get(b"k8s/v1/pods/default/web-0".as_slice())
            .map(|e| e.value.to_vec()),
        Some(b"{\"v\":1}".to_vec())
    );
    assert!(fs::read_dir(&out).unwrap().next().is_some());
}

#[tokio::test]
async fn minio_scheduled_backups_apply_tiered_retention_and_object_lock() {
    let Some(minio) = start_minio().await else {
        return;
    };
    let s3 = client(&minio.endpoint);
    create_bucket(&s3, "sched", true).await;
    let src = source_dir();
    let store = Store::open(src.path(), StoreConfig::default()).unwrap();

    // Older unlocked backups and one older locked backup.
    for stamp in ["20261201T000000Z", "20261202T000000Z", "20261203T000000Z"] {
        let key = format!("scheduled/tachyk-backup-{stamp}.tar.gz");
        s3.put_object("sched", &key, b"old".to_vec(), "application/gzip")
            .await
            .unwrap();
    }
    s3.put_object_with_lock(
        "sched",
        "scheduled/tachyk-backup-20261101T000000Z.tar.gz",
        b"old-locked".to_vec(),
        "application/gzip",
        &ObjectLockRetention::for_days(ObjectLockMode::Compliance, 5, now()),
    )
    .await
    .unwrap();

    let cfg = BackupScheduleConfig {
        s3: S3ClientConfig {
            endpoint: Some(minio.endpoint.clone()),
            region: "us-east-1".into(),
            force_path_style: Some(true),
            timeout: Duration::from_secs(10),
            ..S3ClientConfig::default()
        },
        bucket: "sched".into(),
        prefix: "scheduled".into(),
        interval: parse_duration_str("1h").unwrap(),
        retention: 24,
        retention_policy: Some(RetentionPolicy::count(2)),
        object_lock: Some((ObjectLockMode::Governance, 1)),
        encryption_key: None,
        cipher: BackupCipher::Aes256Gcm,
        credentials: S3Credentials::new(ACCESS_KEY, SECRET_KEY, None).unwrap(),
        extra_paths: Vec::new(),
    };
    let summary = run_scheduled_backup_once(&store, src.path(), &cfg)
        .await
        .unwrap();
    let uploaded = summary.destination.rsplit('/').next().unwrap().to_string();
    let st = s3
        .object_lock_status("sched", &format!("scheduled/{uploaded}"))
        .await
        .unwrap();
    assert_eq!(st.mode.as_deref(), Some("GOVERNANCE"), "{st:?}");

    // keep-last=2 keeps the new backup and 20261203; 20261201/20261202 are deleted;
    // the locked 20261101 backup survives.
    assert_eq!(
        keys(&s3, "sched", "scheduled/").await,
        vec![
            "scheduled/tachyk-backup-20261101T000000Z.tar.gz".to_string(),
            "scheduled/tachyk-backup-20261203T000000Z.tar.gz".to_string(),
            format!("scheduled/{uploaded}"),
        ]
    );
}
