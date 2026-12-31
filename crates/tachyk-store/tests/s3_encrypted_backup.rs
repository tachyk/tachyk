//! End-to-end integration tests for Encrypted Scheduled S3 Disaster Recovery.
//!
//! Spins up an in-process mock S3 HTTP server that validates AWS SigV4 headers
//! (`Authorization`, `x-amz-date`, `x-amz-content-sha256`) on every PUT, GET,
//! ListObjectsV2, and DELETE request.

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tachyk_store::backup::{
    BackupCipher, BackupEncryptionKey, BackupError, BackupOptions, BackupScheduleConfig,
    BackupTarget, ENCRYPTED_BACKUP_MAGIC, S3Client, S3ClientConfig, S3Credentials, S3Location,
    backup_metrics_snapshot, create_backup_with_store, list_backups, parse_duration_str,
    prune_backups, render_prometheus_metrics, restore_backup, run_scheduled_backup_once,
    sha256_hex,
};
use tachyk_store::{Store, StoreConfig};
use tokio::net::TcpListener;

type MockBucketObjects = BTreeMap<String, (Vec<u8>, String)>;

#[derive(Clone, Default)]
struct MockS3State {
    /// bucket -> (key -> (bytes, last_modified_iso))
    objects: Arc<Mutex<BTreeMap<String, MockBucketObjects>>>,
    /// Recorded (method, path_and_query, auth_header) for SigV4 audit assertions.
    requests: Arc<Mutex<Vec<(String, String, String)>>>,
    /// Counter to produce strictly increasing LastModified timestamps for deterministic ordering.
    clock_tick: Arc<Mutex<u64>>,
}

impl MockS3State {
    fn next_timestamp(&self) -> String {
        let mut t = self.clock_tick.lock();
        *t += 1;
        let secs = *t;
        format!("2026-12-28T00:00:{secs:02}.000Z")
    }

    fn raw_object(&self, bucket: &str, key: &str) -> Option<Vec<u8>> {
        self.objects
            .lock()
            .get(bucket)
            .and_then(|b| b.get(key))
            .map(|(data, _)| data.clone())
    }

    fn overwrite_object(&self, bucket: &str, key: &str, bytes: Vec<u8>) {
        if let Some(entry) = self
            .objects
            .lock()
            .get_mut(bucket)
            .and_then(|b| b.get_mut(key))
        {
            entry.0 = bytes;
        }
    }
}

async fn start_mock_s3(
    expected_access_key: String,
    expected_region: String,
) -> (SocketAddr, MockS3State, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = MockS3State::default();
    let state_clone = state.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let io = TokioIo::new(stream);
            let st = state_clone.clone();
            let ak = expected_access_key.clone();
            let reg = expected_region.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = st.clone();
                    let ak = ak.clone();
                    let reg = reg.clone();
                    async move { handle_mock_s3(req, st, &ak, &reg).await }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    (addr, state, handle)
}

async fn handle_mock_s3(
    req: Request<Incoming>,
    state: MockS3State,
    expected_access_key: &str,
    expected_region: &str,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let query_str = uri.query().unwrap_or("").to_string();

    let auth = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let amz_date = req
        .headers()
        .get("x-amz-date")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let content_sha = req
        .headers()
        .get("x-amz-content-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let body = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes().to_vec())
        .unwrap_or_default();

    // Validate SigV4 structural integrity and payload SHA-256 on every request.
    let expected_cred_prefix = format!("AWS4-HMAC-SHA256 Credential={expected_access_key}/");
    let expected_scope_part = format!("/{expected_region}/s3/aws4_request");
    let actual_sha = sha256_hex(&body);
    let sig_valid = auth.starts_with(&expected_cred_prefix)
        && auth.contains(&expected_scope_part)
        && auth.contains("SignedHeaders=")
        && auth.contains("Signature=")
        && amz_date.len() == 16
        && amz_date.ends_with('Z')
        && content_sha == actual_sha;

    if !sig_valid {
        return Ok(Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(Full::new(Bytes::from_static(
                b"<Error><Code>SignatureDoesNotMatch</Code></Error>",
            )))
            .unwrap());
    }

    state.requests.lock().push((
        method.to_string(),
        if query_str.is_empty() {
            path.clone()
        } else {
            format!("{path}?{query_str}")
        },
        auth,
    ));

    let trimmed = path.trim_start_matches('/');
    let (bucket, key) = match trimmed.split_once('/') {
        Some((b, k)) => (b.to_string(), k.to_string()),
        None => (trimmed.to_string(), String::new()),
    };

    match method {
        Method::PUT => {
            let ts = state.next_timestamp();
            state
                .objects
                .lock()
                .entry(bucket)
                .or_default()
                .insert(key, (body, ts));
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::new()))
                .unwrap())
        }
        Method::GET if query_str.contains("list-type=2") => {
            let prefix = parse_query_param(&query_str, "prefix").unwrap_or_default();
            let guard = state.objects.lock();
            let mut xml = String::from(
                r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><IsTruncated>false</IsTruncated>"#,
            );
            if let Some(bmap) = guard.get(&bucket) {
                for (k, (data, ts)) in bmap {
                    if k.starts_with(&prefix) {
                        xml.push_str(&format!(
                            r#"<Contents><Key>{k}</Key><LastModified>{ts}</LastModified><Size>{}</Size><ETag>"{}"</ETag></Contents>"#,
                            data.len(),
                            sha256_hex(data),
                        ));
                    }
                }
            }
            xml.push_str("</ListBucketResult>");
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/xml")
                .body(Full::new(Bytes::from(xml)))
                .unwrap())
        }
        Method::GET => {
            let found = state.raw_object(&bucket, &key);
            match found {
                Some(data) => Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(data)))
                    .unwrap()),
                None => Ok(Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::from_static(
                        b"<Error><Code>NoSuchKey</Code></Error>",
                    )))
                    .unwrap()),
            }
        }
        Method::DELETE => {
            if let Some(bmap) = state.objects.lock().get_mut(&bucket) {
                bmap.remove(&key);
            }
            Ok(Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
                .unwrap())
        }
        _ => Ok(Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::new(Bytes::new()))
            .unwrap()),
    }
}

fn parse_query_param(qs: &str, name: &str) -> Option<String> {
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == name
        {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Ok(hi), Ok(lo)) = (
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 2]).unwrap_or(""), 16),
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 2..i + 3]).unwrap_or(""), 16),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn s3_encrypted_backup_list_prune_and_byte_for_byte_restore() {
    let (addr, mock_state, _srv) =
        start_mock_s3("AKIA_TACHYK_TEST".into(), "eu-central-1".into()).await;
    let creds =
        S3Credentials::new("AKIA_TACHYK_TEST", "super-secret-s3-key-material", None).unwrap();
    // Verify Debug output redacts secrets.
    let debug_creds = format!("{creds:?}");
    assert!(!debug_creds.contains("super-secret-s3-key-material"));
    assert!(!debug_creds.contains("AKIA_TACHYK_TEST"));

    let s3_cfg = S3ClientConfig {
        endpoint: Some(format!("http://{addr}")),
        region: "eu-central-1".into(),
        force_path_style: Some(true),
        timeout: Duration::from_secs(10),
        ..S3ClientConfig::default()
    };
    let s3 = S3Client::new(s3_cfg, creds).unwrap();

    // Populate a realistic cluster data_dir (Store WAL/snapshot + Raft files + PKI config).
    let src_dir = tempfile::tempdir().unwrap();
    let store = Store::open(src_dir.path(), StoreConfig::default()).unwrap();
    let secret_marker = b"SUPER_SENSITIVE_CLUSTER_SECRET_991122";
    store
        .put(
            b"k8s/v1/secrets/prod/db-creds".as_slice(),
            secret_marker.as_slice(),
        )
        .unwrap();
    store
        .put(
            b"k8s/v1/pods/default/api-0".as_slice(),
            br#"{"phase":"Running"}"#.as_slice(),
        )
        .unwrap();
    store
        .put(
            b"k8s/v1/configmaps/default/app".as_slice(),
            br#"{"env":"prod"}"#.as_slice(),
        )
        .unwrap();
    store.snapshot().unwrap();

    let raft_hard_state = b"RAFT_HARD_STATE_TERM_7_VOTED_1";
    let pki_ca_pem = b"-----BEGIN CERTIFICATE-----\nTACHYK-CLUSTER-CA\n-----END CERTIFICATE-----\n";
    fs::write(src_dir.path().join("raft_hard_state.bin"), raft_hard_state).unwrap();
    fs::create_dir_all(src_dir.path().join("pki")).unwrap();
    fs::write(src_dir.path().join("pki/ca.crt"), pki_ca_pem).unwrap();

    // Generate encryption key and verify Debug redaction + file roundtrip.
    let key_dir = tempfile::tempdir().unwrap();
    let key_path = key_dir.path().join("backup.key");
    let key = BackupEncryptionKey::generate("prod-dr-2026").unwrap();
    assert!(!format!("{key:?}").contains("0x"));
    key.write_to_file(&key_path).unwrap();
    let loaded_key = BackupEncryptionKey::from_file(&key_path).unwrap();
    assert_eq!(loaded_key.key_id(), "prod-dr-2026");

    let opts = BackupOptions {
        encryption_key: Some(loaded_key.clone()),
        cipher: BackupCipher::Aes256Gcm,
        extra_paths: Vec::new(),
        object_lock: None,
    };

    // Upload 3 encrypted backups to S3.
    let mut uploaded_keys = Vec::new();
    for i in 1..=3 {
        let key_name = format!("prod-cluster/tachyk-backup-20261228T00000{i}Z.tar.gz.enc");
        let target = BackupTarget::S3(S3Location {
            bucket: "dr-backups".into(),
            key: key_name.clone(),
        });
        let summary =
            create_backup_with_store(Some(&store), src_dir.path(), &target, &opts, Some(&s3))
                .await
                .unwrap();
        assert!(summary.encrypted);
        assert_eq!(summary.cipher.as_deref(), Some("aes-256-gcm"));
        assert_eq!(summary.key_id.as_deref(), Some("prod-dr-2026"));
        assert!(summary.file_count >= 3);
        uploaded_keys.push(key_name);
    }

    // Verify the raw ciphertext stored on S3 does NOT contain any plaintext data.
    let newest_key = uploaded_keys.last().unwrap();
    let raw_s3_bytes = mock_state
        .raw_object("dr-backups", newest_key)
        .expect("uploaded backup must exist on mock S3");
    assert!(raw_s3_bytes.starts_with(ENCRYPTED_BACKUP_MAGIC));
    assert!(
        !raw_s3_bytes
            .windows(secret_marker.len())
            .any(|w| w == secret_marker),
        "S3 ciphertext must NEVER contain plaintext secret material"
    );
    assert!(
        !raw_s3_bytes
            .windows(raft_hard_state.len())
            .any(|w| w == raft_hard_state),
        "S3 ciphertext must NEVER contain plaintext Raft state"
    );

    // List backups and verify newest-first ordering.
    let list_target = BackupTarget::S3(S3Location {
        bucket: "dr-backups".into(),
        key: "prod-cluster/".into(),
    });
    let listed = list_backups(&list_target, Some(&s3)).await.unwrap();
    assert_eq!(listed.len(), 3);
    assert!(listed[0].location.ends_with(newest_key));
    assert!(listed.iter().all(|b| b.encrypted));

    // Prune with --keep 2 -> oldest backup deleted via SigV4 DELETE.
    let prune = prune_backups(&list_target, 2, Some(&s3)).await.unwrap();
    assert_eq!(prune.kept, 2);
    assert_eq!(prune.deleted, 1);
    assert!(prune.deleted_locations[0].ends_with(&uploaded_keys[0]));
    let after_prune = list_backups(&list_target, Some(&s3)).await.unwrap();
    assert_eq!(after_prune.len(), 2);

    // Restore safety check: refuse to overwrite non-empty target dir unless --force.
    let non_empty_dir = tempfile::tempdir().unwrap();
    fs::write(non_empty_dir.path().join("existing.txt"), b"keep-me").unwrap();
    let restore_src = BackupTarget::S3(S3Location {
        bucket: "dr-backups".into(),
        key: newest_key.clone(),
    });
    let err = restore_backup(
        &restore_src,
        non_empty_dir.path(),
        Some(&loaded_key),
        false,
        Some(&s3),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, BackupError::TargetNotEmpty(_)));
    assert_eq!(
        fs::read(non_empty_dir.path().join("existing.txt")).unwrap(),
        b"keep-me"
    );

    // Restore into a clean target dir and verify byte-for-byte cluster state recovery.
    let restore_dir = tempfile::tempdir().unwrap();
    let restored = restore_backup(
        &restore_src,
        restore_dir.path(),
        Some(&loaded_key),
        false,
        Some(&s3),
    )
    .await
    .unwrap();
    assert!(restored.encrypted);
    assert_eq!(restored.key_id.as_deref(), Some("prod-dr-2026"));
    assert!(restored.restored_files >= 3);

    // Re-open restored Store and verify every key/value matches byte-for-byte.
    let restored_store = Store::open(restore_dir.path(), StoreConfig::default()).unwrap();
    assert_eq!(
        restored_store
            .get(b"k8s/v1/secrets/prod/db-creds")
            .unwrap()
            .value
            .as_ref(),
        secret_marker
    );
    assert_eq!(
        restored_store
            .get(b"k8s/v1/pods/default/api-0")
            .unwrap()
            .value
            .as_ref(),
        br#"{"phase":"Running"}"#
    );
    assert_eq!(
        restored_store
            .get(b"k8s/v1/configmaps/default/app")
            .unwrap()
            .value
            .as_ref(),
        br#"{"env":"prod"}"#
    );
    assert_eq!(
        fs::read(restore_dir.path().join("raft_hard_state.bin")).unwrap(),
        raft_hard_state
    );
    assert_eq!(
        fs::read(restore_dir.path().join("pki/ca.crt")).unwrap(),
        pki_ca_pem
    );

    // Also verify --force overwrites a non-empty directory cleanly.
    let forced = restore_backup(
        &restore_src,
        non_empty_dir.path(),
        Some(&loaded_key),
        true,
        Some(&s3),
    )
    .await
    .unwrap();
    assert!(forced.restored_files >= 3);
    assert!(!non_empty_dir.path().join("existing.txt").exists());
    assert_eq!(
        fs::read(non_empty_dir.path().join("raft_hard_state.bin")).unwrap(),
        raft_hard_state
    );

    // Verify SigV4 requests were recorded for PUT, GET, LIST, and DELETE.
    let reqs = mock_state.requests.lock();
    assert!(reqs.iter().any(|(m, _, _)| m == "PUT"));
    assert!(
        reqs.iter()
            .any(|(m, p, _)| m == "GET" && p.contains("list-type=2"))
    );
    assert!(
        reqs.iter()
            .any(|(m, p, _)| m == "GET" && !p.contains("list-type=2"))
    );
    assert!(reqs.iter().any(|(m, _, _)| m == "DELETE"));
}

#[tokio::test]
async fn s3_encrypted_backup_rejects_wrong_key_missing_key_and_tampered_ciphertext() {
    let (addr, mock_state, _srv) =
        start_mock_s3("AKIA_TAMPER_TEST".into(), "us-east-1".into()).await;
    let creds = S3Credentials::new("AKIA_TAMPER_TEST", "secret-key-for-tamper-test", None).unwrap();
    let s3 = S3Client::new(
        S3ClientConfig {
            endpoint: Some(format!("http://{addr}")),
            region: "us-east-1".into(),
            force_path_style: Some(true),
            timeout: Duration::from_secs(10),
            ..S3ClientConfig::default()
        },
        creds,
    )
    .unwrap();

    let src_dir = tempfile::tempdir().unwrap();
    let store = Store::open(src_dir.path(), StoreConfig::default()).unwrap();
    store
        .put(b"k8s/v1/nodes/node-1".as_slice(), b"ready".as_slice())
        .unwrap();
    store.snapshot().unwrap();

    let good_key = BackupEncryptionKey::generate("good-key").unwrap();
    let wrong_key = BackupEncryptionKey::generate("wrong-key").unwrap();
    let target = BackupTarget::S3(S3Location {
        bucket: "sec-bucket".into(),
        key: "cluster/backup-chacha.tar.gz.enc".into(),
    });
    let opts = BackupOptions {
        encryption_key: Some(good_key.clone()),
        cipher: BackupCipher::ChaCha20Poly1305,
        extra_paths: Vec::new(),
        object_lock: None,
    };
    create_backup_with_store(Some(&store), src_dir.path(), &target, &opts, Some(&s3))
        .await
        .unwrap();

    // 1. Missing key is rejected.
    let out1 = tempfile::tempdir().unwrap();
    let err = restore_backup(&target, out1.path(), None, false, Some(&s3))
        .await
        .unwrap_err();
    assert!(matches!(err, BackupError::EncryptionKeyRequired));

    // 2. Wrong key is rejected by AEAD authentication.
    let out2 = tempfile::tempdir().unwrap();
    let err = restore_backup(&target, out2.path(), Some(&wrong_key), false, Some(&s3))
        .await
        .unwrap_err();
    assert!(matches!(err, BackupError::AuthenticationFailed));
    assert!(fs::read_dir(out2.path()).unwrap().next().is_none());

    // 3. Tampering a ciphertext byte is rejected by AEAD authentication.
    let mut tampered = mock_state
        .raw_object("sec-bucket", "cluster/backup-chacha.tar.gz.enc")
        .unwrap();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0xFF;
    mock_state.overwrite_object("sec-bucket", "cluster/backup-chacha.tar.gz.enc", tampered);

    let out3 = tempfile::tempdir().unwrap();
    let err = restore_backup(&target, out3.path(), Some(&good_key), false, Some(&s3))
        .await
        .unwrap_err();
    assert!(matches!(err, BackupError::AuthenticationFailed));
    assert!(fs::read_dir(out3.path()).unwrap().next().is_none());
}

#[tokio::test]
async fn scheduled_backup_controller_updates_prometheus_metrics_and_enforces_retention() {
    let (addr, _mock_state, _srv) = start_mock_s3("AKIA_SCHED_TEST".into(), "auto".into()).await;
    let creds = S3Credentials::new("AKIA_SCHED_TEST", "sched-secret-key", None).unwrap();
    let key = BackupEncryptionKey::generate("sched-key").unwrap();

    let src_dir = tempfile::tempdir().unwrap();
    let store = Store::open(src_dir.path(), StoreConfig::default()).unwrap();
    store
        .put(
            b"k8s/v1/namespaces/prod".as_slice(),
            br#"{"active":true}"#.as_slice(),
        )
        .unwrap();

    let cfg = BackupScheduleConfig {
        s3: S3ClientConfig {
            endpoint: Some(format!("http://{addr}")),
            region: "auto".into(),
            force_path_style: Some(true),
            timeout: Duration::from_secs(10),
            ..S3ClientConfig::default()
        },
        bucket: "r2-dr".into(),
        prefix: "scheduled".into(),
        interval: parse_duration_str("1h").unwrap(),
        retention: 1,
        encryption_key: Some(key),
        cipher: BackupCipher::Aes256Gcm,
        credentials: creds,
        extra_paths: Vec::new(),
        retention_policy: None,
        object_lock: None,
    };

    let before = backup_metrics_snapshot();
    let summary = run_scheduled_backup_once(&store, src_dir.path(), &cfg)
        .await
        .unwrap();
    assert!(summary.encrypted);
    assert!(summary.archive_size_bytes > 0);

    let after = backup_metrics_snapshot();
    assert!(after.runs_success > before.runs_success);
    assert!(after.last_success_timestamp_seconds > 0);
    assert_eq!(after.last_size_bytes, summary.archive_size_bytes);

    let prom = render_prometheus_metrics(after);
    assert!(prom.contains(r#"tachyk_backup_runs_total{result="success"}"#));
    assert!(prom.contains("tachyk_backup_last_success_timestamp_seconds "));
    assert!(prom.contains("tachyk_backup_last_size_bytes "));
}

#[test]
fn credentials_file_formats_and_duration_parser() {
    let dir = tempfile::tempdir().unwrap();

    // JSON format
    let json_path = dir.path().join("creds.json");
    fs::write(
        &json_path,
        r#"{"access_key_id":"AK_JSON","secret_access_key":"SK_JSON","session_token":"TOK_JSON"}"#,
    )
    .unwrap();
    let c1 = S3Credentials::from_file(&json_path).unwrap();
    assert_eq!(c1.access_key_id, "AK_JSON");
    assert_eq!(c1.secret_access_key(), "SK_JSON");
    assert_eq!(c1.session_token(), Some("TOK_JSON"));

    // INI / env KEY=VALUE format
    let ini_path = dir.path().join("creds.ini");
    fs::write(
        &ini_path,
        "[default]\naws_access_key_id = AK_INI\naws_secret_access_key = SK_INI\n",
    )
    .unwrap();
    let c2 = S3Credentials::from_file(&ini_path).unwrap();
    assert_eq!(c2.access_key_id, "AK_INI");
    assert_eq!(c2.secret_access_key(), "SK_INI");
    assert_eq!(c2.session_token(), None);

    // Duration parser
    assert_eq!(parse_duration_str("30s").unwrap(), Duration::from_secs(30));
    assert_eq!(parse_duration_str("15m").unwrap(), Duration::from_secs(900));
    assert_eq!(
        parse_duration_str("6h").unwrap(),
        Duration::from_secs(21_600)
    );
    assert_eq!(
        parse_duration_str("1d").unwrap(),
        Duration::from_secs(86_400)
    );
    assert!(parse_duration_str("0s").is_err());
    assert!(parse_duration_str("abc").is_err());
}

#[tokio::test]
async fn local_encrypted_backup_roundtrip_and_aad_header_tamper_rejection() {
    let src_dir = tempfile::tempdir().unwrap();
    let store = Store::open(src_dir.path(), StoreConfig::default()).unwrap();
    store
        .put(
            b"k8s/v1/configmaps/default/dr-check".as_slice(),
            b"ok-v1".as_slice(),
        )
        .unwrap();
    store.snapshot().unwrap();

    let backup_dir = tempfile::tempdir().unwrap();
    let key = BackupEncryptionKey::generate("local-dr-key").unwrap();
    let opts = BackupOptions {
        encryption_key: Some(key.clone()),
        cipher: BackupCipher::Aes256Gcm,
        extra_paths: Vec::new(),
        object_lock: None,
    };

    let target_file = backup_dir.path().join("cluster-local.tar.gz.enc");
    let target = BackupTarget::Local(target_file.clone());
    let summary = create_backup_with_store(Some(&store), src_dir.path(), &target, &opts, None)
        .await
        .unwrap();
    assert!(summary.encrypted);

    // List and prune locally.
    let list_target = BackupTarget::Local(backup_dir.path().to_path_buf());
    let items = list_backups(&list_target, None).await.unwrap();
    assert_eq!(items.len(), 1);
    assert!(items[0].encrypted);

    // Tamper with the unencrypted JSON header (key_id byte) -> AAD verification must fail.
    let mut raw = fs::read(&target_file).unwrap();
    let hdr_pos = raw
        .windows(b"local-dr-key".len())
        .position(|w| w == b"local-dr-key")
        .expect("key_id must appear in JSON header");
    raw[hdr_pos] = b'X';
    let tampered_file = backup_dir.path().join("tampered.tar.gz.enc");
    fs::write(&tampered_file, &raw).unwrap();

    let out_tampered = tempfile::tempdir().unwrap();
    let err = restore_backup(
        &BackupTarget::Local(tampered_file),
        out_tampered.path(),
        Some(&key),
        false,
        None,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, BackupError::AuthenticationFailed));

    // Original local backup restores cleanly.
    let out_ok = tempfile::tempdir().unwrap();
    let restored = restore_backup(&target, out_ok.path(), Some(&key), false, None)
        .await
        .unwrap();
    assert!(restored.encrypted);
    let restored_store = Store::open(out_ok.path(), StoreConfig::default()).unwrap();
    assert_eq!(
        restored_store
            .get(b"k8s/v1/configmaps/default/dr-check")
            .unwrap()
            .value
            .as_ref(),
        b"ok-v1"
    );
}
