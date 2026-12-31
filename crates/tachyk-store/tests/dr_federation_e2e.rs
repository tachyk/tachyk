use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tachyk_store::backup::{
    BackupCipher, BackupEncryptionKey, S3Client, S3ClientConfig, S3Credentials,
};
use tachyk_store::dr::{
    DrError, DrRole, DrStreamTarget, FailbackOptions, FailoverOptions, apply_replication_batch,
    build_replication_batch, dr_metrics_snapshot, evaluate_dr_status, failback_rejoin,
    failover_standby, init_dr_state, load_dr_state, publish_batch_to_stream,
    pull_batches_from_stream, read_stream_manifest, render_prometheus_metrics,
};
use tachyk_store::{Store, StoreConfig};
use tempfile::tempdir;
use tokio::net::TcpListener;

type MockS3Objects = Arc<Mutex<BTreeMap<String, Vec<u8>>>>;

async fn start_mock_s3() -> (SocketAddr, MockS3Objects) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let objects: MockS3Objects = Arc::new(Mutex::new(BTreeMap::new()));
    let objects_srv = Arc::clone(&objects);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let objs = Arc::clone(&objects_srv);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let objs = Arc::clone(&objs);
                    async move {
                        let method = req.method().clone();
                        let path = req.uri().path().trim_start_matches('/').to_string();
                        // Verify SigV4 Authorization header is present.
                        let has_sigv4 = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .is_some_and(|s| s.starts_with("AWS4-HMAC-SHA256 "));
                        if !has_sigv4 {
                            return Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::FORBIDDEN)
                                    .body(Full::new(Bytes::from_static(b"Missing SigV4")))
                                    .unwrap(),
                            );
                        }
                        match method {
                            Method::PUT => {
                                let body =
                                    req.into_body().collect().await.unwrap().to_bytes().to_vec();
                                objs.lock().unwrap().insert(path, body);
                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap())
                            }
                            Method::GET => {
                                let guard = objs.lock().unwrap();
                                if let Some(data) = guard.get(&path) {
                                    Ok(Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(data.clone())))
                                        .unwrap())
                                } else {
                                    Ok(Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from_static(
                                            b"<Error><Code>NoSuchKey</Code></Error>",
                                        )))
                                        .unwrap())
                                }
                            }
                            _ => Ok(Response::builder()
                                .status(StatusCode::METHOD_NOT_ALLOWED)
                                .body(Full::new(Bytes::new()))
                                .unwrap()),
                        }
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    (addr, objects)
}

#[tokio::test]
async fn s3_encrypted_dr_replication_failover_fencing_and_failback() {
    let (s3_addr, s3_objects) = start_mock_s3().await;
    let s3_client = S3Client::new(
        S3ClientConfig {
            endpoint: Some(format!("http://{s3_addr}")),
            region: "eu-central-1".into(),
            force_path_style: Some(true),
            timeout: Duration::from_secs(15),
            ..S3ClientConfig::default()
        },
        S3Credentials::new("AKIA_TEST_DR", "SECRET_TEST_DR", None).expect("creds"),
    )
    .expect("s3 client");

    let target = DrStreamTarget::parse("s3://dr-bucket/prod-eu/").expect("target");
    let key = BackupEncryptionKey::generate("dr-s3-key").expect("key");

    let dir_primary = tempdir().expect("primary dir");
    let dir_standby = tempdir().expect("standby dir");
    let store_p = Store::open(dir_primary.path(), StoreConfig::default()).expect("store p");
    let store_s = Store::open(dir_standby.path(), StoreConfig::default()).expect("store s");

    init_dr_state(
        &store_p,
        dir_primary.path(),
        "eu-west-1",
        "fed-eu-prod",
        DrRole::Primary,
        1,
        Some(target.display_uri()),
    )
    .expect("init p");
    init_dr_state(
        &store_s,
        dir_standby.path(),
        "eu-central-1",
        "fed-eu-prod",
        DrRole::Standby,
        1,
        Some(target.display_uri()),
    )
    .expect("init s");

    // 1. Primary writes initial state and publishes AEAD-encrypted snapshot to S3.
    store_p
        .put(
            Bytes::from_static(b"/registry/deployments/prod/api"),
            Bytes::from_static(b"replicas=3"),
        )
        .expect("put");
    store_p
        .put(
            Bytes::from_static(b"/registry/secrets/prod/db"),
            Bytes::from_static(b"ciphertext-v1"),
        )
        .expect("put");

    let pub_rep = publish_batch_to_stream(
        &store_p,
        dir_primary.path(),
        &target,
        Some(&s3_client),
        Some(&key),
        BackupCipher::ChaCha20Poly1305,
        true,
        None,
    )
    .await
    .expect("s3 publish");
    assert!(pub_rep.encrypted);
    assert_eq!(pub_rep.entry_count, 2);

    // Verify S3 objects are actually encrypted (plaintext must not appear on the wire).
    {
        let guard = s3_objects.lock().unwrap();
        let seg_key = format!("dr-bucket/prod-eu/{}", pub_rep.object_name);
        let raw_seg = guard.get(&seg_key).expect("segment stored in S3");
        assert!(!raw_seg.windows(13).any(|w| w == b"ciphertext-v1"));
    }

    // 2. Standby pulls from S3 without key -> must fail with EncryptionKeyRequired.
    let err = pull_batches_from_stream(
        &store_s,
        dir_standby.path(),
        &target,
        Some(&s3_client),
        None,
    )
    .await
    .expect_err("missing key must fail");
    assert!(matches!(err, DrError::EncryptionKeyRequired));

    // 3. Standby pulls with valid key -> state converges and RPO lag is 0.
    let pull_rep = pull_batches_from_stream(
        &store_s,
        dir_standby.path(),
        &target,
        Some(&s3_client),
        Some(&key),
    )
    .await
    .expect("s3 pull");
    assert_eq!(pull_rep.segments_applied, 1);
    assert_eq!(
        store_s
            .get(b"/registry/deployments/prod/api")
            .unwrap()
            .value
            .as_ref(),
        b"replicas=3"
    );

    let manifest = read_stream_manifest(&target, Some(&s3_client))
        .await
        .expect("read manifest")
        .expect("manifest exists");
    let status = evaluate_dr_status(
        &store_s,
        dir_standby.path(),
        Some(&manifest),
        Some(true),
        None,
        60,
    )
    .expect("status");
    assert!(status.healthy);
    assert_eq!(status.revision_lag, 0);
    assert!(status.rpo_lag_seconds <= 5);

    // 4. Simulate primary outage and promote standby to Primary (epoch 1 -> 2).
    let fo = failover_standby(
        &store_s,
        dir_standby.path(),
        &FailoverOptions {
            dry_run: false,
            force: false,
            primary_reachable: Some(false),
            reason: "eu-west-1 region loss".into(),
            ..Default::default()
        },
        Some((&target, Some(&s3_client))),
    )
    .await
    .expect("failover");
    assert_eq!(fo.new_epoch, 2);
    assert_eq!(fo.new_role, DrRole::Primary);
    assert!(fo.stream_updated);

    // 5. Stale primary tries to publish to S3 -> rejected with StaleEpoch & auto-fenced!
    let stale_err = publish_batch_to_stream(
        &store_p,
        dir_primary.path(),
        &target,
        Some(&s3_client),
        Some(&key),
        BackupCipher::ChaCha20Poly1305,
        false,
        None,
    )
    .await
    .expect_err("stale primary publish must fail");
    assert!(matches!(
        stale_err,
        DrError::StaleEpoch {
            incoming: 1,
            current: 2
        }
    ));
    assert_eq!(
        load_dr_state(&store_p, dir_primary.path())
            .unwrap()
            .unwrap()
            .role,
        DrRole::Fenced
    );

    // 6. Promoted standby accepts new writes and publishes to S3 under epoch 2.
    let prev_keys: BTreeSet<Vec<u8>> = store_s
        .list_prefix_raw(b"")
        .into_iter()
        .map(|e| e.key.to_vec())
        .collect();
    store_s
        .put(
            Bytes::from_static(b"/registry/deployments/prod/api"),
            Bytes::from_static(b"replicas=5"),
        )
        .expect("put");
    store_s
        .put(
            Bytes::from_static(b"/registry/deployments/prod/new-svc"),
            Bytes::from_static(b"active"),
        )
        .expect("put");
    publish_batch_to_stream(
        &store_s,
        dir_standby.path(),
        &target,
        Some(&s3_client),
        Some(&key),
        BackupCipher::ChaCha20Poly1305,
        true,
        Some(&prev_keys),
    )
    .await
    .expect("epoch 2 publish");

    // 7. Recovered old primary executes failback + switchback -> converges & becomes Primary at epoch 3.
    let fb = failback_rejoin(
        &store_p,
        dir_primary.path(),
        &FailbackOptions {
            dry_run: false,
            switchback: true,
            decrypt_key: Some(key.clone()),
            encrypt_key: Some(key),
            cipher: BackupCipher::ChaCha20Poly1305,
        },
        (&target, Some(&s3_client)),
    )
    .await
    .expect("failback");
    assert!(fb.applied);
    assert!(fb.switched_back_to_primary);
    assert_eq!(fb.final_role, DrRole::Primary);
    assert_eq!(fb.final_epoch, 3);
    assert_eq!(
        store_p
            .get(b"/registry/deployments/prod/api")
            .unwrap()
            .value
            .as_ref(),
        b"replicas=5"
    );
    assert_eq!(
        store_p
            .get(b"/registry/deployments/prod/new-svc")
            .unwrap()
            .value
            .as_ref(),
        b"active"
    );

    // 8. Verify Prometheus metrics exposition.
    let prom = render_prometheus_metrics(dr_metrics_snapshot());
    assert!(prom.contains("tachyk_dr_role{role=\"primary\"}"));
    assert!(prom.contains("tachyk_dr_epoch 3"));
    assert!(prom.contains("tachyk_dr_fenced_rejections_total "));
}

#[test]
fn federation_mismatch_is_rejected_before_mutation() {
    let dir_a = tempdir().expect("a");
    let dir_b = tempdir().expect("b");
    let store_a = Store::open(dir_a.path(), StoreConfig::default()).expect("a");
    let store_b = Store::open(dir_b.path(), StoreConfig::default()).expect("b");

    let state_a = init_dr_state(
        &store_a,
        dir_a.path(),
        "c-a",
        "fed-alpha",
        DrRole::Primary,
        1,
        None,
    )
    .unwrap();
    init_dr_state(
        &store_b,
        dir_b.path(),
        "c-b",
        "fed-beta",
        DrRole::Standby,
        1,
        None,
    )
    .unwrap();

    store_a
        .put(Bytes::from_static(b"/k"), Bytes::from_static(b"v"))
        .unwrap();
    let batch = build_replication_batch(&store_a, &state_a, 0, true, None).unwrap();
    let err = apply_replication_batch(&store_b, dir_b.path(), &batch).unwrap_err();
    assert!(matches!(err, DrError::FederationMismatch { .. }));
    assert!(store_b.get(b"/k").is_none());
}
