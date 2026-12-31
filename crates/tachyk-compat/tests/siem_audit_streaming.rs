use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Read as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use flate2::read::GzDecoder;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use serde_json::{Value, json};
use tachyk_compat::audit_stream::{
    AuditEvent, AuditEventList, AuditLevel, AuditPolicy, AuditStreamConfig, AuditStreamDispatcher,
    OtlpSinkConfig, S3SinkConfig, WebhookSinkConfig, compute_hmac_sha256_hex, sign_s3_put_sigv4,
};
use tachyk_compat::http_shim::{
    HttpAuthConfig, HttpShimConfig, serve_k8s_http_on_listener_with_config,
};
use tachyk_security::{RbacEngine, RoleBinding};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Debug, Clone)]
struct CapturedHttp {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn spawn_mock_server(
    status: StatusCode,
    delay: Duration,
) -> (String, Arc<Mutex<Vec<CapturedHttp>>>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                res = listener.accept() => {
                    if let Ok((stream, _)) = res {
                        let cap = Arc::clone(&cap_clone);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let cap = Arc::clone(&cap);
                                async move {
                                    if !delay.is_zero() {
                                        tokio::time::sleep(delay).await;
                                    }
                                    let method = req.method().as_str().to_string();
                                    let path = req.uri().path().to_string();
                                    let mut headers = HashMap::new();
                                    for (k, v) in req.headers() {
                                        if let Ok(s) = v.to_str() {
                                            headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                                        }
                                    }
                                    let body = req
                                        .into_body()
                                        .collect()
                                        .await
                                        .map(|c| c.to_bytes().to_vec())
                                        .unwrap_or_default();
                                    cap.lock().push(CapturedHttp {
                                        method,
                                        path,
                                        headers,
                                        body,
                                    });
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .body(Full::new(Bytes::from_static(b"ok")))
                                            .unwrap(),
                                    )
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        }
    });

    (format!("http://{addr}"), captured, stop_tx)
}

#[tokio::test]
async fn siem_audit_streams_to_webhook_otlp_and_s3_with_redaction_and_metrics() {
    let (wh_url, wh_cap, wh_stop) = spawn_mock_server(StatusCode::OK, Duration::ZERO).await;
    let (otlp_url, otlp_cap, otlp_stop) = spawn_mock_server(StatusCode::OK, Duration::ZERO).await;
    let (s3_url, s3_cap, s3_stop) = spawn_mock_server(StatusCode::OK, Duration::ZERO).await;

    let tmp = TempDir::new().unwrap();
    let policy_path = tmp.path().join("audit-policy.yaml");
    std::fs::write(
        &policy_path,
        r#"
apiVersion: audit.k8s.io/v1
kind: Policy
rules:
  - level: None
    nonResourceURLs: ["/healthz*", "/metrics"]
  - level: RequestResponse
    verbs: ["create"]
    resources:
      - group: ""
        resources: ["secrets", "configmaps"]
  - level: Metadata
"#,
    )
    .unwrap();
    let policy = AuditPolicy::from_file(&policy_path).expect("load policy YAML");

    let hmac_key = "test-webhook-hmac-key-256";
    let wh_token = "webhook-ingest-token";
    let s3_access = "AKIAINTEGRATIONTEST";
    let s3_secret = "integrationTestSecretKeyValue1234567890";

    let audit_cfg = AuditStreamConfig {
        policy,
        webhook: Some(WebhookSinkConfig {
            endpoint: format!("{wh_url}/audit/ingest"),
            hmac_signing_key: Some(hmac_key.to_string()),
            bearer_credential: Some(wh_token.to_string()),
        }),
        otlp: Some(OtlpSinkConfig {
            endpoint: otlp_url.clone(),
            bearer_credential: Some("otlp-ingest-token".to_string()),
        }),
        s3: Some(S3SinkConfig {
            bucket: "cluster-audit".to_string(),
            endpoint: Some(s3_url.clone()),
            region: "eu-central-1".to_string(),
            prefix: "k8s-audit".to_string(),
            gzip: true,
            access_key_id: Some(s3_access.to_string()),
            secret_access_key: Some(s3_secret.to_string()),
            session_token: None,
        }),
        batch_size: 10,
        flush_interval: Duration::from_millis(50),
        max_retries: 1,
        retry_base_delay: Duration::from_millis(10),
        ..AuditStreamConfig::default()
    };
    let dispatcher = AuditStreamDispatcher::spawn(audit_cfg).expect("spawn audit dispatcher");

    // Start Kubernetes API shim with AuthN + RBAC + SIEM audit streaming
    let store = Arc::new(Store::open(tmp.path().join("store"), StoreConfig::default()).unwrap());
    let rbac = RbacEngine::with_default_roles();
    rbac.bind(RoleBinding {
        subject: "alice".to_string(),
        role: "admin".to_string(),
    });
    let mut tokens = HashMap::new();
    tokens.insert("super-secret-bearer-token".to_string(), "alice".to_string());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let (api_stop_tx, api_stop_rx) = oneshot::channel::<()>();
    let shim_cfg = HttpShimConfig {
        auth: Some(HttpAuthConfig {
            rbac,
            bearer_tokens: tokens,
            trust_remote_user: false,
            oidc: None,
        }),
        audit_stream: Some(Arc::clone(&dispatcher)),
        ..HttpShimConfig::default()
    };
    let api_task = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, store, shim_cfg, async move {
            let _ = api_stop_rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{api_addr}");

    // 1. Create a ConfigMap (should be audited at RequestResponse)
    let cm_resp = client
        .post(format!(
            "{base}/api/v1/namespaces/default/configmaps?token=leaked-query-secret"
        ))
        .bearer_auth("super-secret-bearer-token")
        .header("user-agent", "kubectl/v1.31.0")
        .json(&json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "app-cfg", "namespace": "default"},
            "data": {"mode": "production"}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cm_resp.status(), StatusCode::CREATED);

    // 2. Create a Secret (policy says RequestResponse, but Secret data MUST be redacted!)
    let sec_resp = client
        .post(format!("{base}/api/v1/namespaces/default/secrets"))
        .bearer_auth("super-secret-bearer-token")
        .json(&json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "db-credentials",
                "namespace": "default",
                "annotations": {
                    "kubectl.kubernetes.io/last-applied-configuration": "{\"data\":{\"pw\":\"top-secret-password\"}}"
                }
            },
            "stringData": {"password": "top-secret-password"}
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sec_resp.status(), StatusCode::CREATED);

    // 3. Healthz probe (should be omitted by AuditPolicy level: None)
    let hz_resp = client.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(hz_resp.status(), StatusCode::OK);

    // Flush all buffered events to all 3 sinks
    dispatcher.flush().await;

    // --- Verify Webhook Sink ---
    let wh_reqs = wh_cap.lock().clone();
    assert!(
        !wh_reqs.is_empty(),
        "webhook sink should receive at least one batch"
    );
    let mut wh_events: Vec<AuditEvent> = Vec::new();
    for r in &wh_reqs {
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/audit/ingest");
        assert_eq!(
            r.headers.get("authorization").map(String::as_str),
            Some("Bearer webhook-ingest-token")
        );
        let expected_sig = format!(
            "sha256={}",
            compute_hmac_sha256_hex(hmac_key.as_bytes(), &r.body)
        );
        assert_eq!(
            r.headers.get("x-tachyk-signature-256").map(String::as_str),
            Some(expected_sig.as_str()),
            "webhook HMAC-SHA256 signature must verify"
        );
        let raw_text = String::from_utf8_lossy(&r.body);
        assert!(
            !raw_text.contains("super-secret-bearer-token"),
            "bearer token leaked to webhook"
        );
        assert!(
            !raw_text.contains("top-secret-password"),
            "secret plaintext leaked to webhook"
        );
        assert!(
            !raw_text.contains("leaked-query-secret"),
            "query token leaked to webhook"
        );

        let list: AuditEventList = serde_json::from_slice(&r.body).expect("valid EventList");
        assert_eq!(list.kind, "EventList");
        assert_eq!(list.api_version, "audit.k8s.io/v1");
        wh_events.extend(list.items);
    }
    assert!(
        !wh_events
            .iter()
            .any(|e| e.request_uri.starts_with("/healthz")),
        "/healthz must be omitted by policy"
    );
    let cm_ev = wh_events
        .iter()
        .find(|e| {
            e.object_ref
                .as_ref()
                .is_some_and(|o| o.resource == "configmaps")
        })
        .expect("configmap audit event");
    assert_eq!(cm_ev.level, AuditLevel::RequestResponse);
    assert_eq!(cm_ev.verb, "create");
    assert_eq!(cm_ev.user.username, "alice");
    assert_eq!(cm_ev.response_status.as_ref().unwrap().code, 201);
    assert!(cm_ev.request_uri.contains("token=[REDACTED]"));
    assert_eq!(
        cm_ev.request_object.as_ref().unwrap()["data"]["mode"],
        "production"
    );
    assert_eq!(
        cm_ev.response_object.as_ref().unwrap()["metadata"]["name"],
        "app-cfg"
    );

    let sec_ev = wh_events
        .iter()
        .find(|e| {
            e.object_ref
                .as_ref()
                .is_some_and(|o| o.resource == "secrets")
        })
        .expect("secret audit event");
    assert_eq!(
        sec_ev.request_object.as_ref().unwrap()["stringData"]["password"],
        "[REDACTED]"
    );
    assert_eq!(
        sec_ev.response_object.as_ref().unwrap()["data"]["password"],
        "[REDACTED]"
    );

    // --- Verify OTLP/HTTP JSON Sink ---
    let otlp_reqs = otlp_cap.lock().clone();
    assert!(
        !otlp_reqs.is_empty(),
        "OTLP sink should receive at least one batch"
    );
    let mut otlp_events: Vec<AuditEvent> = Vec::new();
    for otlp_req in &otlp_reqs {
        assert_eq!(otlp_req.method, "POST");
        assert_eq!(otlp_req.path, "/v1/logs");
        assert_eq!(
            otlp_req.headers.get("authorization").map(String::as_str),
            Some("Bearer otlp-ingest-token")
        );
        let otlp_raw = String::from_utf8_lossy(&otlp_req.body);
        assert!(!otlp_raw.contains("top-secret-password"));
        assert!(!otlp_raw.contains("super-secret-bearer-token"));
        let otlp_json: Value = serde_json::from_slice(&otlp_req.body).expect("valid OTLP JSON");
        let records = otlp_json["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
            .as_array()
            .expect("logRecords array");
        for rec in records {
            let body_str = rec["body"]["stringValue"].as_str().unwrap();
            let parsed_ev: AuditEvent =
                serde_json::from_str(body_str).expect("OTLP body is AuditEvent");
            assert_eq!(parsed_ev.api_version, "audit.k8s.io/v1");
            otlp_events.push(parsed_ev);
        }
    }
    assert!(
        otlp_events.len() >= 2,
        "expected >= 2 OTLP audit events across batches, got {}",
        otlp_events.len()
    );

    // --- Verify S3 JSONL Sink + SigV4 ---
    let s3_reqs = s3_cap.lock().clone();
    assert!(
        !s3_reqs.is_empty(),
        "S3 sink should receive at least one PUT"
    );
    let mut s3_events: Vec<AuditEvent> = Vec::new();
    for s3_req in &s3_reqs {
        assert_eq!(s3_req.method, "PUT");
        assert!(s3_req.path.starts_with("/cluster-audit/k8s-audit/"));
        assert!(s3_req.path.ends_with(".jsonl.gz"));
        assert_eq!(
            s3_req.headers.get("content-encoding").map(String::as_str),
            Some("gzip")
        );
        let amz_date = s3_req.headers.get("x-amz-date").expect("x-amz-date");
        let payload_hash = s3_req
            .headers
            .get("x-amz-content-sha256")
            .expect("x-amz-content-sha256");
        let host = s3_req.headers.get("host").expect("host");
        let expected_auth = sign_s3_put_sigv4(
            s3_access,
            s3_secret,
            None,
            "eu-central-1",
            host,
            &s3_req.path,
            amz_date,
            &amz_date[..8],
            payload_hash,
        );
        assert_eq!(
            s3_req.headers.get("authorization").map(String::as_str),
            Some(expected_auth.as_str()),
            "S3 SigV4 signature must match exactly"
        );
        let mut decoder = GzDecoder::new(&s3_req.body[..]);
        let mut decompressed = String::new();
        decoder
            .read_to_string(&mut decompressed)
            .expect("valid gzip");
        assert!(!decompressed.contains("top-secret-password"));
        assert!(!decompressed.contains("super-secret-bearer-token"));
        for line in decompressed.lines() {
            let ev: AuditEvent = serde_json::from_str(line).expect("valid JSONL AuditEvent");
            assert_eq!(ev.kind, "Event");
            s3_events.push(ev);
        }
    }
    assert!(
        s3_events.len() >= 2,
        "expected >= 2 S3 JSONL audit events across batches, got {}",
        s3_events.len()
    );

    // --- Verify Prometheus /metrics ---
    let metrics_text = client
        .get(format!("{base}/metrics"))
        .bearer_auth("super-secret-bearer-token")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains("tachyk_audit_events_total{level=\"RequestResponse\"}"));
    assert!(
        dispatcher
            .metrics()
            .webhook_batches
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
    assert!(
        dispatcher
            .metrics()
            .otlp_batches
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
    assert!(
        dispatcher
            .metrics()
            .s3_batches
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1
    );
    assert!(metrics_text.contains("tachyk_audit_sink_batches_total{sink=\"webhook\"}"));
    assert!(metrics_text.contains("tachyk_audit_sink_batches_total{sink=\"otlp\"}"));
    assert!(metrics_text.contains("tachyk_audit_sink_batches_total{sink=\"s3\"}"));
    assert!(metrics_text.contains("tachyk_audit_sink_errors_total{sink=\"webhook\"} 0"));
    assert!(metrics_text.contains("tachyk_audit_dropped_events_total 0"));

    let _ = api_stop_tx.send(());
    let _ = api_task.await;
    let _ = wh_stop.send(());
    let _ = otlp_stop.send(());
    let _ = s3_stop.send(());
}

#[tokio::test]
async fn failing_siem_sink_never_blocks_api_requests_and_records_errors_and_drops() {
    // Slow failing mock sink (HTTP 503 after 150ms)
    let (bad_url, _bad_cap, bad_stop) =
        spawn_mock_server(StatusCode::SERVICE_UNAVAILABLE, Duration::from_millis(150)).await;

    let audit_cfg = AuditStreamConfig {
        policy: AuditPolicy::default_policy(),
        webhook: Some(WebhookSinkConfig {
            endpoint: format!("{bad_url}/fail"),
            hmac_signing_key: None,
            bearer_credential: None,
        }),
        channel_capacity: 2,
        batch_size: 1,
        flush_interval: Duration::from_millis(20),
        max_retries: 1,
        retry_base_delay: Duration::from_millis(10),
        http_timeout: Duration::from_secs(2),
        ..AuditStreamConfig::default()
    };
    let dispatcher = AuditStreamDispatcher::spawn(audit_cfg).expect("spawn dispatcher");

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(Store::open(tmp.path().join("store"), StoreConfig::default()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let (api_stop_tx, api_stop_rx) = oneshot::channel::<()>();
    let shim_cfg = HttpShimConfig {
        audit_stream: Some(Arc::clone(&dispatcher)),
        auth: None,
        ..HttpShimConfig::default()
    };
    let api_task = tokio::spawn(async move {
        let _ = serve_k8s_http_on_listener_with_config(listener, store, shim_cfg, async move {
            let _ = api_stop_rx.await;
        })
        .await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{api_addr}");

    // Send 12 rapid API requests while the sink is stalled & failing; every API response must be fast!
    let start = Instant::now();
    for i in 0..12 {
        let resp = client
            .post(format!("{base}/api/v1/namespaces/default/configmaps"))
            .json(&json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": format!("cm-{i}"), "namespace": "default"},
                "data": {"k": "v"}
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(1_000),
        "API requests took {elapsed:?} — slow/failing SIEM sink must never block API responses"
    );

    dispatcher.flush().await;

    let metrics_text = dispatcher.metrics().render_prometheus();
    assert!(
        dispatcher
            .metrics()
            .webhook_errors
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1,
        "failing sink must increment tachyk_audit_sink_errors_total: {metrics_text}"
    );
    assert!(
        dispatcher
            .metrics()
            .dropped_events
            .load(std::sync::atomic::Ordering::Relaxed)
            >= 1,
        "full bounded channel must increment tachyk_audit_dropped_events_total: {metrics_text}"
    );

    let _ = api_stop_tx.send(());
    let _ = api_task.await;
    let _ = bad_stop.send(());
}
