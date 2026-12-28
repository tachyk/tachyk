//! Live end-to-end integration tests for tachyk's Gateway API L7 reverse proxy
//! and pure-Rust RFC 8555 ACME v2 automatic TLS issuance & renewal.

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tachyk_net::{
    ACME_TLS_ALPN_PROTOCOL, AcmeChallengeType, AcmeClient, AcmeConfig, ChallengeStore,
    GatewayProxyConfig, GatewayProxyState, SniCertResolver, StoredCertificate,
    build_tls_alpn01_cert, render_global_prometheus, serve_gateway_proxy_on_listeners,
};
use tachyk_store::{Store, StoreConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsConnector;

/// Spawns a simple HTTP backend server that returns `body` plus echoes `x-injected` request header.
async fn spawn_backend(
    label: &'static str,
    counter: Arc<AtomicUsize>,
) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let ctr = Arc::clone(&counter);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let ctr = Arc::clone(&ctr);
                            async move {
                                ctr.fetch_add(1, Ordering::Relaxed);
                                let path = req.uri().path().to_string();
                                let injected = req
                                    .headers()
                                    .get("x-gw-injected")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("x-backend", label)
                                    .header("x-seen-path", path)
                                    .header("x-seen-injected", injected)
                                    .body(Full::new(Bytes::from(label)))
                                    .unwrap();
                                Ok::<_, hyper::Error>(resp)
                            }
                        });
                        let _ = AutoBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    (addr, tx)
}

/// Mock RFC 8555 ACME v2 server that performs live HTTP-01 callback validation
/// against the Gateway HTTP listener and signs real X.509 certificates with its test CA.
struct MockAcmeState {
    base_url: String,
    gw_http_addr: SocketAddr,
    ca_cert_pem: String,
    ca_key_pem: String,
    orders: Mutex<HashMap<String, MockOrder>>,
    next_id: AtomicUsize,
    issued_count: AtomicUsize,
}

#[derive(Clone)]
struct MockOrder {
    domain: String,
    token: String,
    authz_valid: bool,
    order_valid: bool,
    cert_pem: Option<String>,
}

async fn spawn_mock_acme_server(
    gw_http_addr: SocketAddr,
) -> (Arc<MockAcmeState>, tokio::sync::oneshot::Sender<()>) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "tachyk-test-acme-ca");
    ca_params.distinguished_name = dn;
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut ca_params_for_issuer = CertificateParams::default();
    ca_params_for_issuer.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut dn2 = DistinguishedName::new();
    dn2.push(DnType::CommonName, "tachyk-test-acme-ca");
    ca_params_for_issuer.distinguished_name = dn2;
    let ca_key_for_issuer = KeyPair::from_pem(&ca_key.serialize_pem()).unwrap();
    let acme_issuer = Issuer::new(ca_params_for_issuer, ca_key_for_issuer);
    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let srv_params =
        CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()]).unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &acme_issuer).unwrap();
    let srv_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(srv_cert.pem().as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    let srv_key_der =
        rustls::pki_types::PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes())
            .unwrap();
    let acme_tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(srv_certs, srv_key_der)
    .unwrap();
    let acme_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(acme_tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(MockAcmeState {
        base_url: format!("https://{addr}"),
        gw_http_addr,
        ca_cert_pem: ca_cert.pem(),
        ca_key_pem: ca_key.serialize_pem(),
        orders: Mutex::new(HashMap::new()),
        next_id: AtomicUsize::new(1),
        issued_count: AtomicUsize::new(0),
    });

    let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();
    let st = Arc::clone(&state);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let acc = acme_acceptor.clone();
                    let st_conn = Arc::clone(&st);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acc.accept(stream).await else { return };
                        let io = TokioIo::new(tls_stream);
                        let svc = service_fn(move |req| {
                            handle_mock_acme(req, Arc::clone(&st_conn))
                        });
                        let _ = AutoBuilder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await;
                    });
                }
            }
        }
    });

    (state, tx)
}

async fn handle_mock_acme(
    req: Request<Incoming>,
    state: Arc<MockAcmeState>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let path = req.uri().path().to_string();
    let body_bytes = req.into_body().collect().await?.to_bytes();
    let base = &state.base_url;

    if path == "/directory" {
        let dir = json!({
            "newNonce": format!("{base}/new-nonce"),
            "newAccount": format!("{base}/new-account"),
            "newOrder": format!("{base}/new-order"),
        });
        return Ok(acme_json_resp(StatusCode::OK, &dir, None));
    }
    if path == "/new-nonce" {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("replay-nonce", "nonce-initial-001")
            .body(Full::new(Bytes::new()))
            .unwrap());
    }
    if path == "/new-account" {
        return Ok(acme_json_resp(
            StatusCode::CREATED,
            &json!({ "status": "valid" }),
            Some(&format!("{base}/acct/1")),
        ));
    }
    if path == "/new-order" {
        let jws: Value = serde_json::from_slice(&body_bytes).unwrap();
        let payload_b64 = jws["payload"].as_str().unwrap();
        let payload_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            payload_b64,
        )
        .unwrap();
        let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
        let domain = payload["identifiers"][0]["value"]
            .as_str()
            .unwrap()
            .to_string();
        let id = state.next_id.fetch_add(1, Ordering::Relaxed).to_string();
        let token = format!("tok-{id}-verify");
        state.orders.lock().insert(
            id.clone(),
            MockOrder {
                domain: domain.clone(),
                token,
                authz_valid: false,
                order_valid: false,
                cert_pem: None,
            },
        );
        let resp = json!({
            "status": "pending",
            "identifiers": [{ "type": "dns", "value": domain }],
            "authorizations": [format!("{base}/authz/{id}")],
            "finalize": format!("{base}/finalize/{id}"),
        });
        return Ok(acme_json_resp(
            StatusCode::CREATED,
            &resp,
            Some(&format!("{base}/order/{id}")),
        ));
    }
    if let Some(id) = path.strip_prefix("/authz/") {
        let order = state.orders.lock().get(id).cloned().unwrap();
        let status = if order.authz_valid {
            "valid"
        } else {
            "pending"
        };
        let resp = json!({
            "status": status,
            "identifier": { "type": "dns", "value": order.domain },
            "challenges": [{
                "type": "http-01",
                "url": format!("{base}/challenge/{id}"),
                "token": order.token,
                "status": status,
            }]
        });
        return Ok(acme_json_resp(StatusCode::OK, &resp, None));
    }
    if let Some(id) = path.strip_prefix("/challenge/") {
        let order = state.orders.lock().get(id).cloned().unwrap();
        // Perform live HTTP-01 callback against the Gateway HTTP listener!
        let verify_url = format!(
            "http://{}/.well-known/acme-challenge/{}",
            state.gw_http_addr, order.token
        );
        let http = reqwest::Client::new();
        let resp = http.get(&verify_url).send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let key_auth = resp.text().await.unwrap();
        assert!(
            key_auth.starts_with(&format!("{}.", order.token)),
            "unexpected HTTP-01 keyAuthorization: {key_auth}"
        );
        state.orders.lock().get_mut(id).unwrap().authz_valid = true;
        return Ok(acme_json_resp(
            StatusCode::OK,
            &json!({ "status": "valid" }),
            None,
        ));
    }
    if let Some(id) = path.strip_prefix("/finalize/") {
        let jws: Value = serde_json::from_slice(&body_bytes).unwrap();
        let payload_b64 = jws["payload"].as_str().unwrap();
        let payload_bytes = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            payload_b64,
        )
        .unwrap();
        let payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
        let csr_b64 = payload["csr"].as_str().unwrap();
        let csr_der =
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, csr_b64)
                .unwrap();

        let pub_raw = extract_csr_ec_pubkey_raw(&csr_der).expect("valid PKCS#10 CSR SPKI");
        let spki = CsrPublicKey(pub_raw.to_vec());
        let domain = state.orders.lock().get(id).unwrap().domain.clone();
        let leaf_params = CertificateParams::new(vec![domain]).unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "tachyk-test-acme-ca");
        ca_params.distinguished_name = dn;
        let ca_key = KeyPair::from_pem(&state.ca_key_pem).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let signed = leaf_params.signed_by(&spki, &issuer).unwrap();
        let fullchain = format!(
            "{}
{}",
            signed.pem(),
            state.ca_cert_pem
        );

        state.issued_count.fetch_add(1, Ordering::Relaxed);
        let mut guard = state.orders.lock();
        let ord = guard.get_mut(id).unwrap();
        ord.order_valid = true;
        ord.cert_pem = Some(fullchain);
        let resp = json!({
            "status": "valid",
            "authorizations": [format!("{base}/authz/{id}")],
            "finalize": format!("{base}/finalize/{id}"),
            "certificate": format!("{base}/cert/{id}"),
        });
        return Ok(acme_json_resp(StatusCode::OK, &resp, None));
    }
    if let Some(id) = path.strip_prefix("/order/") {
        let ord = state.orders.lock().get(id).cloned().unwrap();
        let resp = json!({
            "status": if ord.order_valid { "valid" } else { "pending" },
            "authorizations": [format!("{base}/authz/{id}")],
            "finalize": format!("{base}/finalize/{id}"),
            "certificate": ord.order_valid.then(|| format!("{base}/cert/{id}")),
        });
        return Ok(acme_json_resp(StatusCode::OK, &resp, None));
    }
    if let Some(id) = path.strip_prefix("/cert/") {
        let ord = state.orders.lock().get(id).cloned().unwrap();
        let pem = ord.cert_pem.unwrap();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/pem-certificate-chain")
            .header("replay-nonce", "nonce-next-cert")
            .body(Full::new(Bytes::from(pem)))
            .unwrap());
    }

    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::from("not found")))
        .unwrap())
}

fn acme_json_resp(
    status: StatusCode,
    body: &Value,
    location: Option<&str>,
) -> Response<Full<Bytes>> {
    let mut b = Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("replay-nonce", "nonce-next-002");
    if let Some(loc) = location {
        b = b.header("location", loc);
    }
    b.body(Full::new(Bytes::from(serde_json::to_vec(body).unwrap())))
        .unwrap()
}

#[tokio::test]
async fn live_gateway_proxy_weighted_split_redirect_headers_and_acme_tls() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path(), StoreConfig::default()).unwrap());

    // 1. Start two live upstream HTTP backends (v1 and v2)
    let v1_hits = Arc::new(AtomicUsize::new(0));
    let v2_hits = Arc::new(AtomicUsize::new(0));
    let (v1_addr, v1_stop) = spawn_backend("backend-v1", Arc::clone(&v1_hits)).await;
    let (v2_addr, v2_stop) = spawn_backend("backend-v2", Arc::clone(&v2_hits)).await;

    // Register Kubernetes Endpoints for svc-v1 and svc-v2 in tachyk-store
    store
        .put(
            b"k8s/v1/endpoints/default/svc-v1".to_vec(),
            serde_json::to_vec(&json!({
                "subsets": [{
                    "addresses": [{ "ip": v1_addr.ip().to_string() }],
                    "ports": [{ "port": v1_addr.port() }]
                }]
            }))
            .unwrap(),
        )
        .unwrap();
    store
        .put(
            b"k8s/v1/endpoints/default/svc-v2".to_vec(),
            serde_json::to_vec(&json!({
                "subsets": [{
                    "addresses": [{ "ip": v2_addr.ip().to_string() }],
                    "ports": [{ "port": v2_addr.port() }]
                }]
            }))
            .unwrap(),
        )
        .unwrap();

    // Register GatewayClass, Gateway, and HTTPRoute in tachyk-store
    store
        .put(
            b"k8s/gateway.networking.k8s.io/v1/gatewayclasses/tachyk".to_vec(),
            serde_json::to_vec(&json!({
                "metadata": { "name": "tachyk" },
                "spec": { "controllerName": "tachyk.dev/gateway-controller" }
            }))
            .unwrap(),
        )
        .unwrap();
    store
        .put(
            b"k8s/gateway.networking.k8s.io/v1/gateways/default/edge".to_vec(),
            serde_json::to_vec(&json!({
                "metadata": { "name": "edge", "namespace": "default" },
                "spec": {
                    "gatewayClassName": "tachyk",
                    "listeners": [
                        { "name": "http", "hostname": "app.tachyk.test", "port": 80, "protocol": "HTTP" },
                        { "name": "https", "hostname": "app.tachyk.test", "port": 443, "protocol": "HTTPS" }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();
    store
        .put(
            b"k8s/gateway.networking.k8s.io/v1/httproutes/default/app-route".to_vec(),
            serde_json::to_vec(&json!({
                "metadata": { "name": "app-route", "namespace": "default" },
                "spec": {
                    "parentRefs": [{ "name": "edge" }],
                    "hostnames": ["app.tachyk.test"],
                    "rules": [
                        {
                            "matches": [{
                                "path": { "type": "PathPrefix", "value": "/api" }
                            }],
                            "filters": [
                                {
                                    "type": "RequestHeaderModifier",
                                    "requestHeaderModifier": {
                                        "set": [{ "name": "x-gw-injected", "value": "tachyk-l7" }]
                                    }
                                },
                                {
                                    "type": "ResponseHeaderModifier",
                                    "responseHeaderModifier": {
                                        "set": [{ "name": "x-served-by", "value": "tachyk-gateway" }]
                                    }
                                },
                                {
                                    "type": "URLRewrite",
                                    "urlRewrite": {
                                        "path": {
                                            "type": "ReplacePrefixMatch",
                                            "replacePrefixMatch": "/v2"
                                        }
                                    }
                                }
                            ],
                            "backendRefs": [
                                { "name": "svc-v1", "port": v1_addr.port(), "weight": 80 },
                                { "name": "svc-v2", "port": v2_addr.port(), "weight": 20 }
                            ]
                        },
                        {
                            "matches": [{
                                "path": { "type": "PathPrefix", "value": "/redirect-tls" }
                            }],
                            "filters": [{
                                "type": "RequestRedirect",
                                "requestRedirect": {
                                    "scheme": "https",
                                    "port": 443,
                                    "statusCode": 301
                                }
                            }]
                        }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();

    // 2. Start the live Gateway L7 HTTP + HTTPS proxy on ephemeral loopback ports
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_http_addr = http_listener.local_addr().unwrap();
    let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_https_addr = https_listener.local_addr().unwrap();

    let enc_key = [0x9au8; 32];
    let challenges = Arc::new(ChallengeStore::new());
    let resolver = Arc::new(SniCertResolver::new(Arc::clone(&challenges)));
    let gw_cfg = GatewayProxyConfig {
        http_bind: Some(gw_http_addr),
        https_bind: Some(gw_https_addr),
        store_sync_interval: Duration::from_millis(50),
        acme_encryption_key: Some(enc_key),
        ..GatewayProxyConfig::default()
    };
    let gw_state = Arc::new(GatewayProxyState::new(
        Arc::clone(&store),
        Arc::clone(&resolver),
        &gw_cfg,
    ));
    let (gw_stop_tx, gw_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let gw_task = tokio::spawn(serve_gateway_proxy_on_listeners(
        Some(http_listener),
        Some(https_listener),
        gw_cfg,
        Arc::clone(&gw_state),
        async move {
            let _ = gw_stop_rx.await;
        },
    ));

    // 3. Test weighted HTTPRoute traffic splitting (80/20 over 20 requests), header modifiers, URL rewrite
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for _ in 0..20 {
        let resp = client
            .get(format!("http://{gw_http_addr}/api/widgets"))
            .header("Host", "app.tachyk.test")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-served-by").unwrap().to_str().unwrap(),
            "tachyk-gateway"
        );
        assert_eq!(
            resp.headers().get("x-seen-path").unwrap().to_str().unwrap(),
            "/v2/widgets"
        );
        assert_eq!(
            resp.headers()
                .get("x-seen-injected")
                .unwrap()
                .to_str()
                .unwrap(),
            "tachyk-l7"
        );
    }
    assert_eq!(v1_hits.load(Ordering::Relaxed), 16);
    assert_eq!(v2_hits.load(Ordering::Relaxed), 4);

    // 4. Test HTTP -> HTTPS 301 redirect filter
    let redir = client
        .get(format!("http://{gw_http_addr}/redirect-tls/dashboard"))
        .header("Host", "app.tachyk.test")
        .send()
        .await
        .unwrap();
    assert_eq!(redir.status(), reqwest::StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        redir.headers().get("location").unwrap().to_str().unwrap(),
        "https://app.tachyk.test/redirect-tls/dashboard"
    );

    // 5. Start Mock RFC 8555 ACME v2 server & issue a real TLS certificate via live HTTP-01!
    let (acme_srv, acme_stop) = spawn_mock_acme_server(gw_http_addr).await;
    let acme_client = AcmeClient::new(
        AcmeConfig {
            directory_url: format!("{}/directory", acme_srv.base_url),
            email: Some("ops@tachyk.test".to_string()),
            challenge_type: AcmeChallengeType::Http01,
            renew_before_secs: 3600,
            poll_interval: Duration::from_millis(20),
            max_poll_attempts: 20,
            encryption_key: Some(enc_key),
            custom_ca_pem: Some(acme_srv.ca_cert_pem.clone()),
            node_id: "node-1".to_string(),
        },
        Arc::clone(&store),
        Arc::clone(&resolver),
        None,
    )
    .unwrap();

    let issued = acme_client
        .ensure_certificate(&["app.tachyk.test".to_string()])
        .await
        .unwrap();
    assert_eq!(acme_srv.issued_count.load(Ordering::Relaxed), 1);
    assert!(issued.cert_pem.contains("BEGIN CERTIFICATE"));

    // Calling ensure_certificate again while fresh reuses the cluster-replicated cert (no extra ACME order!)
    let cached = acme_client
        .ensure_certificate(&["app.tachyk.test".to_string()])
        .await
        .unwrap();
    assert_eq!(acme_srv.issued_count.load(Ordering::Relaxed), 1);
    assert_eq!(cached.cert_pem, issued.cert_pem);

    // 6. Connect over real TLS + SNI (app.tachyk.test) to the live Gateway HTTPS listener
    // and verify the certificate chains to our mock ACME CA!
    let mut root_store = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(acme_srv.ca_cert_pem.as_bytes()) {
        root_store.add(c.unwrap()).unwrap();
    }
    let tls_client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(root_store)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_client_cfg));
    let tcp = tokio::net::TcpStream::connect(gw_https_addr).await.unwrap();
    let server_name = ServerName::try_from("app.tachyk.test").unwrap();
    let mut tls_stream = connector.connect(server_name, tcp).await.unwrap();
    tls_stream
        .write_all(
            b"GET /api/secure HTTP/1.1
Host: app.tachyk.test
Connection: close

",
        )
        .await
        .unwrap();
    let mut resp_buf = Vec::new();
    tls_stream.read_to_end(&mut resp_buf).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_str.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK over TLS SNI, got: {resp_str}"
    );
    assert!(resp_str.contains("x-served-by: tachyk-gateway"));

    // 7. Test automatic renewal when stored certificate is within renew_before_secs of expiry
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expiring = StoredCertificate {
        not_after_unix: now + 60, // expires in 60s (< 3600s renew window)
        ..issued.clone()
    };
    store
        .put(
            b"tachyk/acme/certs/app.tachyk.test".to_vec(),
            serde_json::to_vec(&expiring).unwrap(),
        )
        .unwrap();
    let renewed = acme_client
        .ensure_certificate(&["app.tachyk.test".to_string()])
        .await
        .unwrap();
    assert_eq!(acme_srv.issued_count.load(Ordering::Relaxed), 2);
    assert!(renewed.not_after_unix > now + 3600);

    // 8. Test TLS-ALPN-01 challenge cert resolution over real TLS with acme-tls/1 ALPN
    let alpn_cert = build_tls_alpn01_cert("alpn.tachyk.test", "tok-alpn.thumbprint").unwrap();
    challenges.set_tls_alpn01("alpn.tachyk.test", alpn_cert);
    let mut alpn_client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
    .with_no_client_auth();
    alpn_client_cfg.alpn_protocols = vec![ACME_TLS_ALPN_PROTOCOL.to_vec()];
    let alpn_connector = TlsConnector::from(Arc::new(alpn_client_cfg));
    let tcp2 = tokio::net::TcpStream::connect(gw_https_addr).await.unwrap();
    let alpn_stream = alpn_connector
        .connect(ServerName::try_from("alpn.tachyk.test").unwrap(), tcp2)
        .await
        .unwrap();
    assert_eq!(
        alpn_stream.get_ref().1.alpn_protocol(),
        Some(ACME_TLS_ALPN_PROTOCOL)
    );

    // 9. Verify Prometheus metrics export
    let prom = render_global_prometheus();
    assert!(prom.contains("tachyk_gateway_requests_total"));
    assert!(prom.contains("tachyk_gateway_request_duration_seconds_count"));
    assert!(prom.contains(r#"tachyk_acme_cert_expiry_seconds{domain="app.tachyk.test"}"#));

    // Clean shutdown
    let _ = gw_stop_tx.send(());
    let _ = acme_stop.send(());
    let _ = v1_stop.send(());
    let _ = v2_stop.send(());
    let _ = gw_task.await;
}

#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

fn read_tlv(input: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *input.first()?;
    let b1 = *input.get(1)?;
    let (len, hdr) = if b1 & 0x80 == 0 {
        (b1 as usize, 2usize)
    } else {
        let count = (b1 & 0x7f) as usize;
        let mut l = 0usize;
        for &b in &input[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };
    Some((tag, hdr, len))
}

struct CsrPublicKey(Vec<u8>);

impl rcgen::PublicKeyData for CsrPublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

fn extract_csr_ec_pubkey_raw(csr_der: &[u8]) -> Option<&[u8]> {
    let (_, h0, l0) = read_tlv(csr_der)?;
    let seq = &csr_der[h0..h0 + l0];
    let (_, h1, l1) = read_tlv(seq)?; // CertificationRequestInfo
    let mut cri = &seq[h1..h1 + l1];
    for _ in 0..2 {
        // skip version, subject
        let (_, h, l) = read_tlv(cri)?;
        cri = &cri[h + l..];
    }
    let (_, h_spki, l_spki) = read_tlv(cri)?; // SubjectPublicKeyInfo SEQUENCE
    let spki = &cri[h_spki..h_spki + l_spki];
    let (_, h_alg, l_alg) = read_tlv(spki)?; // AlgorithmIdentifier
    let bit_str = &spki[h_alg + l_alg..];
    let (tag, h_bs, l_bs) = read_tlv(bit_str)?; // BIT STRING
    if tag != 0x03 || l_bs < 2 {
        return None;
    }
    // Skip leading 0x00 unused-bits byte
    Some(&bit_str[h_bs + 1..h_bs + l_bs])
}
