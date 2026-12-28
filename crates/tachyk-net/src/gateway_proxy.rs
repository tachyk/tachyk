//! Built-in pure-Rust L7 Gateway API reverse proxy (HTTP/1.1, HTTP/2, TLS SNI, WebSocket).
//!
//! Features:
//! - Live zero-downtime route and certificate reload from `tachyk_store::Store`.
//! - Automatic RFC 8555 `HTTP-01` challenge responder at `/.well-known/acme-challenge/<token>`.
//! - Full `HTTPRoute` and `GRPCRoute` evaluation (exact/wildcard hostnames, path Exact/PathPrefix/
//!   RegularExpression, headers, query parameters, weighted backend splitting).
//! - Request/response header modifiers, HTTP->HTTPS redirects, URL rewrites, and per-route timeouts.
//! - Bidirectional WebSocket upgrade tunneling (`Upgrade: websocket`).
//! - Prometheus metrics: `tachyk_gateway_requests_total`,
//!   `tachyk_gateway_request_duration_seconds`, and `tachyk_acme_cert_expiry_seconds`.

use crate::acme::{ACME_TLS_ALPN_PROTOCOL, ChallengeStore, SniCertResolver};
use crate::gateway::{
    GatewayRouter, HttpPathModifier, HttpRequestRedirectFilter, HttpRouteFilter, ResolvedBackend,
    RouteAction, RouteRequest, reconcile_gateway_status,
};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use parking_lot::{Mutex, RwLock};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tachyk_store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// Global registry of active gateway metrics & SNI resolvers so `/metrics` on the
/// Kubernetes HTTP shim exposes gateway & ACME metrics automatically.
static GLOBAL_GATEWAY_STATE: OnceLock<RwLock<Option<GlobalGatewayTelemetry>>> = OnceLock::new();

#[derive(Clone)]
struct GlobalGatewayTelemetry {
    metrics: Arc<GatewayMetrics>,
    resolver: Arc<SniCertResolver>,
}

fn register_global_telemetry(metrics: Arc<GatewayMetrics>, resolver: Arc<SniCertResolver>) {
    let lock = GLOBAL_GATEWAY_STATE.get_or_init(|| RwLock::new(None));
    *lock.write() = Some(GlobalGatewayTelemetry { metrics, resolver });
}

/// Renders Prometheus metrics for the active Gateway L7 proxy and ACME certificate store.
pub fn render_global_prometheus() -> String {
    let Some(lock) = GLOBAL_GATEWAY_STATE.get() else {
        return empty_gateway_prometheus();
    };
    let guard = lock.read();
    let Some(ref telem) = *guard else {
        return empty_gateway_prometheus();
    };
    let mut out = telem.metrics.render_prometheus();
    out.push_str(&telem.resolver.render_prometheus());
    out
}

fn empty_gateway_prometheus() -> String {
    let mut out = String::new();
    out.push_str("# HELP tachyk_gateway_requests_total Total HTTP/HTTPS requests handled by the Gateway API L7 proxy.
");
    out.push_str(
        "# TYPE tachyk_gateway_requests_total counter
",
    );
    out.push_str("# HELP tachyk_gateway_request_duration_seconds Gateway API L7 proxy request latency in seconds.
");
    out.push_str(
        "# TYPE tachyk_gateway_request_duration_seconds summary
",
    );
    out.push_str(
        "tachyk_gateway_request_duration_seconds_sum 0.000000000
",
    );
    out.push_str(
        "tachyk_gateway_request_duration_seconds_count 0
",
    );
    out.push_str("# HELP tachyk_acme_cert_expiry_seconds Remaining lifetime in seconds until TLS certificate expiration.
");
    out.push_str(
        "# TYPE tachyk_acme_cert_expiry_seconds gauge
",
    );
    out
}

/// Prometheus metrics tracker for the built-in L7 Gateway reverse proxy.
#[derive(Debug, Default)]
pub struct GatewayMetrics {
    requests: Mutex<HashMap<(String, String, u16), u64>>,
    duration_nanos_sum: AtomicU64,
    duration_count: AtomicU64,
}

impl GatewayMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, route: &str, method: &str, status: u16, elapsed: Duration) {
        let mut guard = self.requests.lock();
        *guard
            .entry((route.to_string(), method.to_string(), status))
            .or_insert(0) += 1;
        drop(guard);
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.duration_nanos_sum.fetch_add(nanos, Ordering::Relaxed);
        self.duration_count.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("# HELP tachyk_gateway_requests_total Total HTTP/HTTPS requests handled by the Gateway API L7 proxy.
");
        out.push_str(
            "# TYPE tachyk_gateway_requests_total counter
",
        );
        {
            let guard = self.requests.lock();
            let mut entries: Vec<_> = guard.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            for ((route, method, status), count) in entries {
                let _ = writeln!(
                    out,
                    "tachyk_gateway_requests_total{{route=\"{route}\",method=\"{method}\",status=\"{status}\"}} {count}"
                );
            }
        }
        let sum_secs = self.duration_nanos_sum.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        let count = self.duration_count.load(Ordering::Relaxed);
        out.push_str("# HELP tachyk_gateway_request_duration_seconds Gateway API L7 proxy request latency in seconds.
");
        out.push_str(
            "# TYPE tachyk_gateway_request_duration_seconds summary
",
        );
        let _ = writeln!(
            out,
            "tachyk_gateway_request_duration_seconds_sum {sum_secs:.9}"
        );
        let _ = writeln!(out, "tachyk_gateway_request_duration_seconds_count {count}");
        out
    }
}

/// Configuration for the built-in L7 Gateway API reverse proxy.
#[derive(Debug, Clone)]
pub struct GatewayProxyConfig {
    pub http_bind: Option<SocketAddr>,
    pub https_bind: Option<SocketAddr>,
    pub default_backend_timeout: Duration,
    pub store_sync_interval: Duration,
    pub acme_encryption_key: Option<[u8; 32]>,
}

impl Default for GatewayProxyConfig {
    fn default() -> Self {
        Self {
            http_bind: None,
            https_bind: None,
            default_backend_timeout: Duration::from_secs(30),
            store_sync_interval: Duration::from_millis(150),
            acme_encryption_key: None,
        }
    }
}

/// Shared live state of the Gateway API L7 proxy.
pub struct GatewayProxyState {
    pub store: Arc<Store>,
    pub router: RwLock<GatewayRouter>,
    pub resolver: Arc<SniCertResolver>,
    pub challenges: Arc<ChallengeStore>,
    pub metrics: Arc<GatewayMetrics>,
    http_client: reqwest::Client,
    default_timeout: Duration,
    last_revision: AtomicU64,
    endpoint_rr: AtomicU64,
    acme_encryption_key: Option<[u8; 32]>,
}

impl GatewayProxyState {
    pub fn new(
        store: Arc<Store>,
        resolver: Arc<SniCertResolver>,
        config: &GatewayProxyConfig,
    ) -> Self {
        let challenges = resolver.challenges();
        let metrics = Arc::new(GatewayMetrics::new());
        let http_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(32)
            .build()
            .expect("reqwest client build");

        let state = Self {
            store,
            router: RwLock::new(GatewayRouter::new()),
            resolver: Arc::clone(&resolver),
            challenges,
            metrics: Arc::clone(&metrics),
            http_client,
            default_timeout: config.default_backend_timeout,
            last_revision: AtomicU64::new(0),
            endpoint_rr: AtomicU64::new(0),
            acme_encryption_key: config.acme_encryption_key,
        };
        state.sync_from_store_if_changed(config.http_bind.or(config.https_bind));
        register_global_telemetry(metrics, resolver);
        state
    }

    /// Reloads Gateway API resources and certificates from `tachyk-store` whenever MVCC revision advances.
    pub fn sync_from_store_if_changed(&self, programmed_addr: Option<SocketAddr>) {
        let rev = self.store.current_revision();
        let prev = self.last_revision.load(Ordering::Relaxed);
        if rev == prev && prev != 0 {
            return;
        }
        let mut next_router = GatewayRouter::new();
        next_router.load_from_store(&self.store);
        *self.router.write() = next_router;
        self.resolver
            .load_from_store(&self.store, self.acme_encryption_key.as_ref());
        let addr_str = programmed_addr.map(|a| a.ip().to_string());
        let _ = reconcile_gateway_status(&self.store, addr_str.as_deref());
        self.last_revision
            .store(self.store.current_revision(), Ordering::Relaxed);
    }

    /// Resolves a Kubernetes or native `Service` to a concrete backend `ip:port` address.
    pub fn resolve_service_endpoint(
        &self,
        namespace: &str,
        service_name: &str,
        port: u16,
    ) -> Option<String> {
        let mut candidates: Vec<String> = Vec::new();

        // 1. Kubernetes v1 Endpoints: k8s/v1/endpoints/{ns}/{name}
        let ep_key = format!("k8s/v1/endpoints/{namespace}/{service_name}");
        if let Some(entry) = self.store.get(ep_key.as_bytes())
            && let Ok(v) = serde_json::from_slice::<Value>(&entry.value)
            && let Some(subsets) = v.get("subsets").and_then(Value::as_array)
        {
            for subset in subsets {
                let target_port = subset
                    .get("ports")
                    .and_then(Value::as_array)
                    .and_then(|ports| {
                        ports
                            .iter()
                            .find_map(|p| p.get("port").and_then(Value::as_u64))
                    })
                    .map(|p| p as u16)
                    .unwrap_or(port);
                if let Some(addrs) = subset.get("addresses").and_then(Value::as_array) {
                    for addr in addrs {
                        if let Some(ip) = addr.get("ip").and_then(Value::as_str) {
                            candidates.push(format!("{ip}:{target_port}"));
                        }
                    }
                }
            }
        }

        // 2. Kubernetes discovery.k8s.io/v1 EndpointSlices
        if candidates.is_empty() {
            let prefix = format!("k8s/discovery.k8s.io/v1/endpointslices/{namespace}/");
            for entry in self.store.list_prefix(prefix.as_bytes()) {
                let Ok(v) = serde_json::from_slice::<Value>(&entry.value) else {
                    continue;
                };
                if v.pointer("/metadata/labels/kubernetes.io~1service-name")
                    .and_then(Value::as_str)
                    != Some(service_name)
                {
                    continue;
                }
                let target_port = v
                    .get("ports")
                    .and_then(Value::as_array)
                    .and_then(|ports| {
                        ports
                            .iter()
                            .find_map(|p| p.get("port").and_then(Value::as_u64))
                    })
                    .map(|p| p as u16)
                    .unwrap_or(port);
                if let Some(eps) = v.get("endpoints").and_then(Value::as_array) {
                    for ep in eps {
                        let ready = ep
                            .pointer("/conditions/ready")
                            .and_then(Value::as_bool)
                            .unwrap_or(true);
                        if !ready {
                            continue;
                        }
                        if let Some(addrs) = ep.get("addresses").and_then(Value::as_array) {
                            for ip in addrs.iter().filter_map(Value::as_str) {
                                candidates.push(format!("{ip}:{target_port}"));
                            }
                        }
                    }
                }
            }
        }

        // 3. Fallback to Kubernetes Service ClusterIP
        if candidates.is_empty() {
            let svc_key = format!("k8s/v1/services/{namespace}/{service_name}");
            if let Some(entry) = self.store.get(svc_key.as_bytes())
                && let Ok(v) = serde_json::from_slice::<Value>(&entry.value)
                && let Some(ip) = v.pointer("/spec/clusterIP").and_then(Value::as_str)
                && !ip.is_empty()
                && ip != "None"
            {
                candidates.push(format!("{ip}:{port}"));
            }
        }

        if candidates.is_empty() {
            return None;
        }
        let idx = (self.endpoint_rr.fetch_add(1, Ordering::Relaxed) as usize) % candidates.len();
        Some(candidates.swap_remove(idx))
    }
}

/// Builds a `rustls::ServerConfig` backed by `resolver` supporting HTTP/2, HTTP/1.1, and `acme-tls/1`.
pub fn build_gateway_tls_config(
    resolver: Arc<SniCertResolver>,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![
        b"h2".to_vec(),
        b"http/1.1".to_vec(),
        ACME_TLS_ALPN_PROTOCOL.to_vec(),
    ];
    Ok(Arc::new(cfg))
}

/// Runs the Gateway API HTTP and/or HTTPS L7 reverse proxy listeners until `shutdown` resolves.
pub async fn serve_gateway_proxy<F>(
    config: GatewayProxyConfig,
    state: Arc<GatewayProxyState>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let http_listener = match config.http_bind {
        Some(addr) => Some(TcpListener::bind(addr).await?),
        None => None,
    };
    let https_listener = match config.https_bind {
        Some(addr) => Some(TcpListener::bind(addr).await?),
        None => None,
    };
    serve_gateway_proxy_on_listeners(http_listener, https_listener, config, state, shutdown).await
}

/// Runs the Gateway API L7 proxy on pre-bound `TcpListener`s (useful for ephemeral port `0` tests).
pub async fn serve_gateway_proxy_on_listeners<F>(
    http_listener: Option<TcpListener>,
    https_listener: Option<TcpListener>,
    config: GatewayProxyConfig,
    state: Arc<GatewayProxyState>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (stop_tx, _) = tokio::sync::broadcast::channel::<()>(1);

    // Background store sync task for zero-downtime live route & certificate reload.
    let sync_state = Arc::clone(&state);
    let sync_interval = config.store_sync_interval;
    let programmed_addr = http_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .or_else(|| https_listener.as_ref().and_then(|l| l.local_addr().ok()));
    let mut sync_stop = stop_tx.subscribe();
    let sync_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(sync_interval);
        loop {
            tokio::select! {
                _ = sync_stop.recv() => break,
                _ = ticker.tick() => {
                    sync_state.sync_from_store_if_changed(programmed_addr);
                }
            }
        }
    });

    let mut tasks = vec![sync_task];

    if let Some(listener) = http_listener {
        let st = Arc::clone(&state);
        let mut rx = stop_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.recv() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else { continue };
                        let _ = stream.set_nodelay(true);
                        let st_conn = Arc::clone(&st);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req| {
                                handle_http_request(req, Arc::clone(&st_conn), false)
                            });
                            let _ = AutoBuilder::new(TokioExecutor::new())
                                .serve_connection_with_upgrades(io, svc)
                                .await;
                        });
                    }
                }
            }
        }));
    }

    if let Some(listener) = https_listener {
        let tls_cfg =
            build_gateway_tls_config(Arc::clone(&state.resolver)).map_err(std::io::Error::other)?;
        let acceptor = TlsAcceptor::from(tls_cfg);
        let st = Arc::clone(&state);
        let mut rx = stop_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.recv() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else { continue };
                        let _ = stream.set_nodelay(true);
                        let acc = acceptor.clone();
                        let st_conn = Arc::clone(&st);
                        tokio::spawn(async move {
                            let Ok(tls_stream) = acc.accept(stream).await else { return };
                            let io = TokioIo::new(tls_stream);
                            let svc = service_fn(move |req| {
                                handle_http_request(req, Arc::clone(&st_conn), true)
                            });
                            let _ = AutoBuilder::new(TokioExecutor::new())
                                .serve_connection_with_upgrades(io, svc)
                                .await;
                        });
                    }
                }
            }
        }));
    }

    shutdown.await;
    let _ = stop_tx.send(());
    for t in tasks {
        let _ = t.await;
    }
    Ok(())
}

async fn handle_http_request(
    req: Request<Incoming>,
    state: Arc<GatewayProxyState>,
    is_tls: bool,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let start = Instant::now();
    let method_str = req.method().as_str().to_string();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_string();

    // 1. Automatic RFC 8555 HTTP-01 challenge responder
    if req.method() == Method::GET
        && let Some(token) = req
            .uri()
            .path()
            .strip_prefix("/.well-known/acme-challenge/")
        && let Some(key_auth) = state.challenges.get_http01(token)
    {
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from(key_auth)))
            .unwrap();
        state
            .metrics
            .record("acme-http01", &method_str, 200, start.elapsed());
        return Ok(resp);
    }

    // Ensure router reflects latest store revision on demand for instant zero-downtime reloads.
    state.sync_from_store_if_changed(None);

    let host = extract_host(&req);
    let mut header_map = BTreeMap::new();
    for (k, v) in req.headers() {
        if let Ok(val) = v.to_str() {
            header_map.insert(k.as_str().to_ascii_lowercase(), val.to_string());
        }
    }

    // 2. Check GRPCRoute if Content-Type starts with application/grpc
    let is_grpc = header_map
        .get("content-type")
        .is_some_and(|ct| ct.starts_with("application/grpc"));
    let action = if is_grpc {
        state
            .router
            .read()
            .resolve_grpc(&host, &path_and_query, &header_map)
            .map(RouteAction::Forward)
            .or_else(|| {
                state.router.read().resolve_action(&RouteRequest {
                    host: &host,
                    path: &path_and_query,
                    method: &method_str,
                    headers: &header_map,
                })
            })
    } else {
        state.router.read().resolve_action(&RouteRequest {
            host: &host,
            path: &path_and_query,
            method: &method_str,
            headers: &header_map,
        })
    };

    let Some(action) = action else {
        let resp = simple_response(StatusCode::NOT_FOUND, "no matching gateway route");
        state
            .metrics
            .record("unmatched", &method_str, 404, start.elapsed());
        return Ok(resp);
    };

    match action {
        RouteAction::Redirect {
            route_namespace,
            route_name,
            redirect,
            filters,
        } => {
            let route_label = format!("{route_namespace}/{route_name}");
            let mut resp = build_redirect_response(&redirect, &host, req.uri(), is_tls);
            apply_response_header_filters(&mut resp, &filters);
            state.metrics.record(
                &route_label,
                &method_str,
                resp.status().as_u16(),
                start.elapsed(),
            );
            Ok(resp)
        }
        RouteAction::Forward(resolved) => {
            let route_label = format!("{}/{}", resolved.route_namespace, resolved.route_name);
            let Some(backend_addr) = state.resolve_service_endpoint(
                &resolved.service_namespace,
                &resolved.service_name,
                resolved.port,
            ) else {
                let resp = simple_response(
                    StatusCode::BAD_GATEWAY,
                    "no ready endpoints for backend service",
                );
                state
                    .metrics
                    .record(&route_label, &method_str, 502, start.elapsed());
                return Ok(resp);
            };

            // WebSocket upgrade tunneling
            if is_websocket_upgrade(&req) {
                let resp = handle_websocket_upgrade(req, &backend_addr, &resolved).await;
                state.metrics.record(
                    &route_label,
                    &method_str,
                    resp.status().as_u16(),
                    start.elapsed(),
                );
                return Ok(resp);
            }

            let resp = forward_http_request(req, &state, &backend_addr, &resolved, is_tls).await;
            state.metrics.record(
                &route_label,
                &method_str,
                resp.status().as_u16(),
                start.elapsed(),
            );
            Ok(resp)
        }
    }
}

async fn forward_http_request(
    req: Request<Incoming>,
    state: &GatewayProxyState,
    backend_addr: &str,
    resolved: &ResolvedBackend,
    is_tls: bool,
) -> Response<Full<Bytes>> {
    let (parts, body) = req.into_parts();
    let req_bytes = match body.collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => return simple_response(StatusCode::BAD_REQUEST, "failed to read request body"),
    };

    let mut target_path = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let mut override_host: Option<String> = None;

    for filter in &resolved.filters {
        if let HttpRouteFilter::URLRewrite { url_rewrite } = filter {
            if let Some(ref h) = url_rewrite.hostname {
                override_host = Some(h.clone());
            }
            if let Some(ref pm) = url_rewrite.path {
                target_path =
                    apply_path_modifier(&target_path, pm, resolved.matched_prefix.as_deref());
            }
        }
    }

    let url = format!("http://{backend_addr}{target_path}");
    let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);

    let timeout = resolved
        .timeouts
        .as_ref()
        .and_then(|t| {
            t.backend_request_duration()
                .or_else(|| t.request_duration())
        })
        .unwrap_or(state.default_timeout);

    let mut req_headers = parts.headers.clone();
    apply_request_header_filters(&mut req_headers, &resolved.filters);
    if let Some(ref h) = override_host
        && let Ok(hv) = HeaderValue::from_str(h)
    {
        req_headers.insert(http::header::HOST, hv);
    }
    req_headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(if is_tls { "https" } else { "http" }),
    );

    let mut rb = state
        .http_client
        .request(method, &url)
        .timeout(timeout)
        .body(req_bytes);
    for (k, v) in &req_headers {
        if is_hop_by_hop(k.as_str()) {
            continue;
        }
        rb = rb.header(k.as_str(), v.as_bytes());
    }

    match rb.send().await {
        Ok(upstream) => {
            let status =
                StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let upstream_headers = upstream.headers().clone();
            let body_bytes = upstream.bytes().await.unwrap_or_default();
            let mut builder = Response::builder().status(status);
            for (k, v) in &upstream_headers {
                if is_hop_by_hop(k.as_str()) {
                    continue;
                }
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_str().as_bytes()),
                    HeaderValue::from_bytes(v.as_bytes()),
                ) {
                    builder = builder.header(hn, hv);
                }
            }
            let mut resp = builder.body(Full::new(body_bytes)).unwrap();
            apply_response_header_filters(&mut resp, &resolved.filters);
            resp
        }
        Err(e) if e.is_timeout() => {
            simple_response(StatusCode::GATEWAY_TIMEOUT, "backend request timed out")
        }
        Err(_) => simple_response(StatusCode::BAD_GATEWAY, "backend upstream unavailable"),
    }
}

async fn handle_websocket_upgrade(
    mut req: Request<Incoming>,
    backend_addr: &str,
    resolved: &ResolvedBackend,
) -> Response<Full<Bytes>> {
    let Ok(mut upstream) = TcpStream::connect(backend_addr).await else {
        return simple_response(StatusCode::BAD_GATEWAY, "websocket backend unreachable");
    };
    let _ = upstream.set_nodelay(true);

    // Send HTTP/1.1 upgrade handshake to backend
    let path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let mut handshake = format!("{} {} HTTP/1.1\r\n", req.method(), path);
    let mut headers = req.headers().clone();
    apply_request_header_filters(&mut headers, &resolved.filters);
    for (k, v) in &headers {
        if let Ok(vs) = v.to_str() {
            let _ = write!(handshake, "{}: {}\r\n", k.as_str(), vs);
        }
    }
    handshake.push_str("\r\n");

    if upstream.write_all(handshake.as_bytes()).await.is_err() {
        return simple_response(StatusCode::BAD_GATEWAY, "websocket handshake write failed");
    }

    // Read backend 101 Switching Protocols response headers
    let mut buf = vec![0u8; 4096];
    let n = match upstream.read(&mut buf).await {
        Ok(n) if n > 0 => n,
        _ => return simple_response(StatusCode::BAD_GATEWAY, "websocket backend closed"),
    };
    let head_str = String::from_utf8_lossy(&buf[..n]);
    let Some(header_end) = head_str.find("\r\n\r\n") else {
        return simple_response(StatusCode::BAD_GATEWAY, "malformed websocket response");
    };
    let header_block = &head_str[..header_end];
    let mut lines = header_block.lines();
    let status_line = lines.next().unwrap_or("");
    if !status_line.contains("101") {
        return simple_response(
            StatusCode::BAD_GATEWAY,
            "backend rejected websocket upgrade",
        );
    }

    let mut resp_builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            resp_builder = resp_builder.header(k.trim(), v.trim());
        }
    }

    let leftover = buf[header_end + 4..n].to_vec();
    tokio::spawn(async move {
        if let Ok(upgraded) = hyper::upgrade::on(&mut req).await {
            let mut client_io = TokioIo::new(upgraded);
            if !leftover.is_empty() {
                let _ = client_io.write_all(&leftover).await;
            }
            let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await;
        }
    });

    resp_builder.body(Full::new(Bytes::new())).unwrap()
}

fn is_websocket_upgrade(req: &Request<Incoming>) -> bool {
    req.headers()
        .get(http::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn extract_host(req: &Request<Incoming>) -> String {
    if let Some(h) = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
    {
        return h.to_string();
    }
    if let Some(auth) = req.uri().authority() {
        return auth.as_str().to_string();
    }
    String::new()
}

fn build_redirect_response(
    redirect: &HttpRequestRedirectFilter,
    req_host: &str,
    uri: &Uri,
    is_tls: bool,
) -> Response<Full<Bytes>> {
    let scheme = redirect
        .scheme
        .as_deref()
        .unwrap_or(if is_tls { "https" } else { "http" });
    let bare_host = req_host.split(':').next().unwrap_or(req_host);
    let host = redirect.hostname.as_deref().unwrap_or(bare_host);
    let authority = match redirect.port {
        Some(443) if scheme == "https" => host.to_string(),
        Some(80) if scheme == "http" => host.to_string(),
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let raw_pq = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let path = match &redirect.path {
        Some(pm) => apply_path_modifier(raw_pq, pm, None),
        None => raw_pq.to_string(),
    };
    let location = format!("{scheme}://{authority}{path}");
    let status =
        StatusCode::from_u16(redirect.status_code.unwrap_or(302)).unwrap_or(StatusCode::FOUND);
    Response::builder()
        .status(status)
        .header(http::header::LOCATION, location)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn apply_path_modifier(
    raw_path_and_query: &str,
    pm: &HttpPathModifier,
    matched_prefix: Option<&str>,
) -> String {
    let (path, query) = raw_path_and_query
        .split_once('?')
        .unwrap_or((raw_path_and_query, ""));
    let new_path = match pm.modifier_type.as_str() {
        "ReplaceFullPath" => pm
            .replace_full_path
            .clone()
            .unwrap_or_else(|| "/".to_string()),
        "ReplacePrefixMatch" => {
            let replacement = pm.replace_prefix_match.as_deref().unwrap_or("/");
            if let Some(prefix) = matched_prefix {
                let clean = prefix.trim_end_matches('/');
                let rest = path.strip_prefix(clean).unwrap_or(path);
                let joined = format!(
                    "{}{}",
                    replacement.trim_end_matches('/'),
                    if rest.is_empty() || rest.starts_with('/') {
                        rest.to_string()
                    } else {
                        format!("/{rest}")
                    }
                );
                if joined.is_empty() {
                    "/".to_string()
                } else {
                    joined
                }
            } else {
                replacement.to_string()
            }
        }
        _ => path.to_string(),
    };
    if query.is_empty() {
        new_path
    } else {
        format!("{new_path}?{query}")
    }
}

fn apply_request_header_filters(headers: &mut http::HeaderMap, filters: &[HttpRouteFilter]) {
    for f in filters {
        if let HttpRouteFilter::RequestHeaderModifier {
            request_header_modifier,
        } = f
        {
            for name in &request_header_modifier.remove {
                if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                    headers.remove(hn);
                }
            }
            for h in &request_header_modifier.set {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(h.name.as_bytes()),
                    HeaderValue::from_str(&h.value),
                ) {
                    headers.insert(hn, hv);
                }
            }
            for h in &request_header_modifier.add {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(h.name.as_bytes()),
                    HeaderValue::from_str(&h.value),
                ) {
                    headers.append(hn, hv);
                }
            }
        }
    }
}

fn apply_response_header_filters(resp: &mut Response<Full<Bytes>>, filters: &[HttpRouteFilter]) {
    let headers = resp.headers_mut();
    for f in filters {
        if let HttpRouteFilter::ResponseHeaderModifier {
            response_header_modifier,
        } = f
        {
            for name in &response_header_modifier.remove {
                if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
                    headers.remove(hn);
                }
            }
            for h in &response_header_modifier.set {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(h.name.as_bytes()),
                    HeaderValue::from_str(&h.value),
                ) {
                    headers.insert(hn, hv);
                }
            }
            for h in &response_header_modifier.add {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(h.name.as_bytes()),
                    HeaderValue::from_str(&h.value),
                ) {
                    headers.append(hn, hv);
                }
            }
        }
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn simple_response(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(msg.to_string())))
        .unwrap()
}
