//! `tachyk playground serve` - browser-based Kubernetes playground backed by real
//! `tachyk cell` virtual sub-clusters.
//!
//! Every visitor session owns one isolated Cell (dedicated store, WAL, and Kubernetes
//! API server on a loopback port). Browser commands are parsed into a fixed allowlist of
//! `kubectl`-compatible and `tachyk cell` operations and translated into HTTP requests against
//! that session's Cell API server only. No host shell is ever invoked.

use clap::Subcommand;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{
    CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST,
    REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::convert::Infallible;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tachyk_compat::cell::{CellCloneOptions, CellConfig, CellManager, parse_duration};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const UI_HTML: &str = include_str!("playground_ui.html");
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_CLONES_PER_SESSION: usize = 6;
const MAX_SNAPSHOTS_PER_SESSION: usize = 8;
const SNAPSHOTS_DIR: &str = ".snapshots";

/// `tachyk playground` subcommands.
#[derive(Subcommand, Debug)]
pub enum PlaygroundCmd {
    /// Serve the browser playground with ephemeral per-session Cells.
    Serve {
        /// Address to bind the playground HTTP server on (keep it on loopback behind a tunnel or reverse proxy).
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: SocketAddr,
        /// Session time-to-live before the session and its Cells are deleted (e.g. 15m, 900s).
        #[arg(long, default_value = "15m")]
        ttl: String,
        /// Idle time after which a session Cell automatically sleeps (wakes on the next request).
        #[arg(long, default_value = "3m")]
        cell_idle_timeout: String,
        /// Maximum number of concurrent sessions across all visitors.
        #[arg(long, default_value_t = 32)]
        max_sessions: usize,
        /// Maximum number of concurrent sessions per client IP.
        #[arg(long, default_value_t = 3)]
        max_sessions_per_ip: usize,
        /// Maximum new sessions per client IP per rolling minute.
        #[arg(long, default_value_t = 6)]
        creates_per_minute: usize,
        /// Maximum API requests per client IP per rolling minute.
        #[arg(long, default_value_t = 240)]
        requests_per_minute: usize,
        /// Maximum number of Pods allowed inside one session Cell.
        #[arg(long, default_value_t = 20)]
        max_pods: usize,
        /// Maximum replicas accepted for a Deployment scale or apply inside one session.
        #[arg(long, default_value_t = 10)]
        max_replicas: u64,
        /// Maximum Kubernetes API proxy requests allowed per session per rolling minute.
        #[arg(long, default_value_t = 120)]
        max_k8s_requests_per_minute: usize,
        /// Maximum total Kubernetes objects allowed inside one session Cell via the API proxy.
        #[arg(long, default_value_t = 100)]
        max_objects_per_session: usize,
        /// Public base URL used in downloadable kubeconfigs (default: derived from the request Host header).
        #[arg(long)]
        public_url: Option<String>,
        /// Trust the CF-Connecting-IP header for client identification (only when bound behind Cloudflare).
        #[arg(long)]
        trust_proxy_headers: bool,
    },
}

/// Entry point for `tachyk playground ...`.
pub async fn run_playground_cmd(
    data_dir: &Path,
    cmd: PlaygroundCmd,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        PlaygroundCmd::Serve {
            listen,
            ttl,
            cell_idle_timeout,
            max_sessions,
            max_sessions_per_ip,
            creates_per_minute,
            requests_per_minute,
            max_pods,
            max_replicas,
            max_k8s_requests_per_minute,
            max_objects_per_session,
            public_url,
            trust_proxy_headers,
        } => {
            let ttl = parse_duration(&ttl)?;
            if ttl.is_zero() {
                return Err("--ttl must be greater than zero".into());
            }
            let cell_idle_timeout = parse_duration(&cell_idle_timeout)?;
            let cfg = PlaygroundConfig {
                root: data_dir.join("playground"),
                ttl,
                cell_idle_timeout: (!cell_idle_timeout.is_zero()).then_some(cell_idle_timeout),
                max_sessions: max_sessions.max(1),
                max_sessions_per_ip: max_sessions_per_ip.max(1),
                creates_per_minute: creates_per_minute.max(1),
                requests_per_minute: requests_per_minute.max(1),
                max_pods: max_pods.max(1),
                max_replicas: max_replicas.max(1),
                max_k8s_requests_per_minute: max_k8s_requests_per_minute.max(1),
                max_objects_per_session: max_objects_per_session.max(1),
                public_url: public_url.map(|u| u.trim_end_matches('/').to_string()),
                trust_proxy_headers,
            };
            let listener = TcpListener::bind(listen).await?;
            let bound = listener.local_addr()?;
            let app = Playground::start(cfg).await?;
            println!(
                "tachyk playground listening on http://{bound} (ttl={}, max_sessions={})",
                format_secs(app.cfg.ttl),
                app.cfg.max_sessions
            );
            serve(listener, app, async {
                wait_for_shutdown_signal().await;
            })
            .await?;
            Ok(())
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                match term.as_mut() {
                    Some(t) => { t.recv().await; }
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[derive(Debug, Clone)]
pub struct PlaygroundConfig {
    pub root: PathBuf,
    pub ttl: Duration,
    pub cell_idle_timeout: Option<Duration>,
    pub max_sessions: usize,
    pub max_sessions_per_ip: usize,
    pub creates_per_minute: usize,
    pub requests_per_minute: usize,
    pub max_pods: usize,
    pub max_replicas: u64,
    pub max_k8s_requests_per_minute: usize,
    pub max_objects_per_session: usize,
    pub public_url: Option<String>,
    pub trust_proxy_headers: bool,
}

struct Session {
    id: String,
    cell: String,
    clones: Vec<String>,
    snapshots: Vec<String>,
    ip: String,
    scenario: String,
    first_command_recorded: bool,
    created_unix: u64,
    expires_unix: u64,
    expires_at: Instant,
    commands: u64,
    k8s_request_times: VecDeque<Instant>,
}

#[derive(Default)]
struct ScenarioFunnel {
    sessions_started: u64,
    first_command_executed: u64,
    scenarios_completed: u64,
    install_command_copied: u64,
}

/// Zero-PII anonymous funnel counters (no IPs, user agents, cookies, or session IDs).
#[derive(Default)]
struct FunnelStats {
    sessions_started: u64,
    first_command_executed: u64,
    scenarios_completed: u64,
    install_command_copied: u64,
    kubeconfig_exported: u64,
    by_scenario: BTreeMap<String, ScenarioFunnel>,
}

const MAX_FUNNEL_SCENARIOS: usize = 32;

fn normalize_scenario_id(raw: Option<&str>) -> String {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "default".to_string();
    };
    let clean = s.to_ascii_lowercase();
    if clean.len() <= 40
        && clean
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        clean
    } else {
        "other".to_string()
    }
}

impl FunnelStats {
    fn scenario_entry(&mut self, scenario: &str) -> &mut ScenarioFunnel {
        if self.by_scenario.contains_key(scenario) || self.by_scenario.len() < MAX_FUNNEL_SCENARIOS
        {
            self.by_scenario.entry(scenario.to_string()).or_default()
        } else {
            self.by_scenario.entry("other".to_string()).or_default()
        }
    }

    fn record_session_started(&mut self, scenario: &str) {
        self.sessions_started += 1;
        self.scenario_entry(scenario).sessions_started += 1;
    }

    fn record_first_command(&mut self, scenario: &str) {
        self.first_command_executed += 1;
        self.scenario_entry(scenario).first_command_executed += 1;
    }

    fn record_scenario_completed(&mut self, scenario: &str) {
        self.scenarios_completed += 1;
        self.scenario_entry(scenario).scenarios_completed += 1;
    }

    fn record_install_copied(&mut self, scenario: &str) {
        self.install_command_copied += 1;
        self.scenario_entry(scenario).install_command_copied += 1;
    }

    fn record_kubeconfig_exported(&mut self) {
        self.kubeconfig_exported += 1;
    }

    fn to_json(&self) -> Value {
        let mut by_sc = serde_json::Map::new();
        for (k, v) in &self.by_scenario {
            by_sc.insert(
                k.clone(),
                json!({
                    "sessions_started": v.sessions_started,
                    "first_command_executed": v.first_command_executed,
                    "scenarios_completed": v.scenarios_completed,
                    "install_command_copied": v.install_command_copied,
                }),
            );
        }
        json!({
            "sessions_started": self.sessions_started,
            "first_command_executed": self.first_command_executed,
            "scenarios_completed": self.scenarios_completed,
            "install_command_copied": self.install_command_copied,
            "kubeconfig_exported": self.kubeconfig_exported,
            "by_scenario": Value::Object(by_sc),
        })
    }
}

#[derive(Default)]
struct RateTable {
    creates: HashMap<String, VecDeque<Instant>>,
    requests: HashMap<String, VecDeque<Instant>>,
}

pub struct Playground {
    cfg: PlaygroundConfig,
    manager: CellManager,
    sessions: Mutex<BTreeMap<String, Session>>,
    rates: Mutex<RateTable>,
    funnel: Mutex<FunnelStats>,
    client: reqwest::Client,
    sessions_created: AtomicU64,
    sessions_reaped: AtomicU64,
    rate_limited: AtomicU64,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_secs(d: Duration) -> String {
    tachyk_compat::cell::format_duration(d)
}

/// Formats a Unix timestamp as RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
fn rfc3339(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn parse_rfc3339(ts: &str) -> Option<u64> {
    if ts.len() < 19 {
        return None;
    }
    let num = |r: std::ops::Range<usize>| ts.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hh * 3600 + mm * 60 + ss;
    u64::try_from(secs).ok()
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    let ok = fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok();
    if !ok {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            ^ ((std::process::id() as u128) << 64);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (seed >> ((i % 16) * 8)) as u8 ^ (i as u8).wrapping_mul(31);
        }
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn valid_session_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn age_of(obj: &Value) -> String {
    let Some(ts) = obj["metadata"]["creationTimestamp"].as_str() else {
        return "-".into();
    };
    match parse_rfc3339(ts) {
        Some(t) => {
            let d = now_unix().saturating_sub(t);
            if d < 60 {
                format!("{d}s")
            } else if d < 3600 {
                format!("{}m", d / 60)
            } else if d < 86_400 {
                format!("{}h", d / 3600)
            } else {
                format!("{}d", d / 86_400)
            }
        }
        None => "-".into(),
    }
}

impl Playground {
    /// Prepares the playground root (removing any Cells left over from a previous run)
    /// and starts the background session reaper.
    pub async fn start(cfg: PlaygroundConfig) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        if cfg.root.exists() {
            fs::remove_dir_all(&cfg.root)?;
        }
        fs::create_dir_all(cfg.root.join("cells"))?;
        let manager = CellManager::new(cfg.root.join("cells"), None);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .pool_max_idle_per_host(0)
            .build()?;
        let app = Arc::new(Self {
            cfg,
            manager,
            sessions: Mutex::new(BTreeMap::new()),
            rates: Mutex::new(RateTable::default()),
            funnel: Mutex::new(FunnelStats::default()),
            client,
            sessions_created: AtomicU64::new(0),
            sessions_reaped: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
        });
        let reaper = Arc::clone(&app);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                reaper.reap_expired().await;
            }
        });
        Ok(app)
    }

    async fn destroy_session(&self, s: &Session) {
        for name in s.clones.iter().chain(std::iter::once(&s.cell)) {
            let _ = self.manager.remove(name).await;
            let _ = fs::remove_dir_all(self.cfg.root.join("cells").join(SNAPSHOTS_DIR).join(name));
        }
    }

    /// Deletes every session whose TTL has elapsed, including its Cell, clones, and snapshots.
    pub async fn reap_expired(&self) -> usize {
        let now = Instant::now();
        let expired: Vec<Session> = {
            let mut sessions = self.sessions.lock().await;
            let ids: Vec<String> = sessions
                .iter()
                .filter(|(_, s)| s.expires_at <= now)
                .map(|(id, _)| id.clone())
                .collect();
            ids.iter().filter_map(|id| sessions.remove(id)).collect()
        };
        for s in &expired {
            self.destroy_session(s).await;
        }
        if !expired.is_empty() {
            self.sessions_reaped
                .fetch_add(expired.len() as u64, Ordering::Relaxed);
        }
        // Drop stale rate-limit windows so the tables stay bounded.
        if let Some(cutoff) = now.checked_sub(Duration::from_secs(120)) {
            let mut rates = self.rates.lock().await;
            rates.creates.retain(|_, q| {
                while q.front().is_some_and(|t| *t < cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
            rates.requests.retain(|_, q| {
                while q.front().is_some_and(|t| *t < cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
        }
        expired.len()
    }

    async fn shutdown(&self) {
        let all: Vec<Session> = {
            let mut sessions = self.sessions.lock().await;
            std::mem::take(&mut *sessions).into_values().collect()
        };
        for s in &all {
            self.destroy_session(s).await;
        }
        self.manager.shutdown_all().await;
        let _ = fs::remove_dir_all(&self.cfg.root);
    }

    fn cell_dir_count(&self) -> usize {
        fs::read_dir(self.cfg.root.join("cells"))
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
                    .count()
            })
            .unwrap_or(0)
    }
}

/// Runs the playground HTTP server until `shutdown` resolves, then cleans up all sessions.
pub async fn serve<F>(
    listener: TcpListener,
    app: Arc<Playground>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: std::future::Future<Output = ()>,
{
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { continue };
                let _ = stream.set_nodelay(true);
                let app = Arc::clone(&app);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| {
                        let app = Arc::clone(&app);
                        async move { Ok::<_, Infallible>(handle(app, peer, req).await) }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        }
    }
    app.shutdown().await;
    Ok(())
}

type Resp = Response<Full<Bytes>>;

fn respond(status: StatusCode, content_type: &str, body: impl Into<Bytes>) -> Resp {
    let mut resp = Response::new(Full::new(body.into()));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    if let Ok(v) = content_type.parse() {
        h.insert(CONTENT_TYPE, v);
    }
    h.insert(X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(REFERRER_POLICY, "no-referrer".parse().unwrap());
    h.insert(CACHE_CONTROL, "no-store".parse().unwrap());
    resp
}

fn json_resp(status: StatusCode, body: Value) -> Resp {
    respond(status, "application/json; charset=utf-8", body.to_string())
}

fn error_resp(status: StatusCode, message: impl Into<String>) -> Resp {
    json_resp(status, json!({ "error": message.into() }))
}

fn client_ip(app: &Playground, peer: SocketAddr, req: &Request<Incoming>) -> String {
    if app.cfg.trust_proxy_headers
        && peer.ip().is_loopback()
        && let Some(v) = req.headers().get("cf-connecting-ip")
        && let Ok(s) = v.to_str()
        && let Ok(ip) = s.trim().parse::<IpAddr>()
    {
        return ip.to_string();
    }
    peer.ip().to_string()
}

fn allow(window: &mut VecDeque<Instant>, limit: usize, now: Instant) -> bool {
    while window
        .front()
        .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
    {
        window.pop_front();
    }
    if window.len() >= limit {
        return false;
    }
    window.push_back(now);
    true
}

async fn read_body(req: Request<Incoming>) -> Result<Bytes, Resp> {
    match Limited::new(req.into_body(), MAX_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => Ok(c.to_bytes()),
        Err(_) => Err(error_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("request body exceeds {MAX_BODY_BYTES} bytes"),
        )),
    }
}

async fn handle(app: Arc<Playground>, peer: SocketAddr, req: Request<Incoming>) -> Resp {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let ip = client_ip(&app, peer, &req);

    if path == "/" || path == "/index.html" {
        if method != Method::GET && method != Method::HEAD {
            return error_resp(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        let (html, csp) = render_playground_ui_with_nonce(UI_HTML, &random_hex(16));
        let mut resp = respond(StatusCode::OK, "text/html; charset=utf-8", html);
        resp.headers_mut()
            .insert(CONTENT_SECURITY_POLICY, csp.parse().unwrap());
        return resp;
    }
    if path == "/healthz" {
        let active = app.sessions.lock().await.len();
        return json_resp(
            StatusCode::OK,
            json!({
                "status": "ok",
                "active_sessions": active,
                "cell_dirs": app.cell_dir_count(),
                "sessions_created_total": app.sessions_created.load(Ordering::Relaxed),
                "sessions_reaped_total": app.sessions_reaped.load(Ordering::Relaxed),
                "rate_limited_total": app.rate_limited.load(Ordering::Relaxed),
                "ttl_seconds": app.cfg.ttl.as_secs(),
                "max_sessions": app.cfg.max_sessions,
            }),
        );
    }
    if path == "/metrics" {
        if method != Method::GET && method != Method::HEAD {
            return error_resp(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        return render_prometheus_metrics(&app).await;
    }
    if path == "/favicon.ico" {
        return respond(StatusCode::NO_CONTENT, "image/x-icon", Bytes::new());
    }

    let Some(rest) = path.strip_prefix("/api/") else {
        return error_resp(StatusCode::NOT_FOUND, "not found");
    };

    // Per-IP request rate limit for all API calls.
    {
        let mut rates = app.rates.lock().await;
        let window = rates.requests.entry(ip.clone()).or_default();
        if !allow(window, app.cfg.requests_per_minute, Instant::now()) {
            app.rate_limited.fetch_add(1, Ordering::Relaxed);
            return error_resp(
                StatusCode::TOO_MANY_REQUESTS,
                "request rate limit exceeded; slow down and retry in a minute",
            );
        }
    }

    if rest == "stats" {
        return match method {
            Method::GET => stats_json(&app).await,
            _ => error_resp(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        };
    }
    if rest == "funnel" {
        return match method {
            Method::POST => {
                let body = match read_body(req).await {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                record_funnel_event(&app, &body, None).await
            }
            _ => error_resp(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        };
    }
    if rest == "events/install-copy" {
        return match method {
            Method::POST => {
                let body = match read_body(req).await {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                record_funnel_event(&app, &body, Some("install_command_copied")).await
            }
            _ => error_resp(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        };
    }

    if rest == "sessions" {
        return match method {
            Method::POST => {
                let q_scenario = query_param(req.uri().query(), "scenario");
                let body = match read_body(req).await {
                    Ok(v) => v,
                    Err(r) => return r,
                };
                let b_scenario = serde_json::from_slice::<Value>(&body)
                    .ok()
                    .and_then(|v| v["scenario"].as_str().map(str::to_string));
                let scenario =
                    normalize_scenario_id(b_scenario.as_deref().or(q_scenario.as_deref()));
                create_session(&app, &ip, scenario).await
            }
            _ => error_resp(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        };
    }

    let Some(tail) = rest.strip_prefix("sessions/") else {
        return error_resp(StatusCode::NOT_FOUND, "not found");
    };
    let (id, action) = match tail.split_once('/') {
        Some((id, action)) => (id, action),
        None => (tail, ""),
    };
    if !valid_session_id(id) {
        return error_resp(StatusCode::NOT_FOUND, "session not found");
    }

    // Kubernetes API proxy used by downloaded kubeconfigs (Bearer token = session id).
    if action == "k8s" || action.starts_with("k8s/") {
        let bearer = extract_bearer(&req);
        if !constant_time_eq(&bearer, id) {
            return error_resp(StatusCode::UNAUTHORIZED, "missing or invalid bearer token");
        }
        let sub = action.strip_prefix("k8s").unwrap_or("").to_string();
        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let ct = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_string();
        let accept = req
            .headers()
            .get("accept")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        return proxy_k8s(
            &app,
            id,
            None,
            method,
            format!("{sub}{query}"),
            ct,
            accept,
            req,
        )
        .await;
    }

    // Sub-cell Kubernetes API proxy: /api/sessions/{id}/cells/{cell}/k8s[...]
    if let Some(cell_tail) = action.strip_prefix("cells/")
        && let Some((cell_req, after_cell)) = cell_tail.split_once('/')
        && (after_cell == "k8s" || after_cell.starts_with("k8s/"))
    {
        let bearer = extract_bearer(&req);
        if !constant_time_eq(&bearer, id) {
            return error_resp(StatusCode::UNAUTHORIZED, "missing or invalid bearer token");
        }
        let sub = after_cell.strip_prefix("k8s").unwrap_or("").to_string();
        let query = req
            .uri()
            .query()
            .map(|q| format!("?{q}"))
            .unwrap_or_default();
        let ct = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_string();
        let accept = req
            .headers()
            .get("accept")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        return proxy_k8s(
            &app,
            id,
            Some(cell_req.to_string()),
            method,
            format!("{sub}{query}"),
            ct,
            accept,
            req,
        )
        .await;
    }

    let public_base = request_public_base(&app, &req);
    match (method.as_str(), action) {
        ("GET", "") | ("GET", "state") => session_state(&app, id).await,
        ("POST", "exec") => {
            let body = match read_body(req).await {
                Ok(v) => v,
                Err(r) => return r,
            };
            session_exec(&app, id, &body, public_base).await
        }
        ("GET", "kubeconfig") => {
            let cell_param = query_param(req.uri().query(), "cell");
            session_kubeconfig(&app, id, &public_base, cell_param.as_deref()).await
        }
        ("DELETE", "") => delete_session(&app, id).await,
        _ => error_resp(StatusCode::NOT_FOUND, "not found"),
    }
}

fn session_summary(app: &Playground, s: &Session) -> Value {
    let remaining = s.expires_at.saturating_duration_since(Instant::now());
    json!({
        "session_id": s.id,
        "cell_name": s.cell,
        "created_at": rfc3339(s.created_unix),
        "expires_at": rfc3339(s.expires_unix),
        "ttl_seconds": app.cfg.ttl.as_secs(),
        "remaining_seconds": remaining.as_secs(),
        "clones": s.clones,
        "snapshots": s.snapshots,
        "commands_executed": s.commands,
        "limits": {
            "max_pods": app.cfg.max_pods,
            "max_replicas": app.cfg.max_replicas,
        },
    })
}

fn extract_bearer(req: &Request<Incoming>) -> String {
    req.headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .trim()
        .to_string()
}

fn request_public_base(app: &Playground, req: &Request<Incoming>) -> String {
    if let Some(ref u) = app.cfg.public_url {
        return u.trim_end_matches('/').to_string();
    }
    let host = req
        .headers()
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    let proto = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_else(|| {
            if host.starts_with("localhost") || host.starts_with("127.") {
                "http"
            } else {
                "https"
            }
        });
    format!("{proto}://{host}")
}

fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key && !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

async fn stats_json(app: &Playground) -> Resp {
    let active = app.sessions.lock().await.len();
    let funnel = app.funnel.lock().await.to_json();
    json_resp(
        StatusCode::OK,
        json!({
            "status": "ok",
            "active_sessions": active,
            "ttl_seconds": app.cfg.ttl.as_secs(),
            "max_sessions": app.cfg.max_sessions,
            "sessions_created_total": app.sessions_created.load(Ordering::Relaxed),
            "sessions_reaped_total": app.sessions_reaped.load(Ordering::Relaxed),
            "rate_limited_total": app.rate_limited.load(Ordering::Relaxed),
            "funnel": funnel,
        }),
    )
}

async fn render_prometheus_metrics(app: &Playground) -> Resp {
    let active = app.sessions.lock().await.len();
    let created = app.sessions_created.load(Ordering::Relaxed);
    let reaped = app.sessions_reaped.load(Ordering::Relaxed);
    let limited = app.rate_limited.load(Ordering::Relaxed);
    let funnel = app.funnel.lock().await;
    let mut out = String::new();
    out.push_str("# HELP tachyk_playground_active_sessions Current active playground sessions.\n");
    out.push_str("# TYPE tachyk_playground_active_sessions gauge\n");
    out.push_str(&format!("tachyk_playground_active_sessions {active}\n"));
    out.push_str(
        "# HELP tachyk_playground_sessions_created_total Total playground sessions created.\n",
    );
    out.push_str("# TYPE tachyk_playground_sessions_created_total counter\n");
    out.push_str(&format!(
        "tachyk_playground_sessions_created_total {created}\n"
    ));
    out.push_str("# HELP tachyk_playground_sessions_reaped_total Total expired playground sessions reaped.\n");
    out.push_str("# TYPE tachyk_playground_sessions_reaped_total counter\n");
    out.push_str(&format!(
        "tachyk_playground_sessions_reaped_total {reaped}\n"
    ));
    out.push_str(
        "# HELP tachyk_playground_rate_limited_total Total rate-limited playground requests.\n",
    );
    out.push_str("# TYPE tachyk_playground_rate_limited_total counter\n");
    out.push_str(&format!("tachyk_playground_rate_limited_total {limited}\n"));
    out.push_str("# HELP tachyk_playground_funnel_sessions_started_total Anonymous count of sessions started.\n");
    out.push_str("# TYPE tachyk_playground_funnel_sessions_started_total counter\n");
    out.push_str(&format!(
        "tachyk_playground_funnel_sessions_started_total {}\n",
        funnel.sessions_started
    ));
    out.push_str("# HELP tachyk_playground_funnel_first_command_executed_total Anonymous count of sessions that executed at least one command.\n");
    out.push_str("# TYPE tachyk_playground_funnel_first_command_executed_total counter\n");
    out.push_str(&format!(
        "tachyk_playground_funnel_first_command_executed_total {}\n",
        funnel.first_command_executed
    ));
    out.push_str("# HELP tachyk_playground_funnel_scenarios_completed_total Anonymous count of completed scenarios.\n");
    out.push_str("# TYPE tachyk_playground_funnel_scenarios_completed_total counter\n");
    out.push_str(&format!(
        "tachyk_playground_funnel_scenarios_completed_total {}\n",
        funnel.scenarios_completed
    ));
    out.push_str("# HELP tachyk_playground_funnel_install_command_copied_total Anonymous count of local install command copies.\n");
    out.push_str("# TYPE tachyk_playground_funnel_install_command_copied_total counter\n");
    out.push_str(&format!(
        "tachyk_playground_funnel_install_command_copied_total {}\n",
        funnel.install_command_copied
    ));
    out.push_str("# HELP tachyk_playground_funnel_kubeconfig_exported_total Anonymous count of kubeconfig exports.\n");
    out.push_str("# TYPE tachyk_playground_funnel_kubeconfig_exported_total counter\n");
    out.push_str(&format!(
        "tachyk_playground_funnel_kubeconfig_exported_total {}\n",
        funnel.kubeconfig_exported
    ));
    if !funnel.by_scenario.is_empty() {
        out.push_str("# HELP tachyk_playground_funnel_scenario_events_total Anonymous per-scenario funnel counters.\n");
        out.push_str("# TYPE tachyk_playground_funnel_scenario_events_total counter\n");
        for (sc, counts) in &funnel.by_scenario {
            out.push_str(&format!(
                "tachyk_playground_funnel_scenario_events_total{{scenario=\"{sc}\",event=\"sessions_started\"}} {}\n",
                counts.sessions_started
            ));
            out.push_str(&format!(
                "tachyk_playground_funnel_scenario_events_total{{scenario=\"{sc}\",event=\"first_command_executed\"}} {}\n",
                counts.first_command_executed
            ));
            out.push_str(&format!(
                "tachyk_playground_funnel_scenario_events_total{{scenario=\"{sc}\",event=\"scenarios_completed\"}} {}\n",
                counts.scenarios_completed
            ));
            out.push_str(&format!(
                "tachyk_playground_funnel_scenario_events_total{{scenario=\"{sc}\",event=\"install_command_copied\"}} {}\n",
                counts.install_command_copied
            ));
        }
    }
    respond(
        StatusCode::OK,
        "text/plain; version=0.0.4; charset=utf-8",
        out,
    )
}

async fn record_funnel_event(app: &Playground, body: &[u8], forced_event: Option<&str>) -> Resp {
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return error_resp(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}"));
            }
        }
    };
    let event = forced_event
        .or_else(|| parsed["event"].as_str())
        .unwrap_or("")
        .trim();
    let scenario = normalize_scenario_id(parsed["scenario"].as_str());
    let mut funnel = app.funnel.lock().await;
    match event {
        "scenario_completed" | "scenarios_completed" => {
            funnel.record_scenario_completed(&scenario);
        }
        "install_command_copied" | "install_copy" => {
            funnel.record_install_copied(&scenario);
        }
        other => {
            return error_resp(
                StatusCode::BAD_REQUEST,
                format!("unsupported funnel event '{other}'"),
            );
        }
    }
    json_resp(
        StatusCode::OK,
        json!({
            "recorded": true,
            "event": event,
            "scenario": scenario,
        }),
    )
}

async fn create_session(app: &Playground, ip: &str, scenario: String) -> Resp {
    app.reap_expired().await;
    let started = Instant::now();
    // Serialize session creation so capacity checks and Cell creation stay consistent.
    let mut sessions = app.sessions.lock().await;
    {
        let mut rates = app.rates.lock().await;
        let window = rates.creates.entry(ip.to_string()).or_default();
        if !allow(window, app.cfg.creates_per_minute, Instant::now()) {
            app.rate_limited.fetch_add(1, Ordering::Relaxed);
            return error_resp(
                StatusCode::TOO_MANY_REQUESTS,
                "session creation rate limit exceeded for your IP; retry in a minute",
            );
        }
    }
    if sessions.len() >= app.cfg.max_sessions {
        return error_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "the playground is at capacity; retry in a few minutes",
        );
    }
    if sessions.values().filter(|s| s.ip == ip).count() >= app.cfg.max_sessions_per_ip {
        return error_resp(
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "limit of {} concurrent sessions per IP reached; end a session or wait for expiry",
                app.cfg.max_sessions_per_ip
            ),
        );
    }
    let id = random_hex(16);
    let cell = format!("play-{}", &id[..10]);
    let mut cfg = CellConfig::new(&cell);
    cfg.tls = false;
    cfg.idle_timeout = app.cfg.cell_idle_timeout;
    if let Err(e) = app.manager.create(cfg).await {
        return error_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to start session cell: {e}"),
        );
    }
    let now = now_unix();
    let session = Session {
        id: id.clone(),
        cell,
        clones: Vec::new(),
        snapshots: Vec::new(),
        ip: ip.to_string(),
        scenario: scenario.clone(),
        first_command_recorded: false,
        created_unix: now,
        expires_unix: now + app.cfg.ttl.as_secs(),
        expires_at: Instant::now() + app.cfg.ttl,
        commands: 0,
        k8s_request_times: VecDeque::new(),
    };
    let mut body = session_summary(app, &session);
    sessions.insert(id, session);
    drop(sessions);
    app.sessions_created.fetch_add(1, Ordering::Relaxed);
    app.funnel.lock().await.record_session_started(&scenario);
    body["startup_ms"] = json!(started.elapsed().as_millis() as u64);
    json_resp(StatusCode::CREATED, body)
}

/// Looks up a live session and returns its Cell name.
async fn live_cell(app: &Playground, id: &str) -> Option<String> {
    let sessions = app.sessions.lock().await;
    sessions
        .get(id)
        .filter(|s| s.expires_at > Instant::now())
        .map(|s| s.cell.clone())
}

async fn delete_session(app: &Playground, id: &str) -> Resp {
    let removed = app.sessions.lock().await.remove(id);
    match removed {
        Some(s) => {
            app.destroy_session(&s).await;
            json_resp(StatusCode::OK, json!({ "deleted": true, "session_id": id }))
        }
        None => error_resp(StatusCode::NOT_FOUND, "session not found or expired"),
    }
}

async fn cell_endpoint(app: &Playground, cell: &str) -> Result<String, String> {
    app.manager
        .status(cell)
        .await
        .map(|s| s.endpoint)
        .map_err(|e| e.to_string())
}

async fn k8s_request(
    app: &Playground,
    endpoint: &str,
    method: Method,
    path: &str,
    body: Option<(Value, &'static str)>,
) -> Result<(u16, Value, String), String> {
    let url = format!("{endpoint}{path}");
    let mut rb = app.client.request(method, &url);
    if let Some(tok) = app.manager.admin_token_for_endpoint(endpoint).await {
        rb = rb.header("authorization", format!("Bearer {tok}"));
    }
    if let Some((v, ct)) = body {
        rb = rb.header("content-type", ct).body(v.to_string());
    }
    let resp = rb
        .send()
        .await
        .map_err(|e| format!("cell API request failed: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let value = serde_json::from_str::<Value>(&text).unwrap_or(Value::Null);
    Ok((status, value, text))
}

async fn list_items(app: &Playground, endpoint: &str, path: &str) -> Vec<Value> {
    match k8s_request(app, endpoint, Method::GET, path, None).await {
        Ok((200, v, _)) => v["items"].as_array().cloned().unwrap_or_default(),
        _ => Vec::new(),
    }
}

async fn pod_count(app: &Playground, cell: &str) -> usize {
    let Ok(endpoint) = cell_endpoint(app, cell).await else {
        return 0;
    };
    list_items(app, &endpoint, "/api/v1/pods").await.len()
}

fn str_or<'a>(v: &'a Value, default: &'a str) -> &'a str {
    v.as_str().unwrap_or(default)
}

async fn build_state(app: &Playground, id: &str) -> Option<Value> {
    let (mut summary, cell) = {
        let sessions = app.sessions.lock().await;
        let s = sessions.get(id).filter(|s| s.expires_at > Instant::now())?;
        (session_summary(app, s), s.cell.clone())
    };
    let endpoint = cell_endpoint(app, &cell).await.ok()?;
    let status = app.manager.status(&cell).await.ok();

    let namespaces = list_items(app, &endpoint, "/api/v1/namespaces").await;
    let pods = list_items(app, &endpoint, "/api/v1/pods").await;
    let deployments = list_items(app, &endpoint, "/apis/apps/v1/deployments").await;
    let services = list_items(app, &endpoint, "/api/v1/services").await;
    let events = list_items(app, &endpoint, "/api/v1/events").await;

    let ns_view: Vec<Value> = namespaces
        .iter()
        .map(|n| {
            json!({
                "name": n["metadata"]["name"],
                "status": str_or(&n["status"]["phase"], "Active"),
                "age": age_of(n),
            })
        })
        .collect();
    let pod_view: Vec<Value> = pods
        .iter()
        .map(|p| {
            let statuses = p["status"]["containerStatuses"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let (ready, total) = pod_ready_counts(p);
            let restarts: u64 = statuses
                .iter()
                .filter_map(|c| c["restartCount"].as_u64())
                .sum();
            json!({
                "namespace": str_or(&p["metadata"]["namespace"], "default"),
                "name": p["metadata"]["name"],
                "ready": format!("{ready}/{total}"),
                "status": pod_status(p),
                "restarts": restarts,
                "node": str_or(&p["spec"]["nodeName"], "-"),
                "pod_ip": str_or(&p["status"]["podIP"], "-"),
                "age": age_of(p),
            })
        })
        .collect();
    let dep_view: Vec<Value> = deployments
        .iter()
        .map(|d| {
            json!({
                "namespace": str_or(&d["metadata"]["namespace"], "default"),
                "name": d["metadata"]["name"],
                "ready": format!(
                    "{}/{}",
                    d["status"]["readyReplicas"].as_u64().unwrap_or(0),
                    d["spec"]["replicas"].as_u64().unwrap_or(1)
                ),
                "up_to_date": d["status"]["updatedReplicas"].as_u64().unwrap_or(0),
                "available": d["status"]["availableReplicas"].as_u64().unwrap_or(0),
                "age": age_of(d),
            })
        })
        .collect();
    let svc_view: Vec<Value> = services
        .iter()
        .map(|svc| {
            json!({
                "namespace": str_or(&svc["metadata"]["namespace"], "default"),
                "name": svc["metadata"]["name"],
                "type": str_or(&svc["spec"]["type"], "ClusterIP"),
                "cluster_ip": str_or(&svc["spec"]["clusterIP"], "-"),
                "ports": service_ports(svc),
                "age": age_of(svc),
            })
        })
        .collect();
    let mut ev_view: Vec<Value> = events
        .iter()
        .map(|e| {
            json!({
                "namespace": str_or(&e["metadata"]["namespace"], "default"),
                "type": str_or(&e["type"], "Normal"),
                "reason": str_or(&e["reason"], ""),
                "object": format!(
                    "{}/{}",
                    str_or(&e["involvedObject"]["kind"], ""),
                    str_or(&e["involvedObject"]["name"], "")
                ),
                "message": str_or(&e["message"], ""),
                "age": age_of(e),
            })
        })
        .collect();
    if ev_view.len() > 50 {
        let skip = ev_view.len() - 50;
        ev_view.drain(..skip);
    }

    summary["cell"] = match status {
        Some(st) => json!({
            "name": st.name,
            "state": st.state.to_string(),
            "uptime_secs": st.uptime_secs,
            "pod_count": st.pod_count,
            "wake_count": st.wake_count,
            "sleep_count": st.sleep_count,
            "idle_timeout_ms": st.idle_timeout_ms,
        }),
        None => Value::Null,
    };
    summary["namespaces"] = json!(ns_view);
    summary["pods"] = json!(pod_view);
    summary["deployments"] = json!(dep_view);
    summary["services"] = json!(svc_view);
    summary["events"] = json!(ev_view);
    Some(summary)
}

/// Counts ready containers, falling back to the Pod phase when the Cell API
/// has not populated container statuses yet.
fn pod_ready_counts(p: &Value) -> (usize, usize) {
    let total = p["spec"]["containers"]
        .as_array()
        .map(|c| c.len())
        .unwrap_or(0);
    match p["status"]["containerStatuses"].as_array() {
        Some(statuses) if !statuses.is_empty() => (
            statuses
                .iter()
                .filter(|c| c["ready"].as_bool() == Some(true))
                .count(),
            total,
        ),
        _ if p["status"]["phase"].as_str() == Some("Running")
            && p["metadata"]["deletionTimestamp"].is_null() =>
        {
            (total, total)
        }
        _ => (0, total),
    }
}

fn pod_status(p: &Value) -> String {
    if p["metadata"]["deletionTimestamp"].is_string() {
        return "Terminating".into();
    }
    if let Some(statuses) = p["status"]["containerStatuses"].as_array()
        && let Some(reason) = statuses
            .iter()
            .find_map(|c| c["state"]["waiting"]["reason"].as_str())
    {
        return reason.to_string();
    }
    str_or(&p["status"]["phase"], "Pending").to_string()
}

fn service_ports(svc: &Value) -> String {
    svc["spec"]["ports"]
        .as_array()
        .map(|ps| {
            ps.iter()
                .map(|p| {
                    format!(
                        "{}/{}{}",
                        p["port"].as_u64().unwrap_or(0),
                        p["protocol"].as_str().unwrap_or("TCP"),
                        p["nodePort"]
                            .as_u64()
                            .map(|n| format!(" (nodePort {n})"))
                            .unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default()
}

async fn session_state(app: &Playground, id: &str) -> Resp {
    match build_state(app, id).await {
        Some(v) => json_resp(StatusCode::OK, v),
        None => error_resp(StatusCode::NOT_FOUND, "session not found or expired"),
    }
}

fn format_kubeconfig_yaml(base: &str, id: &str, cell: &str, sub_cell: Option<&str>) -> String {
    let server = match sub_cell {
        Some(sc) => format!("{base}/api/sessions/{id}/cells/{sc}/k8s"),
        None => format!("{base}/api/sessions/{id}/k8s"),
    };
    format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: tachyk-playground-{cell}\n  cluster:\n    server: {server}\ncontexts:\n- name: tachyk-playground-{cell}\n  context:\n    cluster: tachyk-playground-{cell}\n    user: tachyk-playground-{cell}\n    namespace: default\ncurrent-context: tachyk-playground-{cell}\nusers:\n- name: tachyk-playground-{cell}\n  user:\n    token: {id}\n"
    )
}

async fn resolve_session_cell(
    app: &Playground,
    id: &str,
    requested: Option<&str>,
) -> Result<(String, Option<String>), (StatusCode, String)> {
    let sessions = app.sessions.lock().await;
    let Some(sess) = sessions.get(id).filter(|s| s.expires_at > Instant::now()) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "session not found or expired".to_string(),
        ));
    };
    let Some(req_name) = requested.filter(|s| !s.is_empty()) else {
        return Ok((sess.cell.clone(), None));
    };
    if req_name == sess.cell {
        return Ok((sess.cell.clone(), None));
    }
    let candidate = format!("{}-{}", sess.cell, req_name.trim_start_matches("play-"));
    if sess.clones.iter().any(|c| c == req_name) {
        Ok((req_name.to_string(), Some(req_name.to_string())))
    } else if sess.clones.contains(&candidate) {
        Ok((candidate.clone(), Some(candidate)))
    } else {
        Err((
            StatusCode::FORBIDDEN,
            format!("cell '{req_name}' does not belong to this session"),
        ))
    }
}

async fn session_kubeconfig(
    app: &Playground,
    id: &str,
    public_base: &str,
    requested_cell: Option<&str>,
) -> Resp {
    let (cell, sub_cell) = match resolve_session_cell(app, id, requested_cell).await {
        Ok(v) => v,
        Err((StatusCode::UNAUTHORIZED, msg)) => return error_resp(StatusCode::NOT_FOUND, msg),
        Err((code, msg)) => return error_resp(code, msg),
    };
    app.funnel.lock().await.record_kubeconfig_exported();
    let kubeconfig = format_kubeconfig_yaml(public_base, id, &cell, sub_cell.as_deref());
    let mut resp = respond(
        StatusCode::OK,
        "application/yaml; charset=utf-8",
        kubeconfig,
    );
    if let Ok(v) = format!("attachment; filename=\"{cell}.kubeconfig\"").parse() {
        resp.headers_mut().insert(CONTENT_DISPOSITION, v);
    }
    resp
}

#[allow(clippy::too_many_arguments)]
async fn proxy_k8s(
    app: &Playground,
    id: &str,
    requested_cell: Option<String>,
    method: Method,
    path_and_query: String,
    content_type: String,
    accept: Option<String>,
    req: Request<Incoming>,
) -> Resp {
    let (cell, _) = match resolve_session_cell(app, id, requested_cell.as_deref()).await {
        Ok(v) => v,
        Err((code, msg)) => return error_resp(code, msg),
    };
    let path_only = path_and_query.split('?').next().unwrap_or("");
    let allowed = path_only.is_empty()
        || path_only == "/"
        || path_only == "/api"
        || path_only.starts_with("/api/")
        || path_only == "/apis"
        || path_only.starts_with("/apis/")
        || path_only == "/version"
        || path_only == "/metrics"
        || path_only == "/openapi"
        || path_only.starts_with("/openapi/")
        || path_only.starts_with("/healthz")
        || path_only.starts_with("/livez")
        || path_only.starts_with("/readyz");
    if !allowed || path_only.contains("..") {
        return error_resp(StatusCode::FORBIDDEN, "path not allowed");
    }
    if !check_session_k8s_rate_limit(app, id).await {
        app.rate_limited.fetch_add(1, Ordering::Relaxed);
        return error_resp(
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "session Kubernetes API rate limit exceeded (max {} requests/minute)",
                app.cfg.max_k8s_requests_per_minute
            ),
        );
    }
    let creates_pod = method == Method::POST && path_only.trim_end_matches('/').ends_with("/pods");
    if creates_pod && pod_count(app, &cell).await >= app.cfg.max_pods {
        return error_resp(
            StatusCode::FORBIDDEN,
            format!("session quota exceeded (max {} pods)", app.cfg.max_pods),
        );
    }
    if method == Method::POST
        && session_object_count(app, &cell).await >= app.cfg.max_objects_per_session
    {
        return error_resp(
            StatusCode::FORBIDDEN,
            format!(
                "session object quota exceeded (max {} objects)",
                app.cfg.max_objects_per_session
            ),
        );
    }
    let body = match read_body(req).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if matches!(method, Method::POST | Method::PUT | Method::PATCH)
        && let Err(msg) = validate_proxy_body_quotas(&body, app.cfg.max_replicas)
    {
        return error_resp(StatusCode::FORBIDDEN, msg);
    }
    let Ok(endpoint) = cell_endpoint(app, &cell).await else {
        return error_resp(StatusCode::BAD_GATEWAY, "session cell unavailable");
    };
    let target = if path_and_query.is_empty() {
        "/".to_string()
    } else {
        path_and_query
    };
    let mut rb = app.client.request(method, format!("{endpoint}{target}"));
    if let Some(tok) = app.manager.admin_token(&cell) {
        rb = rb.header("authorization", format!("Bearer {tok}"));
    }
    if let Some(acc) = accept {
        rb = rb.header("accept", acc);
    }
    if !body.is_empty() {
        rb = rb.header("content-type", content_type).body(body.to_vec());
    }
    match rb.send().await {
        Ok(r) => {
            let status =
                StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let rct = r
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_string();
            let bytes = r.bytes().await.unwrap_or_default();
            respond(status, &rct, bytes)
        }
        Err(e) => error_resp(
            StatusCode::BAD_GATEWAY,
            format!("cell API request failed: {e}"),
        ),
    }
}

// ---------------------------------------------------------------------------
// Command parsing and execution
// ---------------------------------------------------------------------------

/// Splits a command line into tokens, honoring single and double quotes.
/// Rejects shell metacharacters outside quotes.
fn tokenize(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_token = true;
                for q in chars.by_ref() {
                    if q == '\'' {
                        break;
                    }
                    cur.push(q);
                }
            }
            '"' => {
                in_token = true;
                for q in chars.by_ref() {
                    if q == '"' {
                        break;
                    }
                    cur.push(q);
                }
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            ';' | '|' | '&' | '`' | '$' | '>' | '<' | '\\' | '(' | ')' => {
                return Err(format!(
                    "unsupported character '{c}': shell operators, pipes, and redirection are not available in the playground"
                ));
            }
            c => {
                in_token = true;
                cur.push(c);
            }
        }
    }
    if in_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

#[derive(Debug, Default)]
struct Flags {
    namespace: Option<String>,
    all_namespaces: bool,
    output: Option<String>,
    selector: Option<String>,
    replicas: Option<u64>,
    positional: Vec<String>,
}

fn parse_flags(args: &[String]) -> Result<Flags, String> {
    let mut f = Flags::default();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let (key, inline) = match a.split_once('=') {
            Some((k, v)) if k.starts_with('-') => (k.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        let next = |i: &mut usize, name: &str| -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("flag {name} requires a value"))
        };
        match key.as_str() {
            "-n" | "--namespace" => f.namespace = Some(next(&mut i, &key)?),
            "-A" | "--all-namespaces" => f.all_namespaces = true,
            "-o" | "--output" => f.output = Some(next(&mut i, &key)?),
            "-l" | "--selector" => f.selector = Some(next(&mut i, &key)?),
            "--replicas" => {
                let v = next(&mut i, &key)?;
                f.replicas = Some(
                    v.parse::<u64>()
                        .map_err(|_| format!("invalid replica count '{v}'"))?,
                );
            }
            "-f" | "--filename" => {
                let _ = next(&mut i, &key)?;
            }
            "--ignore-not-found" | "--show-labels" => {}
            k if k.starts_with('-') && k.len() > 1 => {
                return Err(format!("unsupported flag '{k}' in the playground"));
            }
            _ => f.positional.push(a.clone()),
        }
        i += 1;
    }
    Ok(f)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Resource {
    Pods,
    Deployments,
    Services,
    Namespaces,
    Events,
    ConfigMaps,
    Secrets,
    ReplicaSets,
    Nodes,
    Quotas,
    Roles,
    RoleBindings,
    CustomResourceDefinitions,
}

impl Resource {
    fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "pod" | "pods" | "po" => Self::Pods,
            "deployment" | "deployments" | "deploy" => Self::Deployments,
            "service" | "services" | "svc" => Self::Services,
            "namespace" | "namespaces" | "ns" => Self::Namespaces,
            "event" | "events" | "ev" => Self::Events,
            "configmap" | "configmaps" | "cm" => Self::ConfigMaps,
            "secret" | "secrets" => Self::Secrets,
            "replicaset" | "replicasets" | "rs" => Self::ReplicaSets,
            "node" | "nodes" | "no" => Self::Nodes,
            "resourcequota" | "resourcequotas" | "quota" => Self::Quotas,
            "role" | "roles" => Self::Roles,
            "rolebinding" | "rolebindings" => Self::RoleBindings,
            "crd" | "crds" | "customresourcedefinition" | "customresourcedefinitions" => {
                Self::CustomResourceDefinitions
            }
            _ => return None,
        })
    }

    fn plural(self) -> &'static str {
        match self {
            Self::Pods => "pods",
            Self::Deployments => "deployments",
            Self::Services => "services",
            Self::Namespaces => "namespaces",
            Self::Events => "events",
            Self::ConfigMaps => "configmaps",
            Self::Secrets => "secrets",
            Self::ReplicaSets => "replicasets",
            Self::Nodes => "nodes",
            Self::Quotas => "resourcequotas",
            Self::Roles => "roles",
            Self::RoleBindings => "rolebindings",
            Self::CustomResourceDefinitions => "customresourcedefinitions",
        }
    }

    fn namespaced(self) -> bool {
        !matches!(
            self,
            Self::Namespaces | Self::Nodes | Self::CustomResourceDefinitions
        )
    }

    fn collection_path(self, ns: Option<&str>) -> String {
        let prefix = match self {
            Self::Deployments | Self::ReplicaSets => "/apis/apps/v1",
            Self::Roles | Self::RoleBindings => "/apis/rbac.authorization.k8s.io/v1",
            Self::CustomResourceDefinitions => "/apis/apiextensions.k8s.io/v1",
            _ => "/api/v1",
        };
        match (self.namespaced(), ns) {
            (true, Some(ns)) => format!("{prefix}/namespaces/{ns}/{}", self.plural()),
            _ => format!("{prefix}/{}", self.plural()),
        }
    }

    fn kind(self) -> &'static str {
        match self {
            Self::Pods => "Pod",
            Self::Deployments => "Deployment",
            Self::Services => "Service",
            Self::Namespaces => "Namespace",
            Self::Events => "Event",
            Self::ConfigMaps => "ConfigMap",
            Self::Secrets => "Secret",
            Self::ReplicaSets => "ReplicaSet",
            Self::Nodes => "Node",
            Self::Quotas => "ResourceQuota",
            Self::Roles => "Role",
            Self::RoleBindings => "RoleBinding",
            Self::CustomResourceDefinitions => "CustomResourceDefinition",
        }
    }
}

fn split_resource_name(token: &str) -> (String, Option<String>) {
    match token.split_once('/') {
        Some((r, n)) => (r.to_string(), Some(n.to_string())),
        None => (token.to_string(), None),
    }
}

fn valid_k8s_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

struct ExecOutcome {
    ok: bool,
    output: String,
}

impl ExecOutcome {
    fn ok(output: impl Into<String>) -> Self {
        Self {
            ok: true,
            output: output.into(),
        }
    }
    fn err(output: impl Into<String>) -> Self {
        Self {
            ok: false,
            output: output.into(),
        }
    }
}

fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(c.len());
            }
        }
    }
    let fmt_row = |cols: &[String]| -> String {
        cols.iter()
            .enumerate()
            .map(|(i, c)| {
                if i + 1 == cols.len() {
                    c.clone()
                } else {
                    format!("{c:<w$}", w = widths[i])
                }
            })
            .collect::<Vec<_>>()
            .join("   ")
            .trim_end()
            .to_string()
    };
    let mut out = fmt_row(&headers.iter().map(|h| h.to_string()).collect::<Vec<_>>());
    for r in rows {
        out.push('\n');
        out.push_str(&fmt_row(r));
    }
    out
}

fn s(v: &Value) -> String {
    match v {
        Value::String(x) => x.clone(),
        Value::Null => "-".into(),
        other => other.to_string(),
    }
}

fn render_list(resource: Resource, items: &[Value], all_ns: bool, output: Option<&str>) -> String {
    match output {
        Some("json") => {
            return serde_json::to_string_pretty(&json!({
                "apiVersion": "v1",
                "kind": format!("{}List", resource.kind()),
                "items": items,
            }))
            .unwrap_or_default();
        }
        Some("yaml") => {
            let v = json!({
                "apiVersion": "v1",
                "kind": format!("{}List", resource.kind()),
                "items": items,
            });
            return serde_saphyr::to_string(&v).unwrap_or_default();
        }
        Some("name") => {
            return items
                .iter()
                .map(|i| {
                    format!(
                        "{}/{}",
                        resource.kind().to_ascii_lowercase(),
                        i["metadata"]["name"].as_str().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
        }
        _ => {}
    }
    if items.is_empty() {
        return "No resources found".to_string();
    }
    let wide = output == Some("wide");
    let ns_col = all_ns && resource.namespaced();
    let mut headers: Vec<&str> = Vec::new();
    if ns_col {
        headers.push("NAMESPACE");
    }
    let mut rows: Vec<Vec<String>> = Vec::new();
    match resource {
        Resource::Pods => {
            headers.extend(["NAME", "READY", "STATUS", "RESTARTS", "AGE"]);
            if wide {
                headers.extend(["IP", "NODE"]);
            }
            for p in items {
                let statuses = p["status"]["containerStatuses"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                let (ready, total) = pod_ready_counts(p);
                let restarts: u64 = statuses
                    .iter()
                    .filter_map(|c| c["restartCount"].as_u64())
                    .sum();
                let mut row = Vec::new();
                if ns_col {
                    row.push(s(&p["metadata"]["namespace"]));
                }
                row.extend([
                    s(&p["metadata"]["name"]),
                    format!("{ready}/{total}"),
                    pod_status(p),
                    restarts.to_string(),
                    age_of(p),
                ]);
                if wide {
                    row.push(s(&p["status"]["podIP"]));
                    row.push(s(&p["spec"]["nodeName"]));
                }
                rows.push(row);
            }
        }
        Resource::Deployments => {
            headers.extend(["NAME", "READY", "UP-TO-DATE", "AVAILABLE", "AGE"]);
            for d in items {
                let mut row = Vec::new();
                if ns_col {
                    row.push(s(&d["metadata"]["namespace"]));
                }
                row.extend([
                    s(&d["metadata"]["name"]),
                    format!(
                        "{}/{}",
                        d["status"]["readyReplicas"].as_u64().unwrap_or(0),
                        d["spec"]["replicas"].as_u64().unwrap_or(1)
                    ),
                    d["status"]["updatedReplicas"]
                        .as_u64()
                        .unwrap_or(0)
                        .to_string(),
                    d["status"]["availableReplicas"]
                        .as_u64()
                        .unwrap_or(0)
                        .to_string(),
                    age_of(d),
                ]);
                rows.push(row);
            }
        }
        Resource::ReplicaSets => {
            headers.extend(["NAME", "DESIRED", "CURRENT", "READY", "AGE"]);
            for d in items {
                let mut row = Vec::new();
                if ns_col {
                    row.push(s(&d["metadata"]["namespace"]));
                }
                row.extend([
                    s(&d["metadata"]["name"]),
                    d["spec"]["replicas"].as_u64().unwrap_or(0).to_string(),
                    d["status"]["replicas"].as_u64().unwrap_or(0).to_string(),
                    d["status"]["readyReplicas"]
                        .as_u64()
                        .unwrap_or(0)
                        .to_string(),
                    age_of(d),
                ]);
                rows.push(row);
            }
        }
        Resource::Services => {
            headers.extend([
                "NAME",
                "TYPE",
                "CLUSTER-IP",
                "EXTERNAL-IP",
                "PORT(S)",
                "AGE",
            ]);
            for svc in items {
                let mut row = Vec::new();
                if ns_col {
                    row.push(s(&svc["metadata"]["namespace"]));
                }
                row.extend([
                    s(&svc["metadata"]["name"]),
                    s(&svc["spec"]["type"]),
                    s(&svc["spec"]["clusterIP"]),
                    "<none>".into(),
                    service_ports(svc),
                    age_of(svc),
                ]);
                rows.push(row);
            }
        }
        Resource::Namespaces => {
            headers.extend(["NAME", "STATUS", "AGE"]);
            for n in items {
                rows.push(vec![
                    s(&n["metadata"]["name"]),
                    str_or(&n["status"]["phase"], "Active").to_string(),
                    age_of(n),
                ]);
            }
        }
        Resource::Events => {
            headers.extend(["LAST SEEN", "TYPE", "REASON", "OBJECT", "MESSAGE"]);
            for e in items {
                let mut row = Vec::new();
                if ns_col {
                    row.push(s(&e["metadata"]["namespace"]));
                }
                row.extend([
                    age_of(e),
                    s(&e["type"]),
                    s(&e["reason"]),
                    format!(
                        "{}/{}",
                        str_or(&e["involvedObject"]["kind"], "").to_ascii_lowercase(),
                        str_or(&e["involvedObject"]["name"], "")
                    ),
                    s(&e["message"]),
                ]);
                rows.push(row);
            }
        }
        Resource::ConfigMaps | Resource::Secrets => {
            headers.extend(["NAME", "DATA", "AGE"]);
            for c in items {
                let data = c["data"].as_object().map(|o| o.len()).unwrap_or(0);
                let mut row = Vec::new();
                if ns_col {
                    row.push(s(&c["metadata"]["namespace"]));
                }
                row.extend([s(&c["metadata"]["name"]), data.to_string(), age_of(c)]);
                rows.push(row);
            }
        }
        Resource::Nodes => {
            headers.extend(["NAME", "STATUS", "AGE", "VERSION"]);
            for n in items {
                let ready = n["status"]["conditions"]
                    .as_array()
                    .and_then(|cs| {
                        cs.iter()
                            .find(|c| c["type"] == "Ready")
                            .and_then(|c| c["status"].as_str())
                            .map(|st| if st == "True" { "Ready" } else { "NotReady" })
                    })
                    .unwrap_or("Unknown");
                rows.push(vec![
                    s(&n["metadata"]["name"]),
                    ready.to_string(),
                    age_of(n),
                    s(&n["status"]["nodeInfo"]["kubeletVersion"]),
                ]);
            }
        }
        Resource::Quotas => {
            headers.extend(["NAME", "AGE", "REQUEST"]);
            for q in items {
                let hard = q["spec"]["hard"]
                    .as_object()
                    .map(|m| {
                        m.iter()
                            .map(|(k, v)| {
                                let used = q["status"]["used"][k]
                                    .as_str()
                                    .or_else(|| q["status"]["used"][k].as_u64().map(|_| ""))
                                    .unwrap_or("0");
                                let used_s = if used.is_empty() {
                                    s(&q["status"]["used"][k])
                                } else {
                                    used.to_string()
                                };
                                format!("{k}: {used_s}/{}", s(v))
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                let mut row = Vec::new();
                if ns_col {
                    row.push(s(&q["metadata"]["namespace"]));
                }
                row.extend([s(&q["metadata"]["name"]), age_of(q), hard]);
                rows.push(row);
            }
        }
        Resource::Roles => {
            headers.extend(["NAME", "RULES", "AGE"]);
            for r in items {
                let rules = r["rules"].as_array().map(|a| a.len()).unwrap_or(0);
                let mut row = Vec::new();
                if ns_col {
                    row.push(s(&r["metadata"]["namespace"]));
                }
                row.extend([s(&r["metadata"]["name"]), rules.to_string(), age_of(r)]);
                rows.push(row);
            }
        }
        Resource::RoleBindings => {
            headers.extend(["NAME", "ROLE", "SUBJECTS", "AGE"]);
            for rb in items {
                let role = format!(
                    "{}/{}",
                    str_or(&rb["roleRef"]["kind"], "Role"),
                    str_or(&rb["roleRef"]["name"], "")
                );
                let subjects = rb["subjects"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .map(|sub| {
                                format!(
                                    "{}/{}",
                                    str_or(&sub["kind"], "User"),
                                    str_or(&sub["name"], "")
                                )
                            })
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                let mut row = Vec::new();
                if ns_col {
                    row.push(s(&rb["metadata"]["namespace"]));
                }
                row.extend([s(&rb["metadata"]["name"]), role, subjects, age_of(rb)]);
                rows.push(row);
            }
        }
        Resource::CustomResourceDefinitions => {
            headers.extend(["NAME", "GROUP", "VERSIONS", "SCOPE", "AGE"]);
            for crd in items {
                let versions = crd["spec"]["versions"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v["name"].as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                rows.push(vec![
                    s(&crd["metadata"]["name"]),
                    s(&crd["spec"]["group"]),
                    versions,
                    s(&crd["spec"]["scope"]),
                    age_of(crd),
                ]);
            }
        }
    }
    render_table(&headers, &rows)
}

fn api_error(status: u16, value: &Value, text: &str) -> String {
    if let Some(msg) = value["message"].as_str() {
        format!("Error from server ({status}): {msg}")
    } else {
        format!("Error from server ({status}): {}", text.trim())
    }
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'=' | b',') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

struct ExecCtx<'a> {
    app: &'a Playground,
    session_id: String,
    cell: String,
    endpoint: String,
    public_base: String,
    manifest: Option<String>,
}

async fn session_exec(app: &Playground, id: &str, body: &[u8], public_base: String) -> Resp {
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return error_resp(StatusCode::BAD_REQUEST, format!("invalid JSON body: {e}"));
            }
        }
    };
    let command = parsed["command"].as_str().unwrap_or("").trim().to_string();
    let manifest = parsed["manifest"].as_str().map(str::to_string);
    let req_scenario = parsed["scenario"]
        .as_str()
        .map(|s| normalize_scenario_id(Some(s)));
    if command.is_empty() && manifest.is_none() {
        return error_resp(StatusCode::BAD_REQUEST, "missing 'command'");
    }
    if command.len() > 64 * 1024 {
        return error_resp(StatusCode::BAD_REQUEST, "command too long");
    }
    let Some(cell) = live_cell(app, id).await else {
        return error_resp(StatusCode::NOT_FOUND, "session not found or expired");
    };
    let Ok(endpoint) = cell_endpoint(app, &cell).await else {
        return error_resp(StatusCode::BAD_GATEWAY, "session cell unavailable");
    };
    let ctx = ExecCtx {
        app,
        session_id: id.to_string(),
        cell,
        endpoint,
        public_base,
        manifest,
    };
    let started = Instant::now();
    let outcome = execute(&ctx, &command).await;
    let first_cmd_scenario = {
        let mut sessions = app.sessions.lock().await;
        if let Some(s) = sessions.get_mut(id) {
            if let Some(sc) = req_scenario {
                s.scenario = sc;
            }
            s.commands += 1;
            if !s.first_command_recorded {
                s.first_command_recorded = true;
                Some(s.scenario.clone())
            } else {
                None
            }
        } else {
            None
        }
    };
    if let Some(sc) = first_cmd_scenario {
        app.funnel.lock().await.record_first_command(&sc);
    }
    let mut output = outcome.output;
    if output.len() > MAX_OUTPUT_BYTES {
        let mut cut = MAX_OUTPUT_BYTES;
        while !output.is_char_boundary(cut) {
            cut -= 1;
        }
        output.truncate(cut);
        output.push_str("\n... output truncated ...");
    }
    let state = build_state(app, id).await.unwrap_or(Value::Null);
    json_resp(
        StatusCode::OK,
        json!({
            "ok": outcome.ok,
            "exit_code": if outcome.ok { 0 } else { 1 },
            "command": command,
            "output": output,
            "duration_ms": started.elapsed().as_millis() as u64,
            "state": state,
        }),
    )
}

const HELP: &str = "Supported commands (executed against your session's isolated tachyk Cell API):\n\
  kubectl [--cell NAME] get <pods|deployments|services|namespaces|events|configmaps|secrets|replicasets|nodes|resourcequotas|roles|rolebindings|crds|<custom-resource>|all> [name] [-n NS|-A] [-o wide|json|yaml|name] [-l SELECTOR]\n\
  kubectl [--cell NAME] apply -f -            (paste YAML on the following lines, or use YAML Editor)\n\
  kubectl [--cell NAME] describe <resource> <name> [-n NS]\n\
  kubectl [--cell NAME] delete <resource> <name> [-n NS]\n\
  kubectl [--cell NAME] scale deployment/<name> --replicas=N [-n NS]\n\
  kubectl [--cell NAME] label <resource> <name> <key=value>... [-n NS]\n\
  kubectl [--cell NAME] logs <pod> [-n NS]\n\
  kubectl [--cell NAME] create namespace <name>\n\
  kubectl [--cell NAME] version | cluster-info | api-resources\n\
  tachyk cell create <name> | rm <name> | status [name] | ls | kubeconfig [name] | snapshot [id] | snapshots | clone [name] [--from-snapshot=ID] | restore <id> | sleep | wake\n\
  tachyk bench [count]                        (live API latency benchmark against your session Cell)\n\
  tachyk verify <sre-breakfix|ai-agent-sandbox> (verify live cluster state for interactive scenarios)\n\
  help | clear";

async fn execute(ctx: &ExecCtx<'_>, command: &str) -> ExecOutcome {
    // Multi-line input: the first line is the command, the remaining lines are a manifest.
    let (first_line, rest) = match command.split_once('\n') {
        Some((a, b)) => (a.trim(), Some(b)),
        None => (command.trim(), None),
    };
    let tokens = match tokenize(first_line) {
        Ok(t) => t,
        Err(e) => return ExecOutcome::err(e),
    };
    if tokens.is_empty() {
        if let Some(m) = &ctx.manifest {
            return apply_manifest(ctx, m).await;
        }
        return ExecOutcome::ok("");
    }
    let inline_manifest = rest
        .map(|r| {
            r.lines()
                .skip_while(|l| l.trim() == "---" || l.trim().is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .filter(|r| !r.trim().is_empty());

    match tokens[0].as_str() {
        "help" | "?" => ExecOutcome::ok(HELP),
        "clear" => ExecOutcome::ok(""),
        "kubectl" | "k" => kubectl(ctx, &tokens[1..], inline_manifest).await,
        "tachyk" => tachyk_cmd(ctx, &tokens[1..]).await,
        other => ExecOutcome::err(format!(
            "{other}: command not available in the playground. Type 'help' for supported commands."
        )),
    }
}

async fn kubectl(
    ctx: &ExecCtx<'_>,
    args: &[String],
    inline_manifest: Option<String>,
) -> ExecOutcome {
    // Allow --cell <name> or --cell=<name> anywhere in the kubectl command.
    let mut target_cell: Option<String> = None;
    let mut filtered: Vec<String> = Vec::with_capacity(args.len());
    let mut idx = 0;
    while idx < args.len() {
        let tok = &args[idx];
        if let Some(val) = tok.strip_prefix("--cell=") {
            target_cell = Some(val.to_string());
        } else if tok == "--cell" {
            idx += 1;
            let Some(val) = args.get(idx) else {
                return ExecOutcome::err("flag --cell requires a value");
            };
            target_cell = Some(val.clone());
        } else {
            filtered.push(tok.clone());
        }
        idx += 1;
    }

    let owned_ctx = if let Some(ref cell_req) = target_cell {
        let resolved = match session_clone_name(ctx, cell_req).await {
            Ok(name) => name,
            Err(e) => return ExecOutcome::err(e),
        };
        let ep = match cell_endpoint(ctx.app, &resolved).await {
            Ok(ep) => ep,
            Err(e) => return ExecOutcome::err(e),
        };
        Some(ExecCtx {
            app: ctx.app,
            session_id: ctx.session_id.clone(),
            cell: resolved,
            endpoint: ep,
            public_base: ctx.public_base.clone(),
            manifest: ctx.manifest.clone(),
        })
    } else {
        None
    };
    let active_ctx = owned_ctx.as_ref().unwrap_or(ctx);

    let Some(verb) = filtered.first().map(String::as_str) else {
        return ExecOutcome::err("kubectl: missing command. Type 'help' for supported commands.");
    };
    let flags = match parse_flags(&filtered[1..]) {
        Ok(f) => f,
        Err(e) => return ExecOutcome::err(e),
    };
    match verb {
        "get" => kubectl_get(active_ctx, &flags).await,
        "apply" => {
            let manifest = active_ctx
                .manifest
                .clone()
                .or(inline_manifest)
                .filter(|m| !m.trim().is_empty());
            match manifest {
                Some(m) => apply_manifest(active_ctx, &m).await,
                None => ExecOutcome::err(
                    "kubectl apply: no manifest provided. Use a preset button or paste YAML on the lines after 'kubectl apply -f -'.",
                ),
            }
        }
        "describe" => kubectl_describe(active_ctx, &flags).await,
        "delete" => kubectl_delete(active_ctx, &flags).await,
        "scale" => kubectl_scale(active_ctx, &flags).await,
        "label" => kubectl_label(active_ctx, &flags).await,
        "logs" | "log" => kubectl_logs(active_ctx, &flags).await,
        "create" => kubectl_create(active_ctx, &flags).await,
        "version" => {
            match k8s_request(
                active_ctx.app,
                &active_ctx.endpoint,
                Method::GET,
                "/version",
                None,
            )
            .await
            {
                Ok((200, v, _)) => ExecOutcome::ok(format!(
                    "Server Version: {}",
                    v["gitVersion"].as_str().unwrap_or("unknown")
                )),
                Ok((code, v, t)) => ExecOutcome::err(api_error(code, &v, &t)),
                Err(e) => ExecOutcome::err(e),
            }
        }
        "cluster-info" => ExecOutcome::ok(format!(
            "Kubernetes control plane is running as tachyk Cell {}\nThe Cell API server is an isolated loopback endpoint reachable only through this session.",
            active_ctx.cell
        )),
        "api-resources" => ExecOutcome::ok(
            "NAME             SHORTNAMES   APIVERSION                     NAMESPACED   KIND\npods             po           v1                             true         Pod\nservices         svc          v1                             true         Service\nnamespaces       ns           v1                             false        Namespace\nevents           ev           v1                             true         Event\nconfigmaps       cm           v1                             true         ConfigMap\nsecrets                       v1                             true         Secret\nresourcequotas   quota        v1                             true         ResourceQuota\nnodes            no           v1                             false        Node\ndeployments      deploy       apps/v1                        true         Deployment\nreplicasets      rs           apps/v1                        true         ReplicaSet\nroles                         rbac.authorization.k8s.io/v1   true         Role\nrolebindings                  rbac.authorization.k8s.io/v1   true         RoleBinding",
        ),
        other => ExecOutcome::err(format!(
            "kubectl {other}: not available in the playground. Type 'help' for supported commands."
        )),
    }
}

fn ns_of(flags: &Flags) -> String {
    flags
        .namespace
        .clone()
        .unwrap_or_else(|| "default".to_string())
}

fn res_tok_has_comma(s: &str) -> bool {
    s.contains(',') && !s.contains('/')
}

async fn kubectl_get(ctx: &ExecCtx<'_>, flags: &Flags) -> ExecOutcome {
    let Some(first) = flags.positional.first() else {
        return ExecOutcome::err("kubectl get: missing resource type");
    };
    if res_tok_has_comma(first) {
        let mut out = Vec::new();
        let mut ok = true;
        for part in first.split(',').filter(|p| !p.is_empty()) {
            let mut sub = Flags {
                namespace: flags.namespace.clone(),
                all_namespaces: flags.all_namespaces,
                output: flags.output.clone(),
                selector: flags.selector.clone(),
                replicas: None,
                positional: vec![part.to_string()],
            };
            sub.positional
                .extend(flags.positional.iter().skip(1).cloned());
            let r = Box::pin(kubectl_get(ctx, &sub)).await;
            ok &= r.ok;
            out.push(r.output);
        }
        let text = out.join("\n\n");
        return if ok {
            ExecOutcome::ok(text)
        } else {
            ExecOutcome::err(text)
        };
    }
    let (res_tok, mut name) = split_resource_name(first);
    if name.is_none() {
        name = flags.positional.get(1).cloned();
    }
    if let Some(n) = &name
        && !valid_k8s_name(n)
    {
        return ExecOutcome::err(format!("invalid resource name '{n}'"));
    }
    if let Some(ns) = &flags.namespace
        && !valid_k8s_name(ns)
    {
        return ExecOutcome::err(format!("invalid namespace '{ns}'"));
    }
    if res_tok.eq_ignore_ascii_case("all") {
        let mut out = Vec::new();
        for r in [
            Resource::Pods,
            Resource::Services,
            Resource::Deployments,
            Resource::ReplicaSets,
        ] {
            let path = if flags.all_namespaces {
                r.collection_path(None)
            } else {
                r.collection_path(Some(&ns_of(flags)))
            };
            match k8s_request(ctx.app, &ctx.endpoint, Method::GET, &path, None).await {
                Ok((200, v, _)) => {
                    let items = v["items"].as_array().cloned().unwrap_or_default();
                    let items: Vec<Value> = if r == Resource::Services {
                        items
                            .into_iter()
                            .filter(|s| s["metadata"]["name"] != "kubernetes")
                            .collect()
                    } else {
                        items
                    };
                    if !items.is_empty() {
                        out.push(render_list(
                            r,
                            &items,
                            flags.all_namespaces,
                            flags.output.as_deref(),
                        ));
                    }
                }
                Ok((code, v, t)) => return ExecOutcome::err(api_error(code, &v, &t)),
                Err(e) => return ExecOutcome::err(e),
            }
        }
        return ExecOutcome::ok(if out.is_empty() {
            "No resources found".to_string()
        } else {
            out.join("\n\n")
        });
    }
    let Some(resource) = Resource::parse(&res_tok) else {
        if let Some(crd) = find_crd_by_token(ctx.app, &ctx.endpoint, &res_tok).await {
            return kubectl_get_custom(ctx, &crd, flags, name).await;
        }
        return ExecOutcome::err(format!(
            "error: the server doesn't have a resource type \"{res_tok}\" in the playground"
        ));
    };
    let all_ns = flags.all_namespaces || !resource.namespaced();
    let base = if all_ns {
        resource.collection_path(None)
    } else {
        resource.collection_path(Some(&ns_of(flags)))
    };
    if let Some(n) = name {
        let path = if resource.namespaced() {
            format!("{}/{n}", resource.collection_path(Some(&ns_of(flags))))
        } else {
            format!("{base}/{n}")
        };
        return match k8s_request(ctx.app, &ctx.endpoint, Method::GET, &path, None).await {
            Ok((200, v, _)) => match flags.output.as_deref() {
                Some("yaml") => ExecOutcome::ok(serde_saphyr::to_string(&v).unwrap_or_default()),
                Some("json") => {
                    ExecOutcome::ok(serde_json::to_string_pretty(&v).unwrap_or_default())
                }
                out => ExecOutcome::ok(render_list(resource, &[v], false, out)),
            },
            Ok((code, v, t)) => ExecOutcome::err(api_error(code, &v, &t)),
            Err(e) => ExecOutcome::err(e),
        };
    }
    let path = format!(
        "{base}{}",
        match &flags.selector {
            Some(sel) => format!("?labelSelector={}", urlencode(sel)),
            None => String::new(),
        }
    );
    match k8s_request(ctx.app, &ctx.endpoint, Method::GET, &path, None).await {
        Ok((200, v, _)) => {
            let items = v["items"].as_array().cloned().unwrap_or_default();
            if items.is_empty() && !all_ns && resource.namespaced() {
                return ExecOutcome::ok(format!(
                    "No resources found in {} namespace.",
                    ns_of(flags)
                ));
            }
            ExecOutcome::ok(render_list(
                resource,
                &items,
                all_ns,
                flags.output.as_deref(),
            ))
        }
        Ok((code, v, t)) => ExecOutcome::err(api_error(code, &v, &t)),
        Err(e) => ExecOutcome::err(e),
    }
}

fn object_path(kind: &str, obj: &Value) -> Result<(String, String), String> {
    let name = obj["metadata"]["name"]
        .as_str()
        .ok_or_else(|| format!("{kind}: metadata.name is required"))?
        .to_string();
    if !valid_k8s_name(&name) {
        return Err(format!("{kind}: invalid metadata.name '{name}'"));
    }
    let ns = obj["metadata"]["namespace"].as_str().unwrap_or("default");
    if !valid_k8s_name(ns) {
        return Err(format!("{kind}: invalid metadata.namespace '{ns}'"));
    }
    let path = match kind {
        "Namespace" => "/api/v1/namespaces".to_string(),
        "Pod" => format!("/api/v1/namespaces/{ns}/pods"),
        "Service" => format!("/api/v1/namespaces/{ns}/services"),
        "ConfigMap" => format!("/api/v1/namespaces/{ns}/configmaps"),
        "Secret" => format!("/api/v1/namespaces/{ns}/secrets"),
        "PersistentVolumeClaim" => format!("/api/v1/namespaces/{ns}/persistentvolumeclaims"),
        "ServiceAccount" => format!("/api/v1/namespaces/{ns}/serviceaccounts"),
        "Deployment" => format!("/apis/apps/v1/namespaces/{ns}/deployments"),
        "ReplicaSet" => format!("/apis/apps/v1/namespaces/{ns}/replicasets"),
        "StatefulSet" => format!("/apis/apps/v1/namespaces/{ns}/statefulsets"),
        "DaemonSet" => format!("/apis/apps/v1/namespaces/{ns}/daemonsets"),
        "Job" => format!("/apis/batch/v1/namespaces/{ns}/jobs"),
        "CronJob" => format!("/apis/batch/v1/namespaces/{ns}/cronjobs"),
        "Ingress" => format!("/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses"),
        "ResourceQuota" => format!("/api/v1/namespaces/{ns}/resourcequotas"),
        "Role" => format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles"),
        "RoleBinding" => format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings"),
        "HorizontalPodAutoscaler" => {
            format!("/apis/autoscaling/v2/namespaces/{ns}/horizontalpodautoscalers")
        }
        "CustomResourceDefinition" => {
            "/apis/apiextensions.k8s.io/v1/customresourcedefinitions".to_string()
        }
        other => return Err(format!("kind '{other}' is not supported in the playground")),
    };
    Ok((path, name))
}

#[derive(Clone, Debug)]
struct CrdInfo {
    plural: String,
    group: String,
    version: String,
    namespaced: bool,
}

impl CrdInfo {
    fn collection_path(&self, ns: Option<&str>) -> String {
        match (self.namespaced, ns) {
            (true, Some(ns)) => format!(
                "/apis/{}/{}/namespaces/{ns}/{}",
                self.group, self.version, self.plural
            ),
            _ => format!("/apis/{}/{}/{}", self.group, self.version, self.plural),
        }
    }
}

async fn find_crd_by_token(app: &Playground, endpoint: &str, token: &str) -> Option<CrdInfo> {
    let tok = token.to_ascii_lowercase();
    let crds = list_items(
        app,
        endpoint,
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
    )
    .await;
    for crd in crds {
        let group = crd["spec"]["group"].as_str()?;
        let plural = crd["spec"]["names"]["plural"].as_str()?;
        let singular = crd["spec"]["names"]["singular"].as_str().unwrap_or("");
        let kind = crd["spec"]["names"]["kind"].as_str().unwrap_or("");
        let fq = format!("{plural}.{group}").to_ascii_lowercase();
        let short_match = crd["spec"]["names"]["shortNames"]
            .as_array()
            .is_some_and(|arr| {
                arr.iter()
                    .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(&tok)))
            });
        let matched = tok == plural.to_ascii_lowercase()
            || (!singular.is_empty() && tok == singular.to_ascii_lowercase())
            || (!kind.is_empty() && tok == kind.to_ascii_lowercase())
            || tok == fq
            || short_match;
        if !matched {
            continue;
        }
        let versions = crd["spec"]["versions"].as_array()?;
        let version = versions
            .iter()
            .find(|v| v["storage"].as_bool() == Some(true) && v["served"].as_bool() != Some(false))
            .or_else(|| {
                versions
                    .iter()
                    .find(|v| v["served"].as_bool() != Some(false))
            })
            .or_else(|| versions.first())
            .and_then(|v| v["name"].as_str())?
            .to_string();
        let namespaced = crd["spec"]["scope"].as_str() != Some("Cluster");
        return Some(CrdInfo {
            plural: plural.to_string(),
            group: group.to_string(),
            version,
            namespaced,
        });
    }
    None
}

async fn find_crd_for_object(
    app: &Playground,
    endpoint: &str,
    api_version: &str,
    kind: &str,
) -> Option<CrdInfo> {
    let (group, version) = api_version.split_once('/')?;
    let crds = list_items(
        app,
        endpoint,
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
    )
    .await;
    for crd in crds {
        if crd["spec"]["group"].as_str() != Some(group) {
            continue;
        }
        if crd["spec"]["names"]["kind"].as_str() != Some(kind) {
            continue;
        }
        let has_version = crd["spec"]["versions"].as_array().is_some_and(|arr| {
            arr.iter().any(|v| {
                v["name"].as_str() == Some(version) && v["served"].as_bool() != Some(false)
            })
        });
        if !has_version {
            continue;
        }
        let plural = crd["spec"]["names"]["plural"].as_str()?.to_string();
        let namespaced = crd["spec"]["scope"].as_str() != Some("Cluster");
        return Some(CrdInfo {
            plural,
            group: group.to_string(),
            version: version.to_string(),
            namespaced,
        });
    }
    None
}

async fn kubectl_get_custom(
    ctx: &ExecCtx<'_>,
    crd: &CrdInfo,
    flags: &Flags,
    name: Option<String>,
) -> ExecOutcome {
    let all_ns = flags.all_namespaces || !crd.namespaced;
    let base = if all_ns {
        crd.collection_path(None)
    } else {
        crd.collection_path(Some(&ns_of(flags)))
    };
    if let Some(n) = name {
        let path = if crd.namespaced {
            format!("{}/{n}", crd.collection_path(Some(&ns_of(flags))))
        } else {
            format!("{base}/{n}")
        };
        return match k8s_request(ctx.app, &ctx.endpoint, Method::GET, &path, None).await {
            Ok((200, v, _)) => match flags.output.as_deref() {
                Some("json") => {
                    ExecOutcome::ok(serde_json::to_string_pretty(&v).unwrap_or_default())
                }
                Some("yaml") => ExecOutcome::ok(serde_saphyr::to_string(&v).unwrap_or_default()),
                Some("name") => ExecOutcome::ok(format!("{}/{}", crd.plural, n)),
                _ => {
                    let headers = if all_ns && crd.namespaced {
                        vec!["NAMESPACE", "NAME", "APIVERSION", "AGE"]
                    } else {
                        vec!["NAME", "APIVERSION", "AGE"]
                    };
                    let mut row = Vec::new();
                    if all_ns && crd.namespaced {
                        row.push(s(&v["metadata"]["namespace"]));
                    }
                    row.extend([s(&v["metadata"]["name"]), s(&v["apiVersion"]), age_of(&v)]);
                    ExecOutcome::ok(render_table(&headers, &[row]))
                }
            },
            Ok((code, v, t)) => ExecOutcome::err(api_error(code, &v, &t)),
            Err(e) => ExecOutcome::err(e),
        };
    }
    let path = match &flags.selector {
        Some(sel) => format!("{base}?labelSelector={}", urlencode(sel)),
        None => base,
    };
    match k8s_request(ctx.app, &ctx.endpoint, Method::GET, &path, None).await {
        Ok((200, v, _)) => {
            let items = v["items"].as_array().cloned().unwrap_or_default();
            match flags.output.as_deref() {
                Some("json") => {
                    ExecOutcome::ok(serde_json::to_string_pretty(&v).unwrap_or_default())
                }
                Some("yaml") => ExecOutcome::ok(serde_saphyr::to_string(&v).unwrap_or_default()),
                Some("name") => ExecOutcome::ok(
                    items
                        .iter()
                        .map(|i| format!("{}/{}", crd.plural, s(&i["metadata"]["name"])))
                        .collect::<Vec<_>>()
                        .join("\n"),
                ),
                _ => {
                    if items.is_empty() {
                        let scope = if all_ns {
                            "all namespaces".to_string()
                        } else {
                            format!("{} namespace", ns_of(flags))
                        };
                        return ExecOutcome::ok(format!("No resources found in {scope}."));
                    }
                    let ns_col = all_ns && crd.namespaced;
                    let mut headers = Vec::new();
                    if ns_col {
                        headers.push("NAMESPACE");
                    }
                    headers.extend(["NAME", "APIVERSION", "AGE"]);
                    let rows: Vec<Vec<String>> = items
                        .iter()
                        .map(|i| {
                            let mut row = Vec::new();
                            if ns_col {
                                row.push(s(&i["metadata"]["namespace"]));
                            }
                            row.extend([s(&i["metadata"]["name"]), s(&i["apiVersion"]), age_of(i)]);
                            row
                        })
                        .collect();
                    ExecOutcome::ok(render_table(&headers, &rows))
                }
            }
        }
        Ok((code, v, t)) => ExecOutcome::err(api_error(code, &v, &t)),
        Err(e) => ExecOutcome::err(e),
    }
}

async fn apply_manifest(ctx: &ExecCtx<'_>, manifest: &str) -> ExecOutcome {
    let docs: Vec<Value> =
        if manifest.trim_start().starts_with('{') || manifest.trim_start().starts_with('[') {
            match serde_json::from_str::<Value>(manifest) {
                Ok(Value::Array(a)) => a,
                Ok(v) => vec![v],
                Err(e) => return ExecOutcome::err(format!("error parsing JSON manifest: {e}")),
            }
        } else {
            match serde_saphyr::from_multiple::<Value>(manifest) {
                Ok(d) => d,
                Err(e) => return ExecOutcome::err(format!("error parsing YAML manifest: {e}")),
            }
        };
    let mut flat = Vec::new();
    for d in docs.into_iter().filter(|d| !d.is_null()) {
        if d["kind"].as_str().is_some_and(|k| k.ends_with("List"))
            && let Some(items) = d["items"].as_array()
        {
            flat.extend(items.iter().cloned());
        } else {
            flat.push(d);
        }
    }
    if flat.is_empty() {
        return ExecOutcome::err("error: no objects found in manifest");
    }
    if flat.len() > 20 {
        return ExecOutcome::err("error: at most 20 objects may be applied at once");
    }

    // Quota checks before mutating anything.
    let mut new_pods = 0usize;
    for d in &flat {
        let kind = d["kind"].as_str().unwrap_or("");
        if kind == "Pod" {
            new_pods += 1;
        }
        if matches!(kind, "Deployment" | "ReplicaSet" | "StatefulSet") {
            let replicas = d["spec"]["replicas"].as_u64().unwrap_or(1);
            if replicas > ctx.app.cfg.max_replicas {
                return ExecOutcome::err(format!(
                    "quota exceeded: {kind} requests {replicas} replicas; the playground allows at most {}",
                    ctx.app.cfg.max_replicas
                ));
            }
        }
        if d["spec"]["hostNetwork"].as_bool() == Some(true)
            || d["spec"]["template"]["spec"]["hostNetwork"].as_bool() == Some(true)
        {
            return ExecOutcome::err("hostNetwork workloads are not allowed in the playground");
        }
    }
    if new_pods > 0 {
        let existing = pod_count(ctx.app, &ctx.cell).await;
        if existing + new_pods > ctx.app.cfg.max_pods {
            return ExecOutcome::err(format!(
                "quota exceeded: session already has {existing} pods; the playground allows at most {}",
                ctx.app.cfg.max_pods
            ));
        }
    }

    let mut lines = Vec::new();
    let mut all_ok = true;
    for d in flat {
        let kind = d["kind"].as_str().unwrap_or("").to_string();
        let (collection, name) = match object_path(&kind, &d) {
            Ok(v) => v,
            Err(e) => {
                let api_version = d["apiVersion"].as_str().unwrap_or("");
                let Some(crd) =
                    find_crd_for_object(ctx.app, &ctx.endpoint, api_version, &kind).await
                else {
                    all_ok = false;
                    lines.push(format!("error: {e}"));
                    continue;
                };
                let Some(obj_name) = d["metadata"]["name"].as_str().map(str::to_string) else {
                    all_ok = false;
                    lines.push(format!("error: {kind}: metadata.name is required"));
                    continue;
                };
                if !valid_k8s_name(&obj_name) {
                    all_ok = false;
                    lines.push(format!("error: {kind}: invalid metadata.name '{obj_name}'"));
                    continue;
                }
                let ns = d["metadata"]["namespace"].as_str().unwrap_or("default");
                if !valid_k8s_name(ns) {
                    all_ok = false;
                    lines.push(format!("error: {kind}: invalid metadata.namespace '{ns}'"));
                    continue;
                }
                (
                    crd.collection_path(if crd.namespaced { Some(ns) } else { None }),
                    obj_name,
                )
            }
        };
        let item = format!("{collection}/{name}");
        let short = kind.to_ascii_lowercase();
        let exists = matches!(
            k8s_request(ctx.app, &ctx.endpoint, Method::GET, &item, None).await,
            Ok((200, _, _))
        );
        let result = if exists {
            k8s_request(
                ctx.app,
                &ctx.endpoint,
                Method::PUT,
                &item,
                Some((d.clone(), "application/json")),
            )
            .await
        } else {
            k8s_request(
                ctx.app,
                &ctx.endpoint,
                Method::POST,
                &collection,
                Some((d.clone(), "application/json")),
            )
            .await
        };
        match result {
            Ok((code, _, _)) if (200..300).contains(&code) => {
                lines.push(format!(
                    "{short}/{name} {}",
                    if exists { "configured" } else { "created" }
                ));
            }
            Ok((code, v, t)) => {
                all_ok = false;
                lines.push(api_error(code, &v, &t));
            }
            Err(e) => {
                all_ok = false;
                lines.push(e);
            }
        }
    }
    if all_ok {
        ExecOutcome::ok(lines.join("\n"))
    } else {
        ExecOutcome::err(lines.join("\n"))
    }
}

fn resolve_target(flags: &Flags) -> Result<(Resource, String), String> {
    let Some(first) = flags.positional.first() else {
        return Err("missing resource type".into());
    };
    let (res_tok, inline_name) = split_resource_name(first);
    let Some(resource) = Resource::parse(&res_tok) else {
        return Err(format!("unknown resource type '{res_tok}'"));
    };
    let name = inline_name
        .or_else(|| flags.positional.get(1).cloned())
        .ok_or_else(|| format!("missing {} name", resource.kind().to_ascii_lowercase()))?;
    if !valid_k8s_name(&name) {
        return Err(format!("invalid resource name '{name}'"));
    }
    if let Some(ns) = &flags.namespace
        && !valid_k8s_name(ns)
    {
        return Err(format!("invalid namespace '{ns}'"));
    }
    Ok((resource, name))
}

fn item_path(resource: Resource, flags: &Flags, name: &str) -> String {
    if resource.namespaced() {
        format!("{}/{name}", resource.collection_path(Some(&ns_of(flags))))
    } else {
        format!("{}/{name}", resource.collection_path(None))
    }
}

async fn kubectl_describe(ctx: &ExecCtx<'_>, flags: &Flags) -> ExecOutcome {
    let (resource, name) = match resolve_target(flags) {
        Ok(v) => v,
        Err(e) => return ExecOutcome::err(format!("kubectl describe: {e}")),
    };
    let path = item_path(resource, flags, &name);
    let obj = match k8s_request(ctx.app, &ctx.endpoint, Method::GET, &path, None).await {
        Ok((200, v, _)) => v,
        Ok((code, v, t)) => return ExecOutcome::err(api_error(code, &v, &t)),
        Err(e) => return ExecOutcome::err(e),
    };
    let mut out = String::new();
    out.push_str(&format!("Name:         {}\n", s(&obj["metadata"]["name"])));
    if resource.namespaced() {
        out.push_str(&format!(
            "Namespace:    {}\n",
            s(&obj["metadata"]["namespace"])
        ));
    }
    let labels = obj["metadata"]["labels"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or("")))
                .collect::<Vec<_>>()
                .join("\n              ")
        })
        .filter(|l| !l.is_empty())
        .unwrap_or_else(|| "<none>".into());
    out.push_str(&format!("Labels:       {labels}\n"));
    out.push_str(&format!("Age:          {}\n", age_of(&obj)));
    if resource == Resource::Pods {
        out.push_str(&format!("Node:         {}\n", s(&obj["spec"]["nodeName"])));
        out.push_str(&format!("Status:       {}\n", pod_status(&obj)));
        out.push_str(&format!("IP:           {}\n", s(&obj["status"]["podIP"])));
    }
    if resource == Resource::Deployments {
        out.push_str(&format!(
            "Replicas:     {} desired | {} updated | {} available\n",
            obj["spec"]["replicas"].as_u64().unwrap_or(1),
            obj["status"]["updatedReplicas"].as_u64().unwrap_or(0),
            obj["status"]["availableReplicas"].as_u64().unwrap_or(0)
        ));
    }
    out.push('\n');
    out.push_str(&serde_saphyr::to_string(&obj).unwrap_or_default());

    if resource.namespaced() {
        let events = list_items(
            ctx.app,
            &ctx.endpoint,
            &format!("/api/v1/namespaces/{}/events", ns_of(flags)),
        )
        .await;
        let related: Vec<&Value> = events
            .iter()
            .filter(|e| e["involvedObject"]["name"].as_str() == Some(name.as_str()))
            .collect();
        out.push_str("\nEvents:\n");
        if related.is_empty() {
            out.push_str("  <none>\n");
        } else {
            for e in related {
                out.push_str(&format!(
                    "  {:<8} {:<20} {}\n",
                    str_or(&e["type"], ""),
                    str_or(&e["reason"], ""),
                    str_or(&e["message"], "")
                ));
            }
        }
    }
    ExecOutcome::ok(out.trim_end().to_string())
}

async fn kubectl_delete(ctx: &ExecCtx<'_>, flags: &Flags) -> ExecOutcome {
    let (resource, name) = match resolve_target(flags) {
        Ok(v) => v,
        Err(e) => return ExecOutcome::err(format!("kubectl delete: {e}")),
    };
    if resource == Resource::Namespaces
        && matches!(
            name.as_str(),
            "default" | "kube-system" | "kube-public" | "kube-node-lease"
        )
    {
        return ExecOutcome::err(format!("namespace '{name}' is protected in the playground"));
    }
    let path = item_path(resource, flags, &name);
    match k8s_request(ctx.app, &ctx.endpoint, Method::DELETE, &path, None).await {
        Ok((code, _, _)) if (200..300).contains(&code) => ExecOutcome::ok(format!(
            "{} \"{}\" deleted",
            resource.kind().to_ascii_lowercase(),
            name
        )),
        Ok((code, v, t)) => ExecOutcome::err(api_error(code, &v, &t)),
        Err(e) => ExecOutcome::err(e),
    }
}

async fn kubectl_scale(ctx: &ExecCtx<'_>, flags: &Flags) -> ExecOutcome {
    let (resource, name) = match resolve_target(flags) {
        Ok(v) => v,
        Err(e) => return ExecOutcome::err(format!("kubectl scale: {e}")),
    };
    if !matches!(resource, Resource::Deployments | Resource::ReplicaSets) {
        return ExecOutcome::err("kubectl scale: only deployments and replicasets can be scaled");
    }
    let Some(replicas) = flags.replicas else {
        return ExecOutcome::err("kubectl scale: --replicas=N is required");
    };
    if replicas > ctx.app.cfg.max_replicas {
        return ExecOutcome::err(format!(
            "quota exceeded: {replicas} replicas requested; the playground allows at most {}",
            ctx.app.cfg.max_replicas
        ));
    }
    let path = format!(
        "{}/{name}/scale",
        resource.collection_path(Some(&ns_of(flags)))
    );
    let patch = json!({ "spec": { "replicas": replicas } });
    match k8s_request(
        ctx.app,
        &ctx.endpoint,
        Method::PATCH,
        &path,
        Some((patch, "application/merge-patch+json")),
    )
    .await
    {
        Ok((code, _, _)) if (200..300).contains(&code) => ExecOutcome::ok(format!(
            "{}.apps/{} scaled",
            resource.kind().to_ascii_lowercase(),
            name
        )),
        Ok((code, v, t)) => ExecOutcome::err(api_error(code, &v, &t)),
        Err(e) => ExecOutcome::err(e),
    }
}

async fn kubectl_logs(ctx: &ExecCtx<'_>, flags: &Flags) -> ExecOutcome {
    let Some(first) = flags.positional.first() else {
        return ExecOutcome::err("kubectl logs: missing pod name");
    };
    let (_, inline) = split_resource_name(first);
    let name = inline.unwrap_or_else(|| first.clone());
    if !valid_k8s_name(&name) {
        return ExecOutcome::err(format!("invalid pod name '{name}'"));
    }
    let path = format!("/api/v1/namespaces/{}/pods/{name}/log", ns_of(flags));
    match k8s_request(ctx.app, &ctx.endpoint, Method::GET, &path, None).await {
        Ok((200, _, text)) => {
            if text.trim().is_empty() {
                ExecOutcome::ok(format!(
                    "(no log output: pod {name} runs inside an API-only playground Cell)"
                ))
            } else {
                ExecOutcome::ok(text)
            }
        }
        Ok((code, v, t)) => ExecOutcome::err(api_error(code, &v, &t)),
        Err(e) => ExecOutcome::err(e),
    }
}

async fn kubectl_create(ctx: &ExecCtx<'_>, flags: &Flags) -> ExecOutcome {
    match flags.positional.first().map(String::as_str) {
        Some("namespace") | Some("ns") => {
            let Some(name) = flags.positional.get(1) else {
                return ExecOutcome::err("kubectl create namespace: missing name");
            };
            if !valid_k8s_name(name) {
                return ExecOutcome::err(format!("invalid namespace name '{name}'"));
            }
            let body =
                json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": name } });
            match k8s_request(
                ctx.app,
                &ctx.endpoint,
                Method::POST,
                "/api/v1/namespaces",
                Some((body, "application/json")),
            )
            .await
            {
                Ok((code, _, _)) if (200..300).contains(&code) => {
                    ExecOutcome::ok(format!("namespace/{name} created"))
                }
                Ok((code, v, t)) => ExecOutcome::err(api_error(code, &v, &t)),
                Err(e) => ExecOutcome::err(e),
            }
        }
        _ => ExecOutcome::err(
            "kubectl create: only 'kubectl create namespace <name>' is supported; use 'kubectl apply -f -' for other objects",
        ),
    }
}

async fn kubectl_label(ctx: &ExecCtx<'_>, flags: &Flags) -> ExecOutcome {
    let Some(first) = flags.positional.first() else {
        return ExecOutcome::err(
            "kubectl label: usage: kubectl label <resource> <name> <key=value>... [-n NS]",
        );
    };
    let (res_tok, inline_name) = split_resource_name(first);
    let Some(res) = Resource::parse(&res_tok) else {
        return ExecOutcome::err(format!("unknown resource type '{res_tok}'"));
    };
    let (name, label_start) = match inline_name {
        Some(n) => (n, 1),
        None => match flags.positional.get(1) {
            Some(n) => (n.clone(), 2),
            None => return ExecOutcome::err("kubectl label: missing resource name"),
        },
    };
    if !valid_k8s_name(&name) {
        return ExecOutcome::err(format!("invalid name '{name}'"));
    }
    let label_args = &flags.positional[label_start..];
    if label_args.is_empty() {
        return ExecOutcome::err("kubectl label: specify at least one key=value label");
    }
    let mut labels = serde_json::Map::new();
    for pair in label_args {
        if let Some(key) = pair.strip_suffix('-') {
            if key.is_empty() {
                return ExecOutcome::err(format!("invalid label '{pair}'"));
            }
            labels.insert(key.to_string(), Value::Null);
        } else if let Some((k, v)) = pair.split_once('=') {
            if k.is_empty() {
                return ExecOutcome::err(format!("invalid label '{pair}'"));
            }
            labels.insert(k.to_string(), Value::String(v.to_string()));
        } else {
            return ExecOutcome::err(format!(
                "invalid label '{pair}': expected key=value or key-"
            ));
        }
    }
    let path = item_path(res, flags, &name);
    let patch = json!({ "metadata": { "labels": labels } });
    match k8s_request(
        ctx.app,
        &ctx.endpoint,
        Method::PATCH,
        &path,
        Some((patch, "application/merge-patch+json")),
    )
    .await
    {
        Ok((code, _, _)) if (200..300).contains(&code) => ExecOutcome::ok(format!(
            "{}/{name} labeled",
            res.kind().to_ascii_lowercase()
        )),
        Ok((code, v, t)) => ExecOutcome::err(api_error(code, &v, &t)),
        Err(e) => ExecOutcome::err(e),
    }
}

async fn tachyk_cmd(ctx: &ExecCtx<'_>, args: &[String]) -> ExecOutcome {
    match args.first().map(String::as_str) {
        Some("cell") => tachyk_cell_cmd(ctx, &args[1..]).await,
        Some("bench") => tachyk_bench(ctx, &args[1..]).await,
        Some("verify") => tachyk_verify(ctx, &args[1..]).await,
        _ => ExecOutcome::err(
            "available tachyk commands: 'tachyk cell ...', 'tachyk bench [count]', 'tachyk verify sre-breakfix'",
        ),
    }
}

async fn tachyk_bench(ctx: &ExecCtx<'_>, args: &[String]) -> ExecOutcome {
    let count: usize = match args.first() {
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) if (1..=100).contains(&n) => n,
            _ => {
                return ExecOutcome::err(
                    "tachyk bench: count must be an integer between 1 and 100 (default 50)",
                );
            }
        },
        None => 50,
    };

    // Ensure a dedicated 'bench' namespace exists (ignore 409 AlreadyExists).
    let ns_body =
        json!({ "apiVersion": "v1", "kind": "Namespace", "metadata": { "name": "bench" } });
    let _ = k8s_request(
        ctx.app,
        &ctx.endpoint,
        Method::POST,
        "/api/v1/namespaces",
        Some((ns_body, "application/json")),
    )
    .await;

    let run_id = now_unix() % 100_000;
    let mut create_us = Vec::with_capacity(count);
    let mut get_us = Vec::with_capacity(count);
    let mut patch_us = Vec::with_capacity(count);
    let mut delete_us = Vec::with_capacity(count);
    let total_start = Instant::now();

    for i in 0..count {
        let name = format!("bench-{run_id}-{i}");
        let cm = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": { "name": name, "namespace": "bench", "labels": { "bench": "true" } },
            "data": { "iter": i.to_string(), "engine": "tachyk-cell" }
        });
        let item = format!("/api/v1/namespaces/bench/configmaps/{name}");

        let t0 = Instant::now();
        match k8s_request(
            ctx.app,
            &ctx.endpoint,
            Method::POST,
            "/api/v1/namespaces/bench/configmaps",
            Some((cm, "application/json")),
        )
        .await
        {
            Ok((code, _, _)) if (200..300).contains(&code) => {
                create_us.push(t0.elapsed().as_micros() as u64);
            }
            Ok((code, v, t)) => return ExecOutcome::err(api_error(code, &v, &t)),
            Err(e) => return ExecOutcome::err(e),
        }

        let t1 = Instant::now();
        match k8s_request(ctx.app, &ctx.endpoint, Method::GET, &item, None).await {
            Ok((200, _, _)) => get_us.push(t1.elapsed().as_micros() as u64),
            Ok((code, v, t)) => return ExecOutcome::err(api_error(code, &v, &t)),
            Err(e) => return ExecOutcome::err(e),
        }

        let t2 = Instant::now();
        let patch = json!({ "data": { "patched": "true" } });
        match k8s_request(
            ctx.app,
            &ctx.endpoint,
            Method::PATCH,
            &item,
            Some((patch, "application/merge-patch+json")),
        )
        .await
        {
            Ok((code, _, _)) if (200..300).contains(&code) => {
                patch_us.push(t2.elapsed().as_micros() as u64);
            }
            Ok((code, v, t)) => return ExecOutcome::err(api_error(code, &v, &t)),
            Err(e) => return ExecOutcome::err(e),
        }

        let t3 = Instant::now();
        match k8s_request(ctx.app, &ctx.endpoint, Method::DELETE, &item, None).await {
            Ok((code, _, _)) if (200..300).contains(&code) => {
                delete_us.push(t3.elapsed().as_micros() as u64);
            }
            Ok((code, v, t)) => return ExecOutcome::err(api_error(code, &v, &t)),
            Err(e) => return ExecOutcome::err(e),
        }
    }

    let total_ms = total_start.elapsed().as_secs_f64() * 1000.0;
    let total_ops = count * 4;
    let ops_per_sec = if total_ms > 0.0 {
        (total_ops as f64) / (total_ms / 1000.0)
    } else {
        0.0
    };

    let stats_row = |label: &str, mut samples: Vec<u64>| -> Vec<String> {
        samples.sort_unstable();
        let pct = |p: f64| -> f64 {
            let idx = (((samples.len().saturating_sub(1)) as f64) * p).round() as usize;
            samples[idx.min(samples.len().saturating_sub(1))] as f64 / 1000.0
        };
        let min = *samples.first().unwrap_or(&0) as f64 / 1000.0;
        let max = *samples.last().unwrap_or(&0) as f64 / 1000.0;
        vec![
            label.to_string(),
            samples.len().to_string(),
            format!("{min:.2}ms"),
            format!("{:.2}ms", pct(0.50)),
            format!("{:.2}ms", pct(0.95)),
            format!("{:.2}ms", pct(0.99)),
            format!("{max:.2}ms"),
        ]
    };

    let rows = vec![
        stats_row("POST   ConfigMap", create_us),
        stats_row("GET    ConfigMap", get_us),
        stats_row("PATCH  ConfigMap", patch_us),
        stats_row("DELETE ConfigMap", delete_us),
    ];
    let table = render_table(
        &["OPERATION", "COUNT", "MIN", "P50", "P95", "P99", "MAX"],
        &rows,
    );
    ExecOutcome::ok(format!(
        "Live Control-Plane Benchmark on Cell {}\nExecuted {total_ops} real HTTP API calls ({count}x create/get/patch/delete) in {total_ms:.1} ms ({ops_per_sec:.0} ops/s)\n\n{table}\n\nAll {count} temporary benchmark ConfigMaps cleaned up. Open Cluster -> Metrics to inspect live OpenMetrics counters.",
        ctx.cell
    ))
}

async fn tachyk_verify(ctx: &ExecCtx<'_>, args: &[String]) -> ExecOutcome {
    let target = args.first().map(String::as_str).unwrap_or("sre-breakfix");
    if target == "ai-agent-sandbox" {
        return tachyk_verify_ai_agent_sandbox(ctx).await;
    }
    if target != "sre-breakfix" {
        return ExecOutcome::err(format!(
            "unknown verify target '{target}'; available: 'tachyk verify sre-breakfix', 'tachyk verify ai-agent-sandbox'"
        ));
    }

    let mut checks: Vec<(bool, String)> = Vec::new();

    // 1. Secret 'payments-db-secret' exists in namespace 'incident' with at least one key
    match k8s_request(
        ctx.app,
        &ctx.endpoint,
        Method::GET,
        "/api/v1/namespaces/incident/secrets/payments-db-secret",
        None,
    )
    .await
    {
        Ok((200, v, _)) => {
            let keys = v["data"].as_object().map(|m| m.len()).unwrap_or(0)
                + v["stringData"].as_object().map(|m| m.len()).unwrap_or(0);
            if keys > 0 {
                checks.push((
                    true,
                    format!("Secret incident/payments-db-secret exists ({keys} key(s))"),
                ));
            } else {
                checks.push((
                    false,
                    "Secret incident/payments-db-secret exists but has no data keys".into(),
                ));
            }
        }
        _ => checks.push((
            false,
            "Secret incident/payments-db-secret is missing".into(),
        )),
    }

    // 2. Service 'payments-api' selector matches app=payments-api
    match k8s_request(
        ctx.app,
        &ctx.endpoint,
        Method::GET,
        "/api/v1/namespaces/incident/services/payments-api",
        None,
    )
    .await
    {
        Ok((200, v, _)) => {
            let sel = v["spec"]["selector"]["app"].as_str().unwrap_or("");
            if sel == "payments-api" {
                checks.push((
                    true,
                    "Service incident/payments-api selector matches app=payments-api".into(),
                ));
            } else {
                checks.push((
                    false,
                    format!("Service incident/payments-api selector mismatch (app='{sel}', expected 'payments-api')"),
                ));
            }
        }
        _ => checks.push((false, "Service incident/payments-api is missing".into())),
    }

    // 3. Deployment 'payments-api' replicas fit within incident-quota (1..=2) and label app=payments-api
    match k8s_request(
        ctx.app,
        &ctx.endpoint,
        Method::GET,
        "/apis/apps/v1/namespaces/incident/deployments/payments-api",
        None,
    )
    .await
    {
        Ok((200, v, _)) => {
            let replicas = v["spec"]["replicas"].as_u64().unwrap_or(0);
            let pod_app = v["spec"]["template"]["metadata"]["labels"]["app"]
                .as_str()
                .unwrap_or("");
            if (1..=2).contains(&replicas) && pod_app == "payments-api" {
                checks.push((
                    true,
                    format!("Deployment incident/payments-api replicas={replicas} (fits quota pods=2, label app=payments-api)"),
                ));
            } else {
                checks.push((
                    false,
                    format!(
                        "Deployment incident/payments-api needs replicas in 1..=2 and label app=payments-api (got replicas={replicas}, app='{pod_app}')"
                    ),
                ));
            }
        }
        _ => checks.push((false, "Deployment incident/payments-api is missing".into())),
    }

    // 4. Live Pods in namespace 'incident' with app=payments-api within quota (1..=2)
    let pods = list_items(
        ctx.app,
        &ctx.endpoint,
        "/api/v1/namespaces/incident/pods?labelSelector=app%3Dpayments-api",
    )
    .await;
    if (1..=2).contains(&pods.len()) {
        checks.push((
            true,
            format!(
                "Live Pods matching app=payments-api in incident: {} (within quota)",
                pods.len()
            ),
        ));
    } else {
        checks.push((
            false,
            format!(
                "Expected 1..=2 live Pods matching app=payments-api in incident, found {}",
                pods.len()
            ),
        ));
    }

    let passed = checks.iter().filter(|(ok, _)| *ok).count();
    let total = checks.len();
    let mut out = String::from(
        "SRE Break-Fix Live Verification (namespace: incident)
",
    );
    for (ok, msg) in &checks {
        out.push_str(&format!(
            "  [{}] {msg}
",
            if *ok { "PASS" } else { "FAIL" }
        ));
    }
    if passed == total {
        out.push_str(&format!(
            "
RESULT: PASS ({passed}/{total} checks succeeded — incident resolved)"
        ));
        ExecOutcome::ok(out)
    } else {
        out.push_str(&format!(
            "
RESULT: FAIL ({passed}/{total} checks passed — fix the failing items in YAML Editor and re-run verify)"
        ));
        ExecOutcome::err(out)
    }
}

async fn tachyk_verify_ai_agent_sandbox(ctx: &ExecCtx<'_>) -> ExecOutcome {
    let mut checks: Vec<(bool, String)> = Vec::new();

    // 1. Ephemeral hardened AI agent sandbox Cell with restricted PodSecurity, ResourceQuota, and least-privilege Role
    match session_clone_name(ctx, "ai-agent-sandbox").await {
        Ok(sandbox_cell) => match cell_endpoint(ctx.app, &sandbox_cell).await {
            Ok(ep) => {
                let ns_ok = matches!(
                    k8s_request(ctx.app, &ep, Method::GET, "/api/v1/namespaces/agent-work", None).await,
                    Ok((200, v, _)) if v["metadata"]["labels"]["pod-security.kubernetes.io/enforce"].as_str() == Some("restricted")
                );
                let quotas = list_items(ctx.app, &ep, "/api/v1/namespaces/agent-work/resourcequotas").await;
                let roles = list_items(ctx.app, &ep, "/apis/rbac.authorization.k8s.io/v1/namespaces/agent-work/roles").await;
                let bindings = list_items(ctx.app, &ep, "/apis/rbac.authorization.k8s.io/v1/namespaces/agent-work/rolebindings").await;
                let pods = list_items(ctx.app, &ep, "/api/v1/namespaces/agent-work/pods").await;
                if ns_ok && !quotas.is_empty() && !roles.is_empty() && !bindings.is_empty() {
                    checks.push((
                        true,
                        format!(
                            "Cell ai-agent-sandbox hardened: namespace agent-work enforces PodSecurity restricted, {} ResourceQuota, {} Role, {} RoleBinding, {} Pod(s)",
                            quotas.len(),
                            roles.len(),
                            bindings.len(),
                            pods.len()
                        ),
                    ));
                } else {
                    checks.push((
                        false,
                        format!(
                            "Cell ai-agent-sandbox missing hardening objects (restricted_ns={ns_ok}, quotas={}, roles={}, rolebindings={})",
                            quotas.len(),
                            roles.len(),
                            bindings.len()
                        ),
                    ));
                }
            }
            Err(e) => checks.push((false, format!("Cell ai-agent-sandbox unavailable: {e}"))),
        },
        Err(_) => checks.push((
            false,
            "Cell 'ai-agent-sandbox' not found in this session (run: tachyk cell create ai-agent-sandbox)".into(),
        )),
    }

    // 2. Tenant A CRD v1alpha1 + Widget CR
    let mut tenant_a_names: Vec<String> = Vec::new();
    match session_clone_name(ctx, "tenant-a").await {
        Ok(ta_cell) => match cell_endpoint(ctx.app, &ta_cell).await {
            Ok(ep) => {
                let crd_ok = match k8s_request(
                    ctx.app,
                    &ep,
                    Method::GET,
                    "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.demo.tachyk.dev",
                    None,
                )
                .await
                {
                    Ok((200, v, _)) => {
                        let vers: Vec<&str> = v["spec"]["versions"]
                            .as_array()
                            .map(|a| a.iter().filter_map(|x| x["name"].as_str()).collect())
                            .unwrap_or_default();
                        vers.contains(&"v1alpha1") && !vers.contains(&"v1beta1")
                    }
                    _ => false,
                };
                let widgets = list_items(
                    ctx.app,
                    &ep,
                    "/apis/demo.tachyk.dev/v1alpha1/namespaces/default/widgets",
                )
                .await;
                tenant_a_names = widgets
                    .iter()
                    .filter_map(|w| w["metadata"]["name"].as_str().map(str::to_string))
                    .collect();
                if crd_ok && !tenant_a_names.is_empty() {
                    checks.push((
                        true,
                        format!(
                            "Cell tenant-a serves widgets.demo.tachyk.dev/v1alpha1 only ({} Widget CR: {})",
                            tenant_a_names.len(),
                            tenant_a_names.join(", ")
                        ),
                    ));
                } else {
                    checks.push((
                        false,
                        format!(
                            "Cell tenant-a needs CRD widgets.demo.tachyk.dev (v1alpha1 only) and >=1 Widget CR (crd_ok={crd_ok}, widgets={})",
                            tenant_a_names.len()
                        ),
                    ));
                }
            }
            Err(e) => checks.push((false, format!("Cell tenant-a unavailable: {e}"))),
        },
        Err(_) => checks.push((false, "Cell 'tenant-a' not found in this session".into())),
    }

    // 3. Tenant B CRD v1beta1 + Widget CR
    let mut tenant_b_names: Vec<String> = Vec::new();
    match session_clone_name(ctx, "tenant-b").await {
        Ok(tb_cell) => match cell_endpoint(ctx.app, &tb_cell).await {
            Ok(ep) => {
                let crd_ok = match k8s_request(
                    ctx.app,
                    &ep,
                    Method::GET,
                    "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.demo.tachyk.dev",
                    None,
                )
                .await
                {
                    Ok((200, v, _)) => {
                        let vers: Vec<&str> = v["spec"]["versions"]
                            .as_array()
                            .map(|a| a.iter().filter_map(|x| x["name"].as_str()).collect())
                            .unwrap_or_default();
                        vers.contains(&"v1beta1") && !vers.contains(&"v1alpha1")
                    }
                    _ => false,
                };
                let widgets = list_items(
                    ctx.app,
                    &ep,
                    "/apis/demo.tachyk.dev/v1beta1/namespaces/default/widgets",
                )
                .await;
                tenant_b_names = widgets
                    .iter()
                    .filter_map(|w| w["metadata"]["name"].as_str().map(str::to_string))
                    .collect();
                if crd_ok && !tenant_b_names.is_empty() {
                    checks.push((
                        true,
                        format!(
                            "Cell tenant-b serves widgets.demo.tachyk.dev/v1beta1 only ({} Widget CR: {})",
                            tenant_b_names.len(),
                            tenant_b_names.join(", ")
                        ),
                    ));
                } else {
                    checks.push((
                        false,
                        format!(
                            "Cell tenant-b needs CRD widgets.demo.tachyk.dev (v1beta1 only) and >=1 Widget CR (crd_ok={crd_ok}, widgets={})",
                            tenant_b_names.len()
                        ),
                    ));
                }
            }
            Err(e) => checks.push((false, format!("Cell tenant-b unavailable: {e}"))),
        },
        Err(_) => checks.push((false, "Cell 'tenant-b' not found in this session".into())),
    }

    // 4. Cross-tenant CRD & CR isolation proof
    let overlap = tenant_a_names.iter().any(|n| tenant_b_names.contains(n));
    if !tenant_a_names.is_empty() && !tenant_b_names.is_empty() && !overlap {
        checks.push((
            true,
            "Cross-tenant isolation verified: tenant-a (v1alpha1) and tenant-b (v1beta1) have zero CRD or CR collision".into(),
        ));
    } else {
        checks.push((
            false,
            "Cross-tenant isolation could not be verified (both tenant-a and tenant-b need distinct Widget CRs)".into(),
        ));
    }

    let passed = checks.iter().filter(|(ok, _)| *ok).count();
    let total = checks.len();
    let mut out = String::from("AI Agent Sandbox & Tenant CRD Isolation Verification\n");
    for (ok, msg) in &checks {
        out.push_str(&format!(
            "  [{}] {msg}\n",
            if *ok { "PASS" } else { "FAIL" }
        ));
    }
    if passed == total {
        out.push_str(&format!(
            "\nRESULT: PASS ({passed}/{total} checks succeeded — sandbox hardened and tenant CRDs isolated)"
        ));
        ExecOutcome::ok(out)
    } else {
        out.push_str(&format!(
            "\nRESULT: FAIL ({passed}/{total} checks passed — complete the missing steps and re-run verify)"
        ));
        ExecOutcome::err(out)
    }
}

async fn tachyk_cell_cmd(ctx: &ExecCtx<'_>, args: &[String]) -> ExecOutcome {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    // Optional positional names; flags are ignored except --from-snapshot.
    let names: Vec<&String> = args
        .iter()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    let mgr = &ctx.app.manager;
    match sub {
        "create" => {
            let Some(requested) = names.first() else {
                return ExecOutcome::err("tachyk cell create: missing cell name");
            };
            let clean = requested.trim().to_ascii_lowercase();
            if tachyk_compat::cell::validate_cell_name(&clean).is_err() || clean.len() > 30 {
                return ExecOutcome::err(format!("invalid cell name '{clean}'"));
            }
            let existing = {
                let sessions = ctx.app.sessions.lock().await;
                sessions
                    .get(&ctx.session_id)
                    .map(|s| s.clones.len())
                    .unwrap_or(0)
            };
            if existing >= MAX_CLONES_PER_SESSION {
                return ExecOutcome::err(format!(
                    "sub-cell limit reached ({MAX_CLONES_PER_SESSION} per session); remove one with 'tachyk cell rm <name>'"
                ));
            }
            let full_name = format!("{}-{}", ctx.cell, clean.trim_start_matches("play-"));
            let started = Instant::now();
            let mut cfg = CellConfig::new(full_name.clone());
            cfg.idle_timeout = ctx.app.cfg.cell_idle_timeout;
            cfg.tls = false;
            match mgr.create(cfg).await {
                Ok(st) => {
                    if let Some(s) = ctx.app.sessions.lock().await.get_mut(&ctx.session_id)
                        && !s.clones.contains(&full_name)
                    {
                        s.clones.push(full_name.clone());
                    }
                    ExecOutcome::ok(format!(
                        "cell '{}' created in {} ms (state {}, isolated API & WAL store ready)",
                        full_name,
                        started.elapsed().as_millis(),
                        st.state
                    ))
                }
                Err(e) => ExecOutcome::err(e.to_string()),
            }
        }
        "rm" | "delete" | "remove" => {
            let Some(requested) = names.first() else {
                return ExecOutcome::err("tachyk cell rm: missing cell name");
            };
            let target = match session_clone_name(ctx, requested).await {
                Ok(n) => n,
                Err(e) => return ExecOutcome::err(e),
            };
            if target == ctx.cell {
                return ExecOutcome::err(
                    "cannot remove the primary session cell; use Reset to start a fresh session",
                );
            }
            match mgr.remove(&target).await {
                Ok(()) => {
                    if let Some(s) = ctx.app.sessions.lock().await.get_mut(&ctx.session_id) {
                        s.clones.retain(|c| c != &target);
                    }
                    ExecOutcome::ok(format!("cell '{target}' removed"))
                }
                Err(e) => ExecOutcome::err(e.to_string()),
            }
        }
        "restore" => {
            let Some(snap_id) = names.first() else {
                return ExecOutcome::err("tachyk cell restore: missing snapshot id");
            };
            if tachyk_compat::cell::validate_cell_name(snap_id).is_err() {
                return ExecOutcome::err(format!("invalid snapshot id '{snap_id}'"));
            }
            let snap_store = mgr
                .cells_root()
                .join(SNAPSHOTS_DIR)
                .join(&ctx.cell)
                .join(snap_id)
                .join("store");
            if !snap_store.is_dir() {
                return ExecOutcome::err(format!(
                    "snapshot '{snap_id}' not found for cell '{}'",
                    ctx.cell
                ));
            }
            let started = Instant::now();
            if let Err(e) = mgr.sleep(&ctx.cell).await {
                return ExecOutcome::err(format!("failed to quiesce cell before restore: {e}"));
            }
            let cell_store = mgr.cells_root().join(&ctx.cell).join("store");
            if cell_store.exists()
                && let Err(e) = fs::remove_dir_all(&cell_store)
            {
                let _ = mgr.wake(&ctx.cell).await;
                return ExecOutcome::err(format!("failed to clear cell store: {e}"));
            }
            if let Err(e) = tachyk_compat::cell::clone_store_dir(&snap_store, &cell_store) {
                let _ = mgr.wake(&ctx.cell).await;
                return ExecOutcome::err(format!("failed to restore snapshot store: {e}"));
            }
            match mgr.wake(&ctx.cell).await {
                Ok(st) => {
                    let (deploys, pods) = match cell_endpoint(ctx.app, &ctx.cell).await {
                        Ok(ep) => (
                            list_items(ctx.app, &ep, "/apis/apps/v1/deployments")
                                .await
                                .len(),
                            list_items(ctx.app, &ep, "/api/v1/pods").await.len(),
                        ),
                        Err(_) => (0, st.pod_count),
                    };
                    ExecOutcome::ok(format!(
                        "cell '{}' restored from snapshot '{}' in {} ms ({} deployment(s), {} pod(s), state {})",
                        ctx.cell,
                        snap_id,
                        started.elapsed().as_millis(),
                        deploys,
                        pods,
                        st.state
                    ))
                }
                Err(e) => ExecOutcome::err(format!("failed to wake cell after restore: {e}")),
            }
        }
        "status" => {
            let target = match names.first() {
                Some(n) => match session_clone_name(ctx, n).await {
                    Ok(n) => n,
                    Err(e) => return ExecOutcome::err(e),
                },
                None => ctx.cell.clone(),
            };
            match mgr.status(&target).await {
                Ok(st) => ExecOutcome::ok(format!(
                    "Cell:          {}\nState:         {}\nUptime:        {}s\nPods:          {}\nIdle timeout:  {}\nSleep count:   {}\nWake count:    {}",
                    st.name,
                    st.state,
                    st.uptime_secs,
                    st.pod_count,
                    st.idle_timeout_ms
                        .map(|ms| format_secs(Duration::from_millis(ms)))
                        .unwrap_or_else(|| "disabled".into()),
                    st.sleep_count,
                    st.wake_count
                )),
                Err(e) => ExecOutcome::err(e.to_string()),
            }
        }
        "ls" | "list" => {
            let owned: Vec<String> = {
                let sessions = ctx.app.sessions.lock().await;
                let Some(sess) = sessions.get(&ctx.session_id) else {
                    return ExecOutcome::err("session expired");
                };
                std::iter::once(sess.cell.clone())
                    .chain(sess.clones.iter().cloned())
                    .collect()
            };
            let mut rows = Vec::new();
            for n in owned {
                if let Ok(st) = mgr.status(&n).await {
                    rows.push(vec![
                        st.name,
                        st.state.to_string(),
                        st.pod_count.to_string(),
                        format!("{}s", st.uptime_secs),
                    ]);
                }
            }
            ExecOutcome::ok(render_table(&["NAME", "STATE", "PODS", "UPTIME"], &rows))
        }
        "snapshot" => {
            let snap_id = names
                .iter()
                .rev()
                .find(|n| n.as_str() != ctx.cell)
                .map(|n| n.to_string())
                .unwrap_or_else(|| format!("snap-{}", now_unix()));
            if tachyk_compat::cell::validate_cell_name(&snap_id).is_err() {
                return ExecOutcome::err(format!("invalid snapshot id '{snap_id}'"));
            }
            {
                let sessions = ctx.app.sessions.lock().await;
                if sessions
                    .get(&ctx.session_id)
                    .is_some_and(|s| s.snapshots.len() >= MAX_SNAPSHOTS_PER_SESSION)
                {
                    return ExecOutcome::err(format!(
                        "snapshot limit reached ({MAX_SNAPSHOTS_PER_SESSION} per session)"
                    ));
                }
            }
            match mgr.snapshot(&ctx.cell, &snap_id).await {
                Ok(info) => {
                    if let Some(s) = ctx.app.sessions.lock().await.get_mut(&ctx.session_id)
                        && !s.snapshots.contains(&snap_id)
                    {
                        s.snapshots.push(snap_id.clone());
                    }
                    ExecOutcome::ok(format!(
                        "snapshot '{}/{}' created (revision {}, {} hardlinked file(s), {} bytes)",
                        info.cell_name,
                        info.snapshot_id,
                        info.revision,
                        info.hardlinked_files,
                        info.total_bytes
                    ))
                }
                Err(e) => ExecOutcome::err(e.to_string()),
            }
        }
        "kubeconfig" => {
            let requested = names.first().map(|s| s.as_str());
            match resolve_session_cell(ctx.app, &ctx.session_id, requested).await {
                Ok((cell, sub_cell)) => {
                    ctx.app.funnel.lock().await.record_kubeconfig_exported();
                    let yaml = format_kubeconfig_yaml(
                        &ctx.public_base,
                        &ctx.session_id,
                        &cell,
                        sub_cell.as_deref(),
                    );
                    ExecOutcome::ok(yaml.trim_end().to_string())
                }
                Err((_, msg)) => ExecOutcome::err(msg),
            }
        }
        "snapshots" => match mgr.list_snapshots(&ctx.cell) {
            Ok(list) => ExecOutcome::ok(if list.is_empty() {
                "no snapshots".to_string()
            } else {
                list.iter()
                    .map(|sn| format!("{}\trevision {}", sn.snapshot_id, sn.revision))
                    .collect::<Vec<_>>()
                    .join("\n")
            }),
            Err(e) => ExecOutcome::err(e.to_string()),
        },
        "clone" => {
            let from_snapshot = args
                .iter()
                .find_map(|a| a.strip_prefix("--from-snapshot=").map(str::to_string));
            // Accept 'clone <src> <new>', 'clone <new>', or 'clone'.
            let requested = match names.len() {
                0 => None,
                1 => Some(names[0].to_string()),
                _ => Some(names[1].to_string()),
            };
            let existing = {
                let sessions = ctx.app.sessions.lock().await;
                sessions
                    .get(&ctx.session_id)
                    .map(|s| s.clones.len())
                    .unwrap_or(0)
            };
            if existing >= MAX_CLONES_PER_SESSION {
                return ExecOutcome::err(format!(
                    "clone limit reached ({MAX_CLONES_PER_SESSION} per session)"
                ));
            }
            let new_name = match requested {
                Some(n) => {
                    let n = n.trim().to_ascii_lowercase();
                    if tachyk_compat::cell::validate_cell_name(&n).is_err() || n.len() > 30 {
                        return ExecOutcome::err(format!("invalid clone name '{n}'"));
                    }
                    format!("{}-{}", ctx.cell, n.trim_start_matches("play-"))
                }
                None => format!(
                    "{}-clone{}",
                    ctx.cell,
                    if existing == 0 {
                        String::new()
                    } else {
                        (existing + 1).to_string()
                    }
                ),
            };
            let source = match &from_snapshot {
                Some(snap) => {
                    if tachyk_compat::cell::validate_cell_name(snap).is_err() {
                        return ExecOutcome::err(format!("invalid snapshot id '{snap}'"));
                    }
                    format!("{}@{snap}", ctx.cell)
                }
                None => ctx.cell.clone(),
            };
            let started = Instant::now();
            let opts = CellCloneOptions {
                idle_timeout: ctx.app.cfg.cell_idle_timeout,
                tls: Some(false),
                ..Default::default()
            };
            match mgr.clone_cell(&source, &new_name, opts).await {
                Ok(st) => {
                    if let Some(s) = ctx.app.sessions.lock().await.get_mut(&ctx.session_id) {
                        s.clones.push(new_name.clone());
                    }
                    let pods = match cell_endpoint(ctx.app, &new_name).await {
                        Ok(ep) => list_items(ctx.app, &ep, "/api/v1/pods").await.len(),
                        Err(_) => st.pod_count,
                    };
                    ExecOutcome::ok(format!(
                        "cell '{}' cloned from '{}' into '{}' in {} ms ({} pod(s) copied, state {})",
                        ctx.cell,
                        source,
                        new_name,
                        started.elapsed().as_millis(),
                        pods,
                        st.state
                    ))
                }
                Err(e) => ExecOutcome::err(e.to_string()),
            }
        }
        "sleep" => match mgr.sleep(&ctx.cell).await {
            Ok(st) => ExecOutcome::ok(format!("cell '{}' is now {}", st.name, st.state)),
            Err(e) => ExecOutcome::err(e.to_string()),
        },
        "wake" => match mgr.wake(&ctx.cell).await {
            Ok(st) => ExecOutcome::ok(format!("cell '{}' is now {}", st.name, st.state)),
            Err(e) => ExecOutcome::err(e.to_string()),
        },
        other => ExecOutcome::err(format!(
            "tachyk cell {other}: not available in the playground. Type 'help' for supported commands."
        )),
    }
}

/// Resolves a user-supplied Cell name to one owned by this session.
async fn session_clone_name(ctx: &ExecCtx<'_>, name: &str) -> Result<String, String> {
    if name == ctx.cell {
        return Ok(ctx.cell.clone());
    }
    let sessions = ctx.app.sessions.lock().await;
    let Some(sess) = sessions.get(&ctx.session_id) else {
        return Err("session expired".into());
    };
    let candidate = format!("{}-{}", ctx.cell, name.trim_start_matches("play-"));
    if sess.clones.iter().any(|c| c == name) {
        Ok(name.to_string())
    } else if sess.clones.contains(&candidate) {
        Ok(candidate)
    } else {
        Err(format!("cell '{name}' is not part of this session"))
    }
}

fn render_playground_ui_with_nonce(template: &str, nonce: &str) -> (String, String) {
    let html = template
        .replacen("<style>", &format!(r#"<style nonce="{nonce}">"#), 1)
        .replacen("<script>", &format!(r#"<script nonce="{nonce}">"#), 1);
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    (html, csp)
}

async fn check_session_k8s_rate_limit(app: &Playground, id: &str) -> bool {
    let now = Instant::now();
    let window = Duration::from_secs(60);
    let mut sessions = app.sessions.lock().await;
    let Some(sess) = sessions.get_mut(id) else {
        return false;
    };
    while let Some(&front) = sess.k8s_request_times.front() {
        if now.duration_since(front) >= window {
            sess.k8s_request_times.pop_front();
        } else {
            break;
        }
    }
    if sess.k8s_request_times.len() >= app.cfg.max_k8s_requests_per_minute {
        return false;
    }
    sess.k8s_request_times.push_back(now);
    true
}

async fn session_object_count(app: &Playground, cell: &str) -> usize {
    let Ok(endpoint) = cell_endpoint(app, cell).await else {
        return 0;
    };
    let mut total = 0usize;
    for path in [
        "/api/v1/pods",
        "/api/v1/services",
        "/api/v1/configmaps",
        "/api/v1/secrets",
        "/apis/apps/v1/deployments",
        "/apis/apps/v1/replicasets",
        "/apis/apps/v1/statefulsets",
        "/apis/batch/v1/jobs",
    ] {
        total = total.saturating_add(list_items(app, &endpoint, path).await.len());
    }
    total
}

fn validate_proxy_body_quotas(body: &[u8], max_replicas: u64) -> Result<(), String> {
    if body.is_empty() {
        return Ok(());
    }
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return Ok(());
    };
    if let Some(replicas) = v.pointer("/spec/replicas").and_then(Value::as_u64)
        && replicas > max_replicas
    {
        return Err(format!(
            "session replica quota exceeded (requested {replicas}, max {max_replicas})"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizer_handles_quotes_and_rejects_shell_operators() {
        assert_eq!(
            tokenize("kubectl get pods -l 'app=nginx'").unwrap(),
            vec!["kubectl", "get", "pods", "-l", "app=nginx"]
        );
        assert!(tokenize("kubectl get pods; rm -rf /").is_err());
        assert!(tokenize("kubectl get pods | sh").is_err());
        assert!(tokenize("echo $(id)").is_err());
    }

    #[test]
    fn rfc3339_roundtrip() {
        let ts = "2026-12-28T02:31:35Z";
        let unix = parse_rfc3339(ts).unwrap();
        assert_eq!(rfc3339(unix), ts);
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn flags_parse_namespace_output_and_replicas() {
        let args: Vec<String> = ["pods", "-n", "demo", "-o", "wide", "--replicas=3"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let f = parse_flags(&args).unwrap();
        assert_eq!(f.namespace.as_deref(), Some("demo"));
        assert_eq!(f.output.as_deref(), Some("wide"));
        assert_eq!(f.replicas, Some(3));
        assert_eq!(f.positional, vec!["pods"]);
    }

    #[test]
    fn session_ids_are_lowercase_hex() {
        let id = random_hex(16);
        assert!(valid_session_id(&id));
        assert!(!valid_session_id("../etc"));
    }

    #[test]
    fn playground_csp_uses_nonces_without_unsafe_inline() {
        let n1 = random_hex(16);
        let n2 = random_hex(16);
        assert_ne!(n1, n2);
        let (html, csp) = render_playground_ui_with_nonce(UI_HTML, &n1);
        assert!(!csp.contains("unsafe-inline"));
        assert!(csp.contains(&format!("script-src 'nonce-{n1}'")));
        assert!(csp.contains(&format!("style-src 'nonce-{n1}'")));
        assert!(html.contains(&format!(r#"<style nonce="{n1}">"#)));
        assert!(html.contains(&format!(r#"<script nonce="{n1}">"#)));
    }

    #[test]
    fn proxy_body_quota_enforces_max_replicas() {
        let ok_body = br#"{"kind":"Deployment","spec":{"replicas":3}}"#;
        assert!(validate_proxy_body_quotas(ok_body, 10).is_ok());
        let bad_body = br#"{"kind":"Deployment","spec":{"replicas":50}}"#;
        assert!(validate_proxy_body_quotas(bad_body, 10).is_err());
    }
}
