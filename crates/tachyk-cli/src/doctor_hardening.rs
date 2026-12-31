//! `tachyk doctor --profile hardening`: distribution-aware hardening and compliance report.
//!
//! Rulesets are pluggable: each [`Ruleset`] owns a list of [`Rule`] implementations and is
//! registered in [`registry`]. Every rule inspects real local state (data directory files and
//! permissions, the command line and `/proc` status of the running `tachyk serve` and
//! `tachyk agent` processes, and read-only requests to the Kubernetes-compatible API) and
//! reports a status, evidence, and a remediation. Rules are mapped to CIS Kubernetes Benchmark
//! v2.0 control IDs where a control applies; where CIS assumes kubeadm files or flags that
//! tachyk does not have, the mapping is marked as a tachyk equivalent with a rationale.

use crate::doctor_cli::{CERT_WARN_DAYS, collect_certificates};
use crate::redact::{RedactionOptions, redact_json_to_string};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::IsTerminal;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Benchmark whose control IDs the hardening rules reference.
pub const CIS_BENCHMARK: &str = "CIS Kubernetes Benchmark v2.0";

/// Outcome of one hardening rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Pass,
    Fail,
    Warn,
    NotApplicable,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Warn => "WARN",
            Self::NotApplicable => "N/A",
        }
    }

    fn color(self) -> &'static str {
        match self {
            Self::Pass => "\x1b[32m",
            Self::Fail => "\x1b[31m",
            Self::Warn => "\x1b[33m",
            Self::NotApplicable => "\x1b[2m",
        }
    }
}

/// How a rule relates to a CIS control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mapping {
    /// The CIS control applies to tachyk as written.
    Direct,
    /// CIS audits a kubeadm file, flag, or component that tachyk does not have; the rule checks
    /// the tachyk control that serves the same purpose.
    TachykEquivalent,
}

/// Reference to a CIS Kubernetes Benchmark control.
#[derive(Debug, Clone, Serialize)]
pub struct CisControl {
    pub benchmark: &'static str,
    pub id: &'static str,
    pub title: &'static str,
    pub mapping: Mapping,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rationale: Option<&'static str>,
}

const fn cis(id: &'static str, title: &'static str) -> CisControl {
    CisControl {
        benchmark: CIS_BENCHMARK,
        id,
        title,
        mapping: Mapping::Direct,
        rationale: None,
    }
}

const fn cis_eq(id: &'static str, title: &'static str, rationale: &'static str) -> CisControl {
    CisControl {
        benchmark: CIS_BENCHMARK,
        id,
        title,
        mapping: Mapping::TachykEquivalent,
        rationale: Some(rationale),
    }
}

/// Static description of a rule.
#[derive(Debug, Clone)]
pub struct RuleMeta {
    pub id: &'static str,
    pub title: &'static str,
    /// Critical rules protect against unauthenticated access, privilege exposure, or disclosure
    /// of keys and Secrets.
    pub critical: bool,
    pub cis: &'static [CisControl],
    pub remediation: &'static str,
}

/// What a rule returns.
#[derive(Debug, Clone)]
pub struct Outcome {
    pub status: Status,
    pub evidence: String,
}

impl Outcome {
    pub fn pass(e: impl Into<String>) -> Self {
        Self {
            status: Status::Pass,
            evidence: e.into(),
        }
    }
    pub fn fail(e: impl Into<String>) -> Self {
        Self {
            status: Status::Fail,
            evidence: e.into(),
        }
    }
    pub fn warn(e: impl Into<String>) -> Self {
        Self {
            status: Status::Warn,
            evidence: e.into(),
        }
    }
    pub fn na(e: impl Into<String>) -> Self {
        Self {
            status: Status::NotApplicable,
            evidence: e.into(),
        }
    }
}

/// One pluggable hardening rule.
pub trait Rule: Send + Sync {
    fn meta(&self) -> &'static RuleMeta;
    fn evaluate(&self, ctx: &Context) -> Outcome;
}

/// A named, pluggable set of rules selected with `--profile`.
pub trait Ruleset: Send + Sync {
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn rules(&self) -> Vec<Box<dyn Rule>>;
}

/// One evaluated rule in the report.
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub status: Status,
    pub critical: bool,
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    pub cis: Vec<CisControl>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub pass: usize,
    pub fail: usize,
    pub warn: usize,
    pub not_applicable: usize,
    pub critical_fail: usize,
}

/// What was inspected, for traceability.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Inspected {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serve_pid: Option<u32>,
    pub agent_pids: Vec<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api: Option<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HardeningReport {
    pub schema_version: u32,
    pub tachyk_version: String,
    pub profile: String,
    pub benchmark: &'static str,
    pub fail_on: String,
    pub healthy: bool,
    pub summary: Summary,
    pub inspected: Inspected,
    pub findings: Vec<Finding>,
}

// ---------------------------------------------------------------------------
// Observed state
// ---------------------------------------------------------------------------

/// A local tachyk process discovered through `/proc`.
#[derive(Debug, Clone, Default)]
pub struct ProcessInfo {
    pub pid: u32,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub cwd: PathBuf,
    pub uid: u32,
    pub status: BTreeMap<String, String>,
    /// False when /proc/<pid>/cwd is unreadable (hardened processes).
    pub cwd_known: bool,
}

impl ProcessInfo {
    /// Value of `--flag value` or `--flag=value`, falling back to the clap env variable.
    pub fn opt(&self, flag: &str, env: Option<&str>) -> Option<String> {
        let long = format!("--{flag}");
        let mut iter = self.args.iter();
        while let Some(a) = iter.next() {
            if *a == long {
                return iter.next().cloned();
            }
            if let Some(v) = a.strip_prefix(&long).and_then(|r| r.strip_prefix('=')) {
                return Some(v.to_string());
            }
        }
        env.and_then(|e| self.env.get(e).cloned())
            .filter(|v| !v.is_empty())
    }

    /// Whether a boolean `--flag` is set (`--flag=true`, or its env variable is truthy).
    pub fn flag(&self, flag: &str, env: Option<&str>) -> bool {
        let long = format!("--{flag}");
        for a in &self.args {
            if *a == long {
                return true;
            }
            if let Some(v) = a.strip_prefix(&long).and_then(|r| r.strip_prefix('=')) {
                return matches!(v, "true" | "1" | "yes");
            }
        }
        env.and_then(|e| self.env.get(e))
            .is_some_and(|v| matches!(v.trim(), "true" | "1" | "yes"))
    }

    pub fn subcommand(&self) -> Option<&str> {
        // Global options such as --data-dir may precede the subcommand.
        const GLOBAL_WITH_VALUE: &[&str] = &[
            "--data-dir",
            "--addr",
            "--tls-ca",
            "--tls-cert",
            "--tls-key",
            "--tls-server-name",
        ];
        let mut skip_value = false;
        for a in self.args.iter().skip(1) {
            if skip_value {
                skip_value = false;
                continue;
            }
            if a.starts_with('-') {
                skip_value = GLOBAL_WITH_VALUE.contains(&a.as_str());
                continue;
            }
            return Some(a.as_str());
        }
        None
    }

    fn resolve(&self, p: &str) -> PathBuf {
        let path = PathBuf::from(p);
        if path.is_absolute() {
            path
        } else {
            self.cwd.join(path)
        }
    }

    fn raw_data_dir(&self) -> String {
        self.opt("data-dir", Some("TACHYK_DATA_DIR"))
            .unwrap_or_else(|| "./.tachyk-data".to_string())
    }

    pub fn data_dir(&self) -> PathBuf {
        self.resolve(&self.raw_data_dir())
    }

    /// Whether the data directory of this process can be located on disk.
    fn data_dir_locatable(&self) -> bool {
        self.cwd_known || Path::new(&self.raw_data_dir()).is_absolute()
    }

    fn status_num(&self, key: &str) -> Option<u64> {
        self.status.get(key).and_then(|v| v.trim().parse().ok())
    }
}

/// Result of one unauthenticated HTTP probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Probe {
    Status(u16),
    Unreachable(String),
}

#[derive(Debug, Clone, Default)]
pub struct ApiObservation {
    pub base: String,
    pub host: String,
    pub port: u16,
    /// Plain HTTP `GET /version`.
    pub plaintext_version: Option<Probe>,
    /// Unauthenticated `GET /api/v1/namespaces` over HTTPS (certificate verified).
    pub anonymous_https: Option<Probe>,
    /// Set when the endpoint completed a TLS handshake but its certificate is not trusted by
    /// the cluster CA or the system roots; holds the verification error.
    pub untrusted_tls: Option<String>,
    /// Unauthenticated `GET /api/v1/namespaces` over plain HTTP.
    pub anonymous_http: Option<Probe>,
    /// `/metrics` body, if readable.
    pub metrics: Option<String>,
    /// Objects listed from the API, keyed by path; `Err` holds the reason.
    pub lists: BTreeMap<String, Result<Vec<Value>, String>>,
}

/// Everything the rules inspect.
#[derive(Debug, Default)]
pub struct Context {
    pub data_dir: Option<PathBuf>,
    pub serve: Option<ProcessInfo>,
    pub agents: Vec<ProcessInfo>,
    pub api: Option<ApiObservation>,
    pub notes: Vec<String>,
}

fn same_dir(a: &Path, b: &Path) -> bool {
    let ca = fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let cb = fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    ca == cb
}

fn read_processes() -> Vec<ProcessInfo> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let base = entry.path();
        let Ok(raw) = fs::read(base.join("cmdline")) else {
            continue;
        };
        let args: Vec<String> = raw
            .split(|b| *b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        let Some(argv0) = args.first() else { continue };
        let name = Path::new(argv0)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name != "tachyk" && !name.starts_with("tachyk-v") {
            continue;
        }
        let env = fs::read(base.join("environ"))
            .map(|raw| {
                raw.split(|b| *b == 0)
                    .filter_map(|kv| {
                        let s = String::from_utf8_lossy(kv);
                        s.split_once('=')
                            .map(|(k, v)| (k.to_string(), v.to_string()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Hardened processes (--no-dumpable, Landlock) make /proc/<pid>/cwd unreadable for
        // non-root users. Relative paths are then resolved against the doctor's own working
        // directory, which matches when doctor runs from the directory used to start serve.
        let cwd_known = fs::read_link(base.join("cwd")).ok();
        let cwd = cwd_known.clone().unwrap_or_else(|| PathBuf::from("/"));
        let uid = fs::metadata(&base).map(|m| m.uid()).unwrap_or(u32::MAX);
        let status = fs::read_to_string(base.join("status"))
            .map(|s| {
                s.lines()
                    .filter_map(|l| l.split_once(':'))
                    .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                    .collect()
            })
            .unwrap_or_default();
        out.push(ProcessInfo {
            pid,
            args,
            env,
            cwd,
            uid,
            status,
            cwd_known: cwd_known.is_some(),
        });
    }
    out
}

fn split_host_port(addr: &str, default_port: u16) -> Option<(String, u16)> {
    let addr = addr.trim();
    if addr.starts_with("unix://") {
        return None;
    }
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Some((sa.ip().to_string(), sa.port()));
    }
    if let Some((h, p)) = addr.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Some((h.trim_matches(['[', ']']).to_string(), port));
    }
    if addr.contains('/') {
        return None;
    }
    Some((addr.to_string(), default_port))
}

fn is_loopback_host(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    host.parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Connect target for a bind address: wildcard binds are probed on loopback.
fn probe_host(host: &str) -> String {
    match host {
        "0.0.0.0" | "" | "*" => "127.0.0.1".to_string(),
        "::" => "::1".to_string(),
        h => h.to_string(),
    }
}

fn tcp_exchange(host: &str, port: u16, request: &[u8]) -> Result<Vec<u8>, String> {
    use std::io::{Read, Write};
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let target = format!("{host_part}:{port}");
    let addr = target
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .next()
        .ok_or_else(|| "no address".to_string())?;
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    stream.write_all(request).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 4 * 1024 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    Ok(buf)
}

fn http_status(buf: &[u8]) -> Option<u16> {
    let head = String::from_utf8_lossy(&buf[..buf.len().min(64)]);
    let mut parts = head.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

fn plain_get(host: &str, port: u16, path: &str) -> Probe {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    match tcp_exchange(host, port, req.as_bytes()) {
        Ok(buf) => match http_status(&buf) {
            Some(code) => Probe::Status(code),
            None => Probe::Unreachable("no plain HTTP response".to_string()),
        },
        Err(e) => Probe::Unreachable(e),
    }
}

async fn https_get(client: &reqwest::Client, base: &str, path: &str) -> (Probe, Option<String>) {
    match client.get(format!("{base}{path}")).send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            let body = resp.text().await.ok();
            (Probe::Status(code), body)
        }
        Err(e) => (Probe::Unreachable(e.to_string()), None),
    }
}

const LIST_PATHS: &[&str] = &[
    "/api/v1/namespaces",
    "/apis/networking.k8s.io/v1/networkpolicies",
    "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
    "/apis/rbac.authorization.k8s.io/v1/rolebindings",
    "/apis/rbac.authorization.k8s.io/v1/clusterroles",
    "/apis/rbac.authorization.k8s.io/v1/roles",
    "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
    "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
];

async fn list_items(
    client: &reqwest::Client,
    base: &str,
    path: &str,
    token: Option<&str>,
) -> Result<Vec<Value>, String> {
    let mut req = client.get(format!("{base}{path}"));
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    let code = resp.status().as_u16();
    if code != 200 {
        return Err(format!("HTTP {code}"));
    }
    let v: Value = resp.json().await.map_err(|e| e.to_string())?;
    Ok(v.get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

/// HTTPS client that verifies the API certificate against the system roots and, when
/// available, the cluster CA. Certificate verification is never disabled, so the static
/// token used for read-only lists is only sent to an authenticated endpoint.
fn verified_client(ca: Option<&Path>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(5));
    if let Some(ca) = ca {
        let pem = fs::read(ca).map_err(|e| format!("read {}: {e}", ca.display()))?;
        for cert in reqwest::Certificate::from_pem_bundle(&pem)
            .map_err(|e| format!("parse {}: {e}", ca.display()))?
        {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder.build().map_err(|e| e.to_string())
}

/// True when the error chain of a failed request reports an untrusted server certificate.
fn is_certificate_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        let text = e.to_string().to_ascii_lowercase();
        if text.contains("certificate") || text.contains("unknownissuer") {
            return true;
        }
        cur = e.source();
    }
    false
}

/// Innermost error message of a failed request (for example "invalid peer certificate: UnknownIssuer").
fn root_cause(err: &(dyn std::error::Error + 'static)) -> String {
    let mut cur = err;
    while let Some(next) = cur.source() {
        cur = next;
    }
    cur.to_string()
}

async fn observe_api(
    host: &str,
    port: u16,
    explicit: Option<&str>,
    token: Option<&str>,
    ca: Option<&Path>,
) -> ApiObservation {
    let ph = probe_host(host);
    let host_hdr = if ph.contains(':') {
        format!("[{ph}]")
    } else {
        ph.clone()
    };
    let mut obs = ApiObservation {
        host: host.to_string(),
        port,
        ..Default::default()
    };
    obs.plaintext_version = Some(plain_get(&ph, port, "/version"));
    obs.anonymous_http = Some(plain_get(&ph, port, "/api/v1/namespaces"));

    let tls_client = verified_client(ca);
    let https_base = format!("https://{host_hdr}:{port}");
    let http_base = format!("http://{host_hdr}:{port}");
    let mut list_base: Option<(String, bool)> = None;
    if let Ok(client) = &tls_client {
        let probe = match client
            .get(format!("{https_base}/api/v1/namespaces"))
            .send()
            .await
        {
            Ok(resp) => Probe::Status(resp.status().as_u16()),
            Err(e) => {
                if is_certificate_error(&e) {
                    obs.untrusted_tls = Some(root_cause(&e));
                }
                Probe::Unreachable(e.to_string())
            }
        };
        if matches!(probe, Probe::Status(_)) {
            list_base = Some((https_base.clone(), true));
        }
        obs.anonymous_https = Some(probe);
    }
    if list_base.is_none() && matches!(obs.anonymous_http, Some(Probe::Status(_))) {
        list_base = Some((http_base.clone(), false));
    }
    obs.base = explicit
        .map(|s| s.trim_end_matches('/').to_string())
        .unwrap_or_else(|| match &list_base {
            Some((b, _)) => b.clone(),
            None => https_base.clone(),
        });

    if let Ok(client) = &tls_client {
        let (p, body) = https_get(client, &https_base, "/metrics").await;
        if p == Probe::Status(200) {
            obs.metrics = body;
        }
    }
    if obs.metrics.is_none() {
        let req = format!("GET /metrics HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
        if let Ok(buf) = tcp_exchange(&ph, port, req.as_bytes())
            && http_status(&buf) == Some(200)
        {
            obs.metrics = Some(String::from_utf8_lossy(&buf).into_owned());
        }
    }

    if let Some((base, tls)) = list_base {
        let plain_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build();
        for path in LIST_PATHS {
            let result = if tls {
                match &tls_client {
                    Ok(c) => list_items(c, &base, path, token).await,
                    Err(e) => Err(e.to_string()),
                }
            } else {
                match &plain_client {
                    Ok(c) => list_items(c, &base, path, token).await,
                    Err(e) => Err(e.to_string()),
                }
            };
            obs.lists.insert((*path).to_string(), result);
        }
    }
    obs
}

/// Options that influence state collection.
#[derive(Debug, Clone, Default)]
pub struct CollectOptions {
    pub data_dir: Option<PathBuf>,
    pub api: Option<String>,
    /// CA bundle that signs the API serving certificate (defaults to `<pki>/ca.crt`).
    pub tls_ca: Option<PathBuf>,
}

/// Discovers the local tachyk processes, data directory, and API endpoint and probes them.
pub async fn collect(opts: &CollectOptions) -> Context {
    let mut ctx = Context::default();
    let procs = read_processes();
    let serves: Vec<ProcessInfo> = procs
        .iter()
        .filter(|p| p.subcommand() == Some("serve"))
        .cloned()
        .collect();
    let agents: Vec<ProcessInfo> = procs
        .iter()
        .filter(|p| p.subcommand() == Some("agent"))
        .cloned()
        .collect();

    let explicit_dir = opts.data_dir.clone();
    let mut unlocatable: Option<ProcessInfo> = None;
    let serve = if let Some(dir) = &explicit_dir {
        let matched = serves
            .iter()
            .find(|p| p.data_dir_locatable() && same_dir(&p.data_dir(), dir))
            .cloned();
        if matched.is_none() {
            // A hardened serve process hides /proc/<pid>/cwd. If it uses a relative data
            // directory and is the only serve process, associate it when the directory names match.
            let hidden: Vec<&ProcessInfo> =
                serves.iter().filter(|p| !p.data_dir_locatable()).collect();
            let api_port = opts.api.as_deref().and_then(api_port_of);
            let port_match: Vec<&ProcessInfo> = hidden
                .iter()
                .copied()
                .filter(|p| api_port.is_some() && k8s_bind(p).map(|(_, port)| port) == api_port)
                .collect();
            if port_match.len() == 1 {
                unlocatable = port_match.first().map(|p| (*p).clone());
            } else if serves.len() == 1
                && hidden.len() == 1
                && Path::new(&hidden[0].raw_data_dir()).file_name() == dir.file_name()
            {
                unlocatable = hidden.first().map(|p| (*p).clone());
            }
        }
        matched.or_else(|| unlocatable.clone())
    } else if serves.len() == 1 {
        serves.first().cloned()
    } else {
        if serves.len() > 1 {
            ctx.notes.push(format!(
                "{} tachyk serve processes found; pass --data-dir to select one",
                serves.len()
            ));
        }
        None
    };
    if let (Some(p), Some(dir)) = (unlocatable.as_mut(), explicit_dir.as_ref()) {
        // Infer the hidden working directory from the known data directory.
        let raw = p.raw_data_dir();
        let rel = Path::new(&raw);
        let mut base = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
        let mut ok = true;
        for comp in rel.components().rev() {
            match comp {
                std::path::Component::CurDir => {}
                std::path::Component::Normal(c) if base.file_name() == Some(c) => {
                    base.pop();
                }
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && !rel.is_absolute() {
            p.cwd = base;
        } else if let Some(parent) = dir.parent() {
            p.cwd = parent.to_path_buf();
        }
    }
    if unlocatable.is_some() {
        ctx.notes.push(
            "the tachyk serve process hides its working directory (hardened process) and uses a relative --data-dir; it was matched by directory name or --api port. Start serve with an absolute --data-dir for an exact match"
                .to_string(),
        );
    }
    if explicit_dir.is_some() && serve.is_none() && !serves.is_empty() {
        ctx.notes.push(
            "no local tachyk serve process uses the given --data-dir; process settings are not evaluated"
                .to_string(),
        );
    }
    if explicit_dir.is_none() && serves.is_empty() {
        ctx.notes.push(
            "no local tachyk serve process found; process settings are not evaluated".to_string(),
        );
    }

    ctx.data_dir = explicit_dir.or_else(|| serve.as_ref().map(ProcessInfo::data_dir));
    if let Some(dir) = &ctx.data_dir
        && dir.join("store").is_dir()
        && !dir.join("wal.log").exists()
    {
        // tachyk dev keeps the store in <data-dir>/store.
        ctx.data_dir = Some(dir.join("store"));
    }
    ctx.agents = agents;
    ctx.serve = unlocatable.clone().or(serve);

    let endpoint = if let Some(api) = &opts.api {
        let trimmed = api.trim().trim_end_matches('/');
        let without_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);
        let hostport = without_scheme.split('/').next().unwrap_or(without_scheme);
        split_host_port(hostport, 6443)
    } else {
        ctx.serve
            .as_ref()
            .and_then(|s| s.opt("k8s-http", None))
            .and_then(|a| split_host_port(&a, 6443))
    };
    if let Some((host, port)) = endpoint {
        // When the API requires authentication, use the first static token from the local
        // serve command line (readable only by the same user or root) for read-only lists.
        let token = ctx.serve.as_ref().and_then(first_static_token);
        let ca = opts.tls_ca.clone().or_else(|| {
            pki_dir(&ctx)
                .map(|p| p.join("ca.crt"))
                .filter(|p| p.is_file())
        });
        let api = observe_api(
            &host,
            port,
            opts.api.as_deref(),
            token.as_deref(),
            ca.as_deref(),
        )
        .await;
        if let Some(err) = &api.untrusted_tls {
            ctx.notes.push(format!(
                "the API serving certificate on port {port} is not trusted ({err}); pass --tls-ca <file> with the CA that signed it to run the HTTPS checks"
            ));
        }
        ctx.api = Some(api);
    } else if ctx.serve.is_some() {
        ctx.notes.push(
            "the tachyk serve process has no --k8s-http listener and no --api was given"
                .to_string(),
        );
    }
    ctx
}

// ---------------------------------------------------------------------------
// Helpers for rules
// ---------------------------------------------------------------------------

fn mode_of(path: &Path) -> Option<u32> {
    fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o7777)
}

fn fmt_mode(mode: u32) -> String {
    format!("{mode:04o}")
}

/// True when `mode` grants no permission outside `allowed`.
fn within(mode: u32, allowed: u32) -> bool {
    mode & 0o777 & !allowed == 0
}

fn store_dir(ctx: &Context) -> Option<&Path> {
    ctx.data_dir.as_deref().filter(|d| d.is_dir())
}

/// Directory that holds `pki/` (the dev layout keeps it next to `store/`).
fn pki_dir(ctx: &Context) -> Option<PathBuf> {
    let dir = ctx.data_dir.as_deref()?;
    let direct = dir.join("pki");
    if direct.is_dir() {
        return Some(direct);
    }
    if dir.file_name().is_some_and(|n| n == "store")
        && let Some(parent) = dir.parent()
        && parent.join("pki").is_dir()
    {
        return Some(parent.join("pki"));
    }
    None
}

fn list_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(list_files(&p));
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn metric_value(metrics: &str, name: &str, component: &str) -> Option<f64> {
    let needle = format!("{name}{{component=\"{component}\"}}");
    metrics.lines().find_map(|l| {
        l.strip_prefix(&needle)
            .and_then(|rest| rest.trim().parse::<f64>().ok())
    })
}

/// First static token configured with --k8s-token (token=subject pairs, comma-separated).
fn first_static_token(serve: &ProcessInfo) -> Option<String> {
    let mut iter = serve.args.iter();
    let mut values = Vec::new();
    while let Some(a) = iter.next() {
        if a == "--k8s-token" {
            if let Some(v) = iter.next() {
                values.push(v.clone());
            }
        } else if let Some(v) = a.strip_prefix("--k8s-token=") {
            values.push(v.to_string());
        }
    }
    let from_args = values
        .iter()
        .flat_map(|v| v.split(','))
        .filter_map(|pair| pair.split_once('='))
        .map(|(t, _)| t.trim().to_string())
        .find(|t| !t.is_empty());
    if from_args.is_some() {
        return from_args;
    }
    // Tokens loaded from --k8s-token-file or TACHYK_K8S_TOKENS are not on the command line.
    let mut contents = Vec::new();
    if let Some(path) = serve.opt("k8s-token-file", None) {
        let path = if Path::new(&path).is_absolute() {
            PathBuf::from(&path)
        } else {
            serve.cwd.join(&path)
        };
        if let Ok(content) = fs::read_to_string(&path) {
            contents.push(content);
        }
    }
    if let Some(env) = serve.env.get("TACHYK_K8S_TOKENS") {
        contents.push(env.clone());
    }
    contents
        .iter()
        .flat_map(|v| v.split([',', '\n', '\r']))
        .filter_map(|pair| pair.split_once('='))
        .map(|(t, _)| t.trim().to_string())
        .find(|t| !t.is_empty())
}

fn api_port_of(api: &str) -> Option<u16> {
    let trimmed = api.trim().trim_end_matches('/');
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let hostport = without_scheme.split('/').next().unwrap_or(without_scheme);
    split_host_port(hostport, 6443).map(|(_, p)| p)
}

fn serve_missing() -> Outcome {
    Outcome::na(
        "no matching local tachyk serve process found; run on the control-plane host or pass --data-dir",
    )
}

fn auth_enabled(serve: &ProcessInfo) -> Vec<&'static str> {
    let mut why = Vec::new();
    if serve.flag("rbac", None) {
        why.push("--rbac");
    }
    if serve
        .opt("oidc-issuer-url", Some("TACHYK_OIDC_ISSUER_URL"))
        .is_some()
    {
        why.push("--oidc-issuer-url");
    }
    why
}

fn k8s_bind(serve: &ProcessInfo) -> Option<(String, u16)> {
    serve
        .opt("k8s-http", None)
        .and_then(|a| split_host_port(&a, 6443))
}

fn anonymous_probe(ctx: &Context) -> Option<(u16, &'static str)> {
    let api = ctx.api.as_ref()?;
    if let Some(Probe::Status(c)) = api.anonymous_https {
        return Some((c, "https"));
    }
    if let Some(Probe::Status(c)) = api.anonymous_http {
        return Some((c, "http"));
    }
    None
}

fn list_of<'a>(ctx: &'a Context, path: &str) -> Option<&'a Result<Vec<Value>, String>> {
    ctx.api.as_ref().and_then(|a| a.lists.get(path))
}

fn resolve_from(serve: &ProcessInfo, p: &str) -> PathBuf {
    serve.resolve(p)
}

// ---------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------

struct DataDirPermissions;
static DATA_DIR_PERMISSIONS: RuleMeta = RuleMeta {
    id: "hardening.files.data-dir-permissions",
    title: "Cluster state directory is not accessible by group or others",
    critical: true,
    cis: &[cis_eq(
        "1.1.11",
        "Ensure that the etcd data directory permissions are set to 700 or more restrictive",
        "tachyk has no etcd; cluster state, including Secrets, is persisted in the WAL and snapshots in the data directory, so the data directory takes the role of the etcd data directory",
    )],
    remediation: "chmod 0700 <data-dir> (the systemd unit uses StateDirectoryMode=0750)",
};
impl Rule for DataDirPermissions {
    fn meta(&self) -> &'static RuleMeta {
        &DATA_DIR_PERMISSIONS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(dir) = store_dir(ctx) else {
            return Outcome::na("data directory not found; pass --data-dir <path>");
        };
        let Some(mode) = mode_of(dir) else {
            return Outcome::warn(format!("cannot stat {}", dir.display()));
        };
        let exposed_files: Vec<String> = ["wal.log", "snapshot.bin"]
            .iter()
            .map(|f| dir.join(f))
            .filter(|p| p.is_file())
            .filter(|p| mode_of(p).is_some_and(|m| m & 0o077 != 0))
            .map(|p| {
                format!(
                    "{} {}",
                    p.file_name()
                        .map(|n| n.to_string_lossy())
                        .unwrap_or_default(),
                    fmt_mode(mode_of(&p).unwrap_or(0))
                )
            })
            .collect();
        let exposed_files = if mode & 0o077 == 0 {
            Vec::new()
        } else {
            exposed_files
        };
        let evidence = format!(
            "{} has mode {}{}",
            dir.display(),
            fmt_mode(mode),
            if exposed_files.is_empty() {
                String::new()
            } else {
                format!(
                    "; state files readable by group or others: {}",
                    exposed_files.join(", ")
                )
            }
        );
        if within(mode, 0o700) {
            Outcome::pass(evidence)
        } else if mode & 0o007 == 0 {
            // Group access only, as with the systemd StateDirectoryMode=0750.
            Outcome::warn(evidence)
        } else {
            Outcome::fail(evidence)
        }
    }
}

struct PkiKeyPermissions;
static PKI_KEY_PERMISSIONS: RuleMeta = RuleMeta {
    id: "hardening.files.pki-key-permissions",
    title: "Private key files are readable only by their owner",
    critical: true,
    cis: &[cis_eq(
        "1.1.21",
        "Ensure that the Kubernetes PKI key file permissions are set to 600",
        "tachyk keeps its cluster CA, server, and client private keys and SPIFFE keys under the data directory instead of /etc/kubernetes/pki",
    )],
    remediation: "chmod 0600 on every *.key file in <data-dir>/pki and <data-dir>/spiffe",
};
impl Rule for PkiKeyPermissions {
    fn meta(&self) -> &'static RuleMeta {
        &PKI_KEY_PERMISSIONS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(dir) = store_dir(ctx) else {
            return Outcome::na("data directory not found; pass --data-dir <path>");
        };
        let mut keys: Vec<PathBuf> = Vec::new();
        if let Some(pki) = pki_dir(ctx) {
            keys.extend(list_files(&pki));
        }
        let spiffe = dir.join("spiffe");
        if spiffe.is_dir() {
            keys.extend(list_files(&spiffe));
        }
        keys.retain(|p| p.extension().is_some_and(|e| e == "key"));
        if keys.is_empty() {
            return Outcome::na(format!(
                "no private key files found under {}",
                dir.display()
            ));
        }
        let bad: Vec<String> = keys
            .iter()
            .filter_map(|p| {
                let m = mode_of(p)?;
                (!within(m, 0o600)).then(|| format!("{} {}", rel_to(dir, p), fmt_mode(m)))
            })
            .collect();
        if bad.is_empty() {
            Outcome::pass(format!(
                "{} private key files, all 0600 or more restrictive",
                keys.len()
            ))
        } else {
            Outcome::fail(format!(
                "private keys accessible by group or others: {}",
                bad.join(", ")
            ))
        }
    }
}

fn rel_to(base: &Path, p: &Path) -> String {
    if let Ok(r) = p.strip_prefix(base) {
        return r.display().to_string();
    }
    if let Some(parent) = base.parent()
        && let Ok(r) = p.strip_prefix(parent)
    {
        return r.display().to_string();
    }
    p.display().to_string()
}

struct PkiCertPermissions;
static PKI_CERT_PERMISSIONS: RuleMeta = RuleMeta {
    id: "hardening.files.pki-cert-permissions",
    title: "Certificate files are not writable by group or others",
    critical: false,
    cis: &[cis_eq(
        "1.1.20",
        "Ensure that the Kubernetes PKI certificate file permissions are set to 644 or more restrictive",
        "tachyk keeps its certificates under <data-dir>/pki instead of /etc/kubernetes/pki",
    )],
    remediation: "chmod 0644 or 0600 on *.crt files in <data-dir>/pki",
};
impl Rule for PkiCertPermissions {
    fn meta(&self) -> &'static RuleMeta {
        &PKI_CERT_PERMISSIONS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(pki) = pki_dir(ctx) else {
            return Outcome::na("no PKI directory found");
        };
        let certs: Vec<PathBuf> = list_files(&pki)
            .into_iter()
            .filter(|p| p.extension().is_some_and(|e| e == "crt" || e == "pem"))
            .collect();
        if certs.is_empty() {
            return Outcome::na(format!("no certificates in {}", pki.display()));
        }
        let bad: Vec<String> = certs
            .iter()
            .filter_map(|p| {
                let m = mode_of(p)?;
                (!within(m, 0o644)).then(|| {
                    format!(
                        "{} {}",
                        p.file_name()
                            .map(|n| n.to_string_lossy())
                            .unwrap_or_default(),
                        fmt_mode(m)
                    )
                })
            })
            .collect();
        if bad.is_empty() {
            Outcome::pass(format!(
                "{} certificates, none writable by group or others",
                certs.len()
            ))
        } else {
            Outcome::fail(format!(
                "certificates writable by group or others: {}",
                bad.join(", ")
            ))
        }
    }
}

struct KeyOwnership;
static KEY_OWNERSHIP: RuleMeta = RuleMeta {
    id: "hardening.files.key-ownership",
    title: "PKI files are owned by the control-plane user or root and not writable by others",
    critical: false,
    cis: &[cis_eq(
        "1.1.19",
        "Ensure that the Kubernetes PKI directory and file ownership is set to root:root",
        "tachyk often runs as an unprivileged dynamic user (systemd DynamicUser=yes), so PKI files must be owned by that service user or by root rather than literally root:root",
    )],
    remediation: "chown the PKI files to the user that runs tachyk serve (or root) and remove group/other write bits",
};
impl Rule for KeyOwnership {
    fn meta(&self) -> &'static RuleMeta {
        &KEY_OWNERSHIP
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(pki) = pki_dir(ctx) else {
            return Outcome::na("no PKI directory found");
        };
        let serve_uid = ctx.serve.as_ref().map(|s| s.uid);
        let mut bad = Vec::new();
        let mut checked = 0;
        let mut paths = list_files(&pki);
        paths.push(pki.clone());
        for p in paths {
            let Ok(md) = fs::metadata(&p) else { continue };
            checked += 1;
            let owner_ok = md.uid() == 0 || serve_uid.is_none_or(|u| md.uid() == u);
            let writable = md.permissions().mode() & 0o022 != 0;
            if !owner_ok || writable {
                bad.push(format!(
                    "{} uid={} mode={}",
                    p.file_name()
                        .map(|n| n.to_string_lossy())
                        .unwrap_or_default(),
                    md.uid(),
                    fmt_mode(md.permissions().mode() & 0o7777)
                ));
            }
        }
        let owner_desc = match serve_uid {
            Some(u) => format!("serve process uid {u}"),
            None => "any owner (serve process not found)".to_string(),
        };
        if bad.is_empty() {
            Outcome::pass(format!(
                "{checked} PKI entries owned by root or {owner_desc}, none group/other writable"
            ))
        } else {
            Outcome::fail(format!(
                "unexpected owner or writable PKI entries (expected root or {owner_desc}): {}",
                bad.join(", ")
            ))
        }
    }
}

struct KubeconfigPermissions;
static KUBECONFIG_PERMISSIONS: RuleMeta = RuleMeta {
    id: "hardening.files.kubeconfig-permissions",
    title: "Administrative kubeconfig is readable only by its owner",
    critical: true,
    cis: &[cis_eq(
        "1.1.13",
        "Ensure that the default administrative credential file permissions are set to 600",
        "tachyk does not write admin.conf; tachyk dev writes <data-dir>/kubeconfig.yaml containing the admin client key",
    )],
    remediation: "chmod 0600 <data-dir>/kubeconfig.yaml",
};
impl Rule for KubeconfigPermissions {
    fn meta(&self) -> &'static RuleMeta {
        &KUBECONFIG_PERMISSIONS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(dir) = ctx.data_dir.as_deref() else {
            return Outcome::na("data directory not found; pass --data-dir <path>");
        };
        let mut candidates = vec![dir.join("kubeconfig.yaml")];
        if let Some(parent) = dir.parent() {
            candidates.push(parent.join("kubeconfig.yaml"));
        }
        let found: Vec<PathBuf> = candidates.into_iter().filter(|p| p.is_file()).collect();
        if found.is_empty() {
            return Outcome::na("no kubeconfig.yaml in the data directory");
        }
        let bad: Vec<String> = found
            .iter()
            .filter_map(|p| {
                let m = mode_of(p)?;
                (!within(m, 0o600)).then(|| format!("{} {}", p.display(), fmt_mode(m)))
            })
            .collect();
        if bad.is_empty() {
            Outcome::pass(format!(
                "{} is 0600 or more restrictive",
                found[0].display()
            ))
        } else {
            Outcome::fail(format!(
                "kubeconfig readable by group or others: {}",
                bad.join(", ")
            ))
        }
    }
}

struct AnonymousAuth;
static ANONYMOUS_AUTH: RuleMeta = RuleMeta {
    id: "hardening.auth.anonymous-requests",
    title: "Unauthenticated API requests are rejected",
    critical: true,
    cis: &[cis(
        "1.2.1",
        "Ensure that the --anonymous-auth argument is set to false",
    )],
    remediation: "start tachyk serve with --rbac (and --k8s-token-file, TACHYK_K8S_TOKENS, or OIDC), or enable OIDC, so requests without credentials receive 401",
};
impl Rule for AnonymousAuth {
    fn meta(&self) -> &'static RuleMeta {
        &ANONYMOUS_AUTH
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        if let Some((code, scheme)) = anonymous_probe(ctx) {
            let ev = format!(
                "unauthenticated GET /api/v1/namespaces over {scheme} returned HTTP {code}"
            );
            return match code {
                401 => Outcome::pass(ev),
                403 => Outcome::warn(format!(
                    "{ev}; anonymous requests are accepted as system:anonymous and only denied by authorization"
                )),
                _ => Outcome::fail(ev),
            };
        }
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let why = auth_enabled(serve);
        if why.is_empty() {
            Outcome::fail(
                "authentication is not enabled on tachyk serve (neither --rbac nor OIDC); the API could not be probed",
            )
        } else {
            Outcome::warn(format!(
                "authentication enabled via {}; the API could not be probed to confirm 401",
                why.join(", ")
            ))
        }
    }
}

struct RbacEnabled;
static RBAC_ENABLED: RuleMeta = RuleMeta {
    id: "hardening.auth.rbac",
    title: "Authorization is enabled and is not allow-all",
    critical: true,
    cis: &[
        cis_eq(
            "1.2.8",
            "Ensure that the --authorization-mode argument includes RBAC",
            "tachyk has no --authorization-mode flag; RBAC is enabled with --rbac or implicitly by OIDC",
        ),
        cis_eq(
            "1.2.6",
            "Ensure that the --authorization-mode argument is not set to AlwaysAllow",
            "without --rbac or OIDC the tachyk Kubernetes API authorizes every request",
        ),
    ],
    remediation: "start tachyk serve with --rbac and bind subjects to the built-in admin and viewer roles or Kubernetes RBAC objects",
};
impl Rule for RbacEnabled {
    fn meta(&self) -> &'static RuleMeta {
        &RBAC_ENABLED
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let why = auth_enabled(serve);
        if !why.is_empty() {
            return Outcome::pass(format!(
                "RBAC enforcement enabled via {} (pid {})",
                why.join(", "),
                serve.pid
            ));
        }
        let probe = anonymous_probe(ctx)
            .map(|(c, s)| {
                format!("; unauthenticated GET /api/v1/namespaces over {s} returned HTTP {c}")
            })
            .unwrap_or_default();
        Outcome::fail(format!(
            "tachyk serve pid {} runs without --rbac or OIDC, so requests are not authorized{probe}",
            serve.pid
        ))
    }
}

struct StaticTokens;
static STATIC_TOKENS: RuleMeta = RuleMeta {
    id: "hardening.auth.static-tokens",
    title: "Static tokens are not passed on the command line",
    critical: false,
    cis: &[cis_eq(
        "1.2.2",
        "Ensure that the --token-auth-file parameter is not set",
        "tachyk loads static tokens from --k8s-token-file or TACHYK_K8S_TOKENS; the deprecated --k8s-token argument puts them on the command line, where they are visible in /proc/<pid>/cmdline to local users",
    )],
    remediation: "replace --k8s-token with --k8s-token-file <path> (mode 0600) or TACHYK_K8S_TOKENS, or prefer OIDC or short-lived service account tokens",
};
impl Rule for StaticTokens {
    fn meta(&self) -> &'static RuleMeta {
        &STATIC_TOKENS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let count = serve
            .args
            .iter()
            .enumerate()
            .filter(|(_, a)| *a == "--k8s-token" || a.starts_with("--k8s-token="))
            .map(|(i, a)| {
                if a.starts_with("--k8s-token=") {
                    a.trim_start_matches("--k8s-token=").split(',').count()
                } else {
                    serve
                        .args
                        .get(i + 1)
                        .map(|v| v.split(',').count())
                        .unwrap_or(0)
                }
            })
            .sum::<usize>();
        if count == 0 {
            Outcome::pass("no static tokens passed with --k8s-token on the command line")
        } else {
            Outcome::warn(format!(
                "{count} static token(s) configured with --k8s-token on the command line"
            ))
        }
    }
}

struct RemoteUserHeader;
static REMOTE_USER_HEADER: RuleMeta = RuleMeta {
    id: "hardening.auth.remote-user-header",
    title: "Identity headers from clients are not trusted",
    critical: true,
    cis: &[],
    remediation: "configure --k8s-token or OIDC together with --rbac so X-Remote-User headers are ignored",
};
impl Rule for RemoteUserHeader {
    fn meta(&self) -> &'static RuleMeta {
        &REMOTE_USER_HEADER
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        if auth_enabled(serve).is_empty() {
            return Outcome::na(
                "authentication is disabled, so every request is already unauthenticated (see hardening.auth.anonymous-requests)",
            );
        }
        let tokens = serve
            .args
            .iter()
            .any(|a| a == "--k8s-token" || a.starts_with("--k8s-token="))
            || serve.opt("k8s-token-file", None).is_some()
            || serve
                .env
                .get("TACHYK_K8S_TOKENS")
                .is_some_and(|v| !v.trim().is_empty());
        let oidc = serve
            .opt("oidc-issuer-url", Some("TACHYK_OIDC_ISSUER_URL"))
            .is_some();
        if tokens || oidc {
            Outcome::pass("static tokens or OIDC configured; X-Remote-User headers are not trusted")
        } else {
            Outcome::fail(
                "--rbac without static tokens (--k8s-token-file or TACHYK_K8S_TOKENS) or OIDC trusts client-supplied X-Remote-User and X-Remote-Group headers",
            )
        }
    }
}

struct ApiTransport;
static API_TRANSPORT: RuleMeta = RuleMeta {
    id: "hardening.tls.api-transport",
    title: "The Kubernetes API does not accept plaintext HTTP",
    critical: false,
    cis: &[cis_eq(
        "1.2.24",
        "Ensure that the --tls-cert-file and --tls-private-key-file arguments are set as appropriate",
        "the tachyk Kubernetes API serves TLS with an automatically generated cluster certificate, but unless explicit TLS files are configured it also accepts plaintext HTTP on the same port",
    )],
    remediation: "bind --k8s-http to a loopback address or a trusted network and front it with TLS, or restrict plaintext access with host firewall rules",
};
impl Rule for ApiTransport {
    fn meta(&self) -> &'static RuleMeta {
        &API_TRANSPORT
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(api) = &ctx.api else {
            return Outcome::na("no Kubernetes API endpoint known; pass --api <url>");
        };
        match &api.plaintext_version {
            Some(Probe::Status(code)) => {
                let bind = ctx.serve.as_ref().and_then(k8s_bind);
                let exposed = bind.as_ref().is_some_and(|(h, _)| !is_loopback_host(h))
                    || (bind.is_none() && !is_loopback_host(&api.host));
                let ev = format!(
                    "plain HTTP GET /version on port {} returned HTTP {code}{}",
                    api.port,
                    bind.map(|(h, p)| format!(" (listener {h}:{p})"))
                        .unwrap_or_default()
                );
                if exposed {
                    Outcome::fail(format!("{ev}; the listener is reachable beyond loopback"))
                } else {
                    Outcome::warn(format!("{ev}; listener is bound to loopback"))
                }
            }
            Some(Probe::Unreachable(e)) => Outcome::pass(format!(
                "plain HTTP is not served on port {} ({e})",
                api.port
            )),
            None => Outcome::na("transport not probed"),
        }
    }
}

struct NativeMtls;
static NATIVE_MTLS: RuleMeta = RuleMeta {
    id: "hardening.tls.native-mtls",
    title: "The native tachyk API listener requires client certificates",
    critical: false,
    cis: &[cis_eq(
        "1.2.25",
        "Ensure that the --client-ca-file argument is set as appropriate",
        "tachyk has no --client-ca-file; mutual TLS for the native API listener is configured with --tls-cert, --tls-key, and --tls-client-ca",
    )],
    remediation: "start tachyk serve with --tls-cert, --tls-key, and --tls-client-ca (tachyk cert init creates them)",
};
impl Rule for NativeMtls {
    fn meta(&self) -> &'static RuleMeta {
        &NATIVE_MTLS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let ca = serve.opt("tls-client-ca", Some("TACHYK_TLS_CLIENT_CA"));
        let cert = serve.opt("tls-cert", Some("TACHYK_TLS_CERT"));
        let key = serve.opt("tls-key", Some("TACHYK_TLS_KEY"));
        match (cert, key, ca) {
            (Some(_), Some(_), Some(ca)) => {
                let p = resolve_from(serve, &ca);
                if p.is_file() {
                    Outcome::pass(format!(
                        "native listener uses mTLS with client CA {}",
                        p.display()
                    ))
                } else {
                    Outcome::fail(format!("client CA {} does not exist", p.display()))
                }
            }
            _ => Outcome::warn(
                "native listener runs without mTLS (--tls-cert, --tls-key, --tls-client-ca not all set)",
            ),
        }
    }
}

struct StrongCiphers;
static STRONG_CIPHERS: RuleMeta = RuleMeta {
    id: "hardening.tls.strong-ciphers",
    title: "TLS listeners offer only TLS 1.2 or newer",
    critical: false,
    cis: &[cis(
        "1.2.29",
        "Ensure that the API Server only makes use of Strong Cryptographic Ciphers",
    )],
    remediation: "upgrade tachyk; TLS is provided by rustls, which does not implement TLS versions older than 1.2",
};
impl Rule for StrongCiphers {
    fn meta(&self) -> &'static RuleMeta {
        &STRONG_CIPHERS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(api) = &ctx.api else {
            return Outcome::na("no Kubernetes API endpoint known; pass --api <url>");
        };
        let ph = probe_host(&api.host);
        let tls_available =
            matches!(api.anonymous_https, Some(Probe::Status(_))) || api.untrusted_tls.is_some();
        if !tls_available {
            return Outcome::na(format!(
                "TLS handshake with port {} did not succeed",
                api.port
            ));
        }
        let mut accepted_old = Vec::new();
        for (name, record) in [
            ("TLS 1.0", tls_client_hello(0x0301)),
            ("TLS 1.1", tls_client_hello(0x0302)),
        ] {
            if let Ok(buf) = tcp_exchange(&ph, api.port, &record)
                && buf.first() == Some(&0x16)
                && buf.len() >= 11
                && buf[5] == 0x02
            {
                accepted_old.push(name);
            }
        }
        if accepted_old.is_empty() {
            Outcome::pass(format!(
                "port {} completes TLS handshakes and rejects TLS 1.0 and TLS 1.1 ClientHellos",
                api.port
            ))
        } else {
            Outcome::fail(format!(
                "port {} accepted {}",
                api.port,
                accepted_old.join(", ")
            ))
        }
    }
}

/// Minimal TLS ClientHello offering only the given legacy version, used to test version rejection.
fn tls_client_hello(version: u16) -> Vec<u8> {
    let suites: [u16; 4] = [0xc02f, 0xc030, 0x002f, 0x0035];
    let mut body = Vec::new();
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(&[0x42; 32]);
    body.push(0); // session id length
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    body.push(1); // compression methods length
    body.push(0);
    let mut hs = vec![0x01];
    let len = body.len();
    hs.extend_from_slice(&[0, (len >> 8) as u8, len as u8]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16];
    rec.extend_from_slice(&version.to_be_bytes());
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[derive(Debug, Default)]
struct EncryptionState {
    key_file: Option<PathBuf>,
    config_file: Option<PathBuf>,
    first_provider: Option<String>,
    identity_present: bool,
}

fn encryption_state(serve: &ProcessInfo) -> EncryptionState {
    let mut st = EncryptionState {
        key_file: serve
            .opt(
                "secrets-encryption-key-file",
                Some("TACHYK_SECRETS_ENCRYPTION_KEY_FILE"),
            )
            .map(|p| resolve_from(serve, &p)),
        config_file: serve
            .opt(
                "encryption-provider-config",
                Some("TACHYK_ENCRYPTION_PROVIDER_CONFIG"),
            )
            .map(|p| resolve_from(serve, &p)),
        ..Default::default()
    };
    if let Some(cfg) = &st.config_file
        && let Ok(text) = fs::read_to_string(cfg)
    {
        let parsed: Option<Value> = serde_json::from_str(&text)
            .ok()
            .or_else(|| serde_saphyr::from_str::<Value>(&text).ok());
        if let Some(v) = parsed {
            let providers: Vec<&serde_json::Map<String, Value>> = v
                .get("resources")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|r| r.get("providers").and_then(Value::as_array))
                .flatten()
                .filter_map(Value::as_object)
                .collect();
            st.identity_present = providers.iter().any(|p| p.contains_key("identity"));
            st.first_provider = providers.first().and_then(|p| p.keys().next().cloned());
        } else {
            st.identity_present = text.contains("identity:");
        }
    }
    st
}

/// Scans WAL and snapshot files for stored Secrets and whether they carry an encryption envelope.
fn scan_stored_secrets(dir: &Path) -> (usize, usize) {
    let mut total = 0;
    let mut encrypted = 0;
    for name in ["wal.log", "snapshot.bin"] {
        let Ok(data) = fs::read(dir.join(name)) else {
            continue;
        };
        let needle = b"k8s/v1/secrets/";
        let mut i = 0;
        while let Some(pos) = data[i..].windows(needle.len()).position(|w| w == needle) {
            let start = i + pos;
            let window = &data[start..data.len().min(start + 4096)];
            // Only count records that look like Secret objects.
            // The key suffix "<namespace>/<name>" is followed directly by the value: a JSON
            // Secret object, or a "tachyk:enc:v1:" envelope when encryption is enabled.
            let tail = &window[needle.len().min(window.len())..];
            let head = &tail[..tail.len().min(512)];
            let enveloped = head.windows(13).any(|w| w == b"tachyk:enc:v1");
            if enveloped || window.windows(15).any(|w| w == b"\"kind\":\"Secret\"") {
                total += 1;
                if window.windows(13).any(|w| w == b"tachyk:enc:v1") {
                    encrypted += 1;
                }
            }
            i = start + needle.len();
        }
    }
    (total, encrypted)
}

struct SecretsEncryption;
static SECRETS_ENCRYPTION: RuleMeta = RuleMeta {
    id: "hardening.encryption.secrets-at-rest",
    title: "Secrets are encrypted at rest",
    critical: true,
    cis: &[cis(
        "1.2.27",
        "Ensure that the --encryption-provider-config argument is set as appropriate",
    )],
    remediation: "create a key with tachyk secrets keygen and start tachyk serve with --encryption-provider-config or --secrets-encryption-key-file",
};
impl Rule for SecretsEncryption {
    fn meta(&self) -> &'static RuleMeta {
        &SECRETS_ENCRYPTION
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let stored = store_dir(ctx).map(scan_stored_secrets);
        let stored_ev = match stored {
            Some((total, enc)) if total > 0 => {
                format!("; stored Secret records: {total}, with encryption envelope: {enc}")
            }
            Some(_) => "; no Secret records found in WAL or snapshot".to_string(),
            None => String::new(),
        };
        let Some(serve) = &ctx.serve else {
            return match stored {
                Some((total, enc)) if total > 0 && enc == 0 => {
                    Outcome::fail(format!("tachyk serve process not found{}", stored_ev))
                }
                Some((total, enc)) if total > 0 && enc == total => {
                    Outcome::pass(format!("tachyk serve process not found{}", stored_ev))
                }
                _ => serve_missing(),
            };
        };
        let st = encryption_state(serve);
        let configured = st.key_file.is_some() || st.config_file.is_some();
        if serve.flag("insecure-plaintext-secrets", None) && !configured {
            return Outcome::fail(format!(
                "--insecure-plaintext-secrets is set; Secrets are stored in plaintext at rest{stored_ev}"
            ));
        }
        let auto_key = if !configured {
            store_dir(ctx)
                .map(|d| d.join(tachyk_security::DEFAULT_AUTO_SECRETS_KEY_FILE))
                .filter(|p| p.is_file())
        } else {
            None
        };
        if !configured && auto_key.is_none() {
            return Outcome::fail(format!(
                "neither --encryption-provider-config nor --secrets-encryption-key-file is set and no default secrets.key found{stored_ev}"
            ));
        }
        if let Some((total, enc)) = stored
            && total > 0
            && enc == 0
        {
            return Outcome::fail(format!(
                "encryption is configured but stored Secrets are not enveloped{stored_ev}"
            ));
        }
        let src = st
            .config_file
            .as_ref()
            .map(|p| format!("--encryption-provider-config {}", p.display()))
            .or_else(|| {
                st.key_file
                    .as_ref()
                    .map(|p| format!("--secrets-encryption-key-file {}", p.display()))
            })
            .or_else(|| {
                auto_key
                    .as_ref()
                    .map(|p| format!("default key {}", p.display()))
            })
            .unwrap_or_default();
        Outcome::pass(format!(
            "Secrets encryption configured via {src}{stored_ev}"
        ))
    }
}

struct EncryptionProviders;
static ENCRYPTION_PROVIDERS: RuleMeta = RuleMeta {
    id: "hardening.encryption.providers",
    title: "The first encryption provider encrypts new writes",
    critical: true,
    cis: &[cis(
        "1.2.28",
        "Ensure that encryption providers are appropriately configured",
    )],
    remediation: "put an aescbc, aesgcm, secretbox, or kms provider first in the EncryptionConfiguration and remove identity after migration",
};
impl Rule for EncryptionProviders {
    fn meta(&self) -> &'static RuleMeta {
        &ENCRYPTION_PROVIDERS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let st = encryption_state(serve);
        if st.config_file.is_none() && st.key_file.is_some() {
            return Outcome::pass(
                "local KEK file configured; new Secrets are encrypted with AES-256-GCM envelope encryption",
            );
        }
        let Some(cfg) = &st.config_file else {
            return Outcome::na(
                "Secrets encryption is not configured (see hardening.encryption.secrets-at-rest)",
            );
        };
        if !cfg.is_file() {
            return Outcome::fail(format!(
                "encryption provider config {} does not exist",
                cfg.display()
            ));
        }
        match st.first_provider.as_deref() {
            Some("identity") => Outcome::fail(format!(
                "{} lists identity as the first provider, so new Secrets are written unencrypted",
                cfg.display()
            )),
            Some(p) if st.identity_present => Outcome::warn(format!(
                "{} encrypts with {p} but still allows identity reads",
                cfg.display()
            )),
            Some(p) => Outcome::pass(format!(
                "{} encrypts new writes with provider {p}",
                cfg.display()
            )),
            None => Outcome::warn(format!(
                "could not determine providers in {}",
                cfg.display()
            )),
        }
    }
}

struct EncryptionKeyPermissions;
static ENCRYPTION_KEY_PERMISSIONS: RuleMeta = RuleMeta {
    id: "hardening.files.encryption-key-permissions",
    title: "Secrets encryption key and configuration files are readable only by their owner",
    critical: true,
    cis: &[cis_eq(
        "1.1.21",
        "Ensure that the Kubernetes PKI key file permissions are set to 600",
        "tachyk stores the Secrets key-encryption key in a key file or an EncryptionConfiguration; disclosure of that file exposes all encrypted Secrets",
    )],
    remediation: "chmod 0600 on the Secrets encryption key file and EncryptionConfiguration",
};
impl Rule for EncryptionKeyPermissions {
    fn meta(&self) -> &'static RuleMeta {
        &ENCRYPTION_KEY_PERMISSIONS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let st = encryption_state(serve);
        let files: Vec<PathBuf> = [st.key_file, st.config_file]
            .into_iter()
            .flatten()
            .collect();
        if files.is_empty() {
            return Outcome::na("no Secrets encryption key or configuration file configured");
        }
        let mut bad = Vec::new();
        let mut desc = Vec::new();
        for f in &files {
            match mode_of(f) {
                Some(m) => {
                    desc.push(format!("{} {}", f.display(), fmt_mode(m)));
                    if !within(m, 0o600) {
                        bad.push(format!("{} {}", f.display(), fmt_mode(m)));
                    }
                }
                None => bad.push(format!("{} missing", f.display())),
            }
        }
        if bad.is_empty() {
            Outcome::pass(desc.join(", "))
        } else {
            Outcome::fail(format!(
                "encryption key material accessible by group or others, or missing: {}",
                bad.join(", ")
            ))
        }
    }
}

fn audit_sinks(serve: &ProcessInfo) -> Vec<String> {
    let mut sinks = Vec::new();
    if let Some(p) = serve.opt("audit-log", None) {
        sinks.push(format!("--audit-log {p}"));
    }
    for (flag, env) in [
        ("audit-webhook-url", "TACHYK_AUDIT_WEBHOOK_URL"),
        ("audit-otlp-endpoint", "TACHYK_AUDIT_OTLP_ENDPOINT"),
        ("audit-s3-bucket", "TACHYK_AUDIT_S3_BUCKET"),
    ] {
        if serve.opt(flag, Some(env)).is_some() {
            sinks.push(format!("--{flag}"));
        }
    }
    sinks
}

struct AuditEnabled;
static AUDIT_ENABLED: RuleMeta = RuleMeta {
    id: "hardening.audit.enabled",
    title: "API audit logging is enabled",
    critical: false,
    cis: &[cis_eq(
        "1.2.16",
        "Ensure that the --audit-log-path argument is set",
        "tachyk writes a JSONL security audit log with --audit-log and streams audit.k8s.io/v1 events to webhook, OTLP, or S3 sinks",
    )],
    remediation: "start tachyk serve with --audit-log <path> or an audit streaming sink (--audit-webhook-url, --audit-otlp-endpoint, --audit-s3-bucket)",
};
impl Rule for AuditEnabled {
    fn meta(&self) -> &'static RuleMeta {
        &AUDIT_ENABLED
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let sinks = audit_sinks(serve);
        if sinks.is_empty() {
            return Outcome::fail("no audit log or audit streaming sink configured");
        }
        if let Some(p) = serve.opt("audit-log", None) {
            let path = resolve_from(serve, &p);
            if !path.exists() {
                return Outcome::warn(format!(
                    "audit sinks configured ({}) but {} does not exist yet",
                    sinks.join(", "),
                    path.display()
                ));
            }
        }
        Outcome::pass(format!("audit sinks: {}", sinks.join(", ")))
    }
}

struct AuditPolicy;
static AUDIT_POLICY: RuleMeta = RuleMeta {
    id: "hardening.audit.policy",
    title: "An audit policy is configured when audit streaming is enabled",
    critical: false,
    cis: &[cis(
        "3.2.1",
        "Ensure that a minimal audit policy is created",
    )],
    remediation: "pass --audit-policy-file with an audit.k8s.io/v1 Policy that records metadata for security-relevant requests",
};
impl Rule for AuditPolicy {
    fn meta(&self) -> &'static RuleMeta {
        &AUDIT_POLICY
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let streaming = audit_sinks(serve)
            .iter()
            .any(|s| !s.starts_with("--audit-log "));
        if let Some(p) = serve.opt("audit-policy-file", Some("TACHYK_AUDIT_POLICY_FILE")) {
            let path = resolve_from(serve, &p);
            return if path.is_file() {
                Outcome::pass(format!("audit policy file {}", path.display()))
            } else {
                Outcome::fail(format!(
                    "audit policy file {} does not exist",
                    path.display()
                ))
            };
        }
        if streaming {
            Outcome::warn(
                "audit streaming uses the built-in default policy; no explicit --audit-policy-file",
            )
        } else {
            Outcome::na("audit streaming is not enabled")
        }
    }
}

struct AuditLogPermissions;
static AUDIT_LOG_PERMISSIONS: RuleMeta = RuleMeta {
    id: "hardening.files.audit-log-permissions",
    title: "The audit log file is not readable by group or others",
    critical: false,
    cis: &[],
    remediation: "chmod 0600 on the --audit-log file",
};
impl Rule for AuditLogPermissions {
    fn meta(&self) -> &'static RuleMeta {
        &AUDIT_LOG_PERMISSIONS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let Some(p) = serve.opt("audit-log", None) else {
            return Outcome::na("no --audit-log file configured");
        };
        let path = resolve_from(serve, &p);
        match mode_of(&path) {
            Some(m) if m & 0o077 == 0 => {
                Outcome::pass(format!("{} mode {}", path.display(), fmt_mode(m)))
            }
            Some(m) => Outcome::warn(format!(
                "{} mode {} is readable by group or others",
                path.display(),
                fmt_mode(m)
            )),
            None => Outcome::na(format!("{} does not exist", path.display())),
        }
    }
}

struct PodSecurity;
static POD_SECURITY: RuleMeta = RuleMeta {
    id: "hardening.admission.pod-security",
    title: "A Pod Security policy control is active",
    critical: false,
    cis: &[cis(
        "5.2.1",
        "Ensure that the cluster has at least one active policy control mechanism in place",
    )],
    remediation: "label namespaces with pod-security.kubernetes.io/enforce=baseline or restricted, or start tachyk serve with --multi-tenancy-isolation",
};
impl Rule for PodSecurity {
    fn meta(&self) -> &'static RuleMeta {
        &POD_SECURITY
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let isolation = ctx.serve.as_ref().is_some_and(|s| {
            s.flag(
                "multi-tenancy-isolation",
                Some("TACHYK_MULTI_TENANCY_ISOLATION"),
            )
        });
        if isolation {
            return Outcome::pass(
                "--multi-tenancy-isolation enforces the baseline Pod Security Standards on tenant namespaces",
            );
        }
        match list_of(ctx, "/api/v1/namespaces") {
            Some(Ok(items)) => {
                let labeled: Vec<String> = items
                    .iter()
                    .filter_map(|ns| {
                        let level = ns
                            .pointer("/metadata/labels/pod-security.kubernetes.io~1enforce")
                            .and_then(Value::as_str)?;
                        let name = ns
                            .pointer("/metadata/name")
                            .and_then(Value::as_str)
                            .unwrap_or("?");
                        Some(format!("{name}={level}"))
                    })
                    .collect();
                let enforcing: Vec<&String> = labeled
                    .iter()
                    .filter(|l| !l.ends_with("=privileged"))
                    .collect();
                if enforcing.is_empty() {
                    Outcome::warn(format!(
                        "none of {} namespaces sets pod-security.kubernetes.io/enforce to baseline or restricted, and --multi-tenancy-isolation is off",
                        items.len()
                    ))
                } else {
                    Outcome::pass(format!(
                        "Pod Security enforcement labels: {}",
                        enforcing
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                }
            }
            Some(Err(e)) => Outcome::na(format!("cannot list namespaces: {e}")),
            None => Outcome::na(
                "namespace list not available (API not reachable or authentication required)",
            ),
        }
    }
}

struct AdmissionPolicies;
static ADMISSION_POLICIES: RuleMeta = RuleMeta {
    id: "hardening.admission.policy-webhooks",
    title: "Validating admission webhooks or policies",
    critical: false,
    cis: &[],
    remediation: "add ValidatingAdmissionPolicy or ValidatingWebhookConfiguration objects for organization-specific controls",
};
impl Rule for AdmissionPolicies {
    fn meta(&self) -> &'static RuleMeta {
        &ADMISSION_POLICIES
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let wh = list_of(
            ctx,
            "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
        );
        let vp = list_of(
            ctx,
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
        );
        match (wh, vp) {
            (Some(Ok(w)), Some(Ok(p))) => {
                let ev = format!(
                    "{} ValidatingWebhookConfiguration(s), {} ValidatingAdmissionPolicy(ies)",
                    w.len(),
                    p.len()
                );
                if w.is_empty() && p.is_empty() {
                    Outcome::warn(ev)
                } else {
                    Outcome::pass(ev)
                }
            }
            (Some(Err(e)), _) | (_, Some(Err(e))) => {
                Outcome::na(format!("cannot list admission configuration: {e}"))
            }
            _ => Outcome::na(
                "admission configuration not available (API not reachable or authentication required)",
            ),
        }
    }
}

struct NetworkPolicies;
static NETWORK_POLICIES: RuleMeta = RuleMeta {
    id: "hardening.network.namespace-policies",
    title: "Namespaces are covered by NetworkPolicies",
    critical: false,
    cis: &[cis(
        "5.3.2",
        "Ensure that all Namespaces have NetworkPolicies defined",
    )],
    remediation: "create a default-deny NetworkPolicy in each namespace, or start tachyk serve with --multi-tenancy-isolation",
};
impl Rule for NetworkPolicies {
    fn meta(&self) -> &'static RuleMeta {
        &NETWORK_POLICIES
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let isolation = ctx.serve.as_ref().is_some_and(|s| {
            s.flag(
                "multi-tenancy-isolation",
                Some("TACHYK_MULTI_TENANCY_ISOLATION"),
            )
        });
        match (
            list_of(ctx, "/api/v1/namespaces"),
            list_of(ctx, "/apis/networking.k8s.io/v1/networkpolicies"),
        ) {
            (Some(Ok(nss)), Some(Ok(nps))) => {
                let covered: std::collections::BTreeSet<&str> = nps
                    .iter()
                    .filter_map(|p| p.pointer("/metadata/namespace").and_then(Value::as_str))
                    .collect();
                let missing: Vec<&str> = nss
                    .iter()
                    .filter_map(|n| n.pointer("/metadata/name").and_then(Value::as_str))
                    .filter(|n| !covered.contains(n))
                    .collect();
                if missing.is_empty() {
                    Outcome::pass(format!(
                        "all {} namespaces have at least one NetworkPolicy",
                        nss.len()
                    ))
                } else if isolation {
                    Outcome::pass(format!(
                        "--multi-tenancy-isolation enforces default-deny cross-namespace traffic; namespaces without NetworkPolicy: {}",
                        missing.join(", ")
                    ))
                } else {
                    Outcome::warn(format!(
                        "namespaces without any NetworkPolicy: {}",
                        missing.join(", ")
                    ))
                }
            }
            (Some(Err(e)), _) | (_, Some(Err(e))) => {
                Outcome::na(format!("cannot list NetworkPolicies: {e}"))
            }
            _ => Outcome::na(
                "NetworkPolicy list not available (API not reachable or authentication required)",
            ),
        }
    }
}

fn binding_subjects(b: &Value) -> Vec<String> {
    b.get("subjects")
        .and_then(Value::as_array)
        .map(|s| {
            s.iter()
                .map(|x| {
                    format!(
                        "{}:{}",
                        x.get("kind").and_then(Value::as_str).unwrap_or("?"),
                        x.get("name").and_then(Value::as_str).unwrap_or("?")
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

struct ClusterAdminBindings;
static CLUSTER_ADMIN_BINDINGS: RuleMeta = RuleMeta {
    id: "hardening.rbac.cluster-admin-bindings",
    title: "cluster-admin is not bound to anonymous or unauthenticated subjects",
    critical: true,
    cis: &[cis(
        "5.1.1",
        "Ensure that the cluster-admin role is only used where required",
    )],
    remediation: "remove cluster-admin bindings for system:anonymous, system:unauthenticated, or system:authenticated",
};
impl Rule for ClusterAdminBindings {
    fn meta(&self) -> &'static RuleMeta {
        &CLUSTER_ADMIN_BINDINGS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        match list_of(
            ctx,
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        ) {
            Some(Ok(items)) => {
                let mut admins = Vec::new();
                let mut bad = Vec::new();
                for b in items {
                    if b.pointer("/roleRef/name").and_then(Value::as_str) != Some("cluster-admin") {
                        continue;
                    }
                    let name = b
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap_or("?");
                    let subjects = binding_subjects(b);
                    if subjects.iter().any(|s| {
                        matches!(
                            s.as_str(),
                            "Group:system:anonymous"
                                | "Group:system:unauthenticated"
                                | "User:system:anonymous"
                                | "Group:system:authenticated"
                        )
                    }) {
                        bad.push(format!("{name} -> {}", subjects.join(",")));
                    }
                    admins.push(format!("{name} -> {}", subjects.join(",")));
                }
                if !bad.is_empty() {
                    Outcome::fail(format!(
                        "cluster-admin bound to broad or anonymous subjects: {}",
                        bad.join("; ")
                    ))
                } else {
                    Outcome::pass(format!(
                        "{} cluster-admin binding(s){}",
                        admins.len(),
                        if admins.is_empty() {
                            String::new()
                        } else {
                            format!(": {}", admins.join("; "))
                        }
                    ))
                }
            }
            Some(Err(e)) => Outcome::na(format!("cannot list ClusterRoleBindings: {e}")),
            None => Outcome::na(
                "ClusterRoleBinding list not available (API not reachable or authentication required)",
            ),
        }
    }
}

struct AnonymousBindings;
static ANONYMOUS_BINDINGS: RuleMeta = RuleMeta {
    id: "hardening.rbac.anonymous-bindings",
    title: "No RoleBinding grants permissions to anonymous users",
    critical: true,
    cis: &[],
    remediation: "remove RoleBindings and ClusterRoleBindings whose subjects include system:anonymous or system:unauthenticated",
};
impl Rule for AnonymousBindings {
    fn meta(&self) -> &'static RuleMeta {
        &ANONYMOUS_BINDINGS
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let crb = list_of(
            ctx,
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        );
        let rb = list_of(ctx, "/apis/rbac.authorization.k8s.io/v1/rolebindings");
        let (Some(Ok(a)), Some(Ok(b))) = (crb, rb) else {
            return Outcome::na(
                "RBAC binding lists not available (API not reachable or authentication required)",
            );
        };
        let bad: Vec<String> = a
            .iter()
            .chain(b.iter())
            .filter(|x| {
                binding_subjects(x).iter().any(|s| {
                    s.ends_with(":system:anonymous") || s.ends_with(":system:unauthenticated")
                })
            })
            .map(|x| {
                x.pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_string()
            })
            .collect();
        if bad.is_empty() {
            Outcome::pass(format!(
                "{} bindings checked, none grant access to anonymous users",
                a.len() + b.len()
            ))
        } else {
            Outcome::fail(format!(
                "bindings granting access to anonymous users: {}",
                bad.join(", ")
            ))
        }
    }
}

struct WildcardRoles;
static WILDCARD_ROLES: RuleMeta = RuleMeta {
    id: "hardening.rbac.wildcard-roles",
    title: "Roles and ClusterRoles avoid wildcard permissions",
    critical: false,
    cis: &[cis(
        "5.1.3",
        "Minimize wildcard use in Roles and ClusterRoles",
    )],
    remediation: "replace '*' in apiGroups, resources, or verbs of Roles and ClusterRoles with explicit entries",
};
impl Rule for WildcardRoles {
    fn meta(&self) -> &'static RuleMeta {
        &WILDCARD_ROLES
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let cr = list_of(ctx, "/apis/rbac.authorization.k8s.io/v1/clusterroles");
        let ro = list_of(ctx, "/apis/rbac.authorization.k8s.io/v1/roles");
        let (Some(Ok(a)), Some(Ok(b))) = (cr, ro) else {
            return Outcome::na(
                "Role and ClusterRole lists not available (API not reachable or authentication required)",
            );
        };
        let wild: Vec<String> = a
            .iter()
            .chain(b.iter())
            .filter(|role| {
                role.get("rules")
                    .and_then(Value::as_array)
                    .is_some_and(|rules| {
                        rules.iter().any(|rule| {
                            ["apiGroups", "resources", "verbs"].iter().any(|k| {
                                rule.get(*k)
                                    .and_then(Value::as_array)
                                    .is_some_and(|v| v.iter().any(|x| x.as_str() == Some("*")))
                            })
                        })
                    })
            })
            .map(|role| {
                let name = role
                    .pointer("/metadata/name")
                    .and_then(Value::as_str)
                    .unwrap_or("?");
                match role.pointer("/metadata/namespace").and_then(Value::as_str) {
                    Some(ns) => format!("{ns}/{name}"),
                    None => name.to_string(),
                }
            })
            .collect();
        if wild.is_empty() {
            Outcome::pass(format!(
                "{} Roles and ClusterRoles checked, none use wildcards",
                a.len() + b.len()
            ))
        } else {
            Outcome::warn(format!(
                "Roles or ClusterRoles using wildcards: {}",
                wild.join(", ")
            ))
        }
    }
}

struct ServeSeccomp;
static SERVE_SECCOMP: RuleMeta = RuleMeta {
    id: "hardening.sandbox.serve-seccomp",
    title: "The control-plane process runs with Seccomp-BPF filtering",
    critical: false,
    cis: &[],
    remediation: "start tachyk serve with --seccomp",
};
impl Rule for ServeSeccomp {
    fn meta(&self) -> &'static RuleMeta {
        &SERVE_SECCOMP
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let metric = ctx
            .api
            .as_ref()
            .and_then(|a| a.metrics.as_deref())
            .and_then(|m| metric_value(m, "tachyk_seccomp_enforced", "serve"));
        let proc_mode = serve.status_num("Seccomp");
        let ev = format!(
            "pid {}: /proc status Seccomp={}{}{}",
            serve.pid,
            proc_mode
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".into()),
            metric
                .map(|v| format!(", tachyk_seccomp_enforced{{component=\"serve\"}} {v}"))
                .unwrap_or_default(),
            if serve.flag("seccomp", None) {
                ", --seccomp set"
            } else {
                ", --seccomp not set"
            }
        );
        if proc_mode == Some(2) || metric == Some(1.0) {
            Outcome::pass(ev)
        } else {
            Outcome::warn(ev)
        }
    }
}

struct ServeLandlock;
static SERVE_LANDLOCK: RuleMeta = RuleMeta {
    id: "hardening.sandbox.serve-landlock",
    title: "The control-plane process runs with Landlock confinement",
    critical: false,
    cis: &[],
    remediation: "start tachyk serve with --landlock",
};
impl Rule for ServeLandlock {
    fn meta(&self) -> &'static RuleMeta {
        &SERVE_LANDLOCK
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let metric = ctx
            .api
            .as_ref()
            .and_then(|a| a.metrics.as_deref())
            .and_then(|m| metric_value(m, "tachyk_landlock_enforced", "serve"));
        let no_new_privs = serve.status_num("NoNewPrivs");
        let ev = format!(
            "pid {}: {}{}, NoNewPrivs={}",
            serve.pid,
            if serve.flag("landlock", None) {
                "--landlock set"
            } else {
                "--landlock not set"
            },
            metric
                .map(|v| format!(", tachyk_landlock_enforced{{component=\"serve\"}} {v}"))
                .unwrap_or_default(),
            no_new_privs
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unknown".into())
        );
        if metric == Some(1.0)
            || (metric.is_none() && serve.flag("landlock", None) && no_new_privs == Some(1))
        {
            Outcome::pass(ev)
        } else {
            Outcome::warn(ev)
        }
    }
}

struct ServeNoDumpable;
static SERVE_NO_DUMPABLE: RuleMeta = RuleMeta {
    id: "hardening.sandbox.serve-non-dumpable",
    title: "The control-plane process is non-dumpable",
    critical: false,
    cis: &[],
    remediation: "start tachyk serve with --no-dumpable to block ptrace and core dumps",
};
impl Rule for ServeNoDumpable {
    fn meta(&self) -> &'static RuleMeta {
        &SERVE_NO_DUMPABLE
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        if serve.flag("no-dumpable", None) {
            Outcome::pass(format!("pid {} started with --no-dumpable", serve.pid))
        } else {
            Outcome::warn(format!("pid {} started without --no-dumpable", serve.pid))
        }
    }
}

struct AgentSeccomp;
static AGENT_SECCOMP: RuleMeta = RuleMeta {
    id: "hardening.sandbox.agent-seccomp",
    title: "Node agents apply Seccomp-BPF filtering to workloads",
    critical: false,
    cis: &[cis_eq(
        "4.2.14",
        "Ensure that the --seccomp-default parameter is set to true",
        "tachyk has no kubelet; the node agent applies Seccomp-BPF filters to spawned workloads when started with --seccomp",
    )],
    remediation: "start tachyk agent with --seccomp",
};
impl Rule for AgentSeccomp {
    fn meta(&self) -> &'static RuleMeta {
        &AGENT_SECCOMP
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        if ctx.agents.is_empty() {
            return Outcome::na("no local tachyk agent process found");
        }
        let without: Vec<String> = ctx
            .agents
            .iter()
            .filter(|a| !a.flag("seccomp", None))
            .map(|a| a.pid.to_string())
            .collect();
        if without.is_empty() {
            Outcome::pass(format!(
                "{} local agent(s), all started with --seccomp",
                ctx.agents.len()
            ))
        } else {
            Outcome::warn(format!(
                "agent pid(s) without --seccomp: {}",
                without.join(", ")
            ))
        }
    }
}

struct AgentLandlock;
static AGENT_LANDLOCK: RuleMeta = RuleMeta {
    id: "hardening.sandbox.agent-landlock",
    title: "Node agents confine workloads with Landlock",
    critical: false,
    cis: &[],
    remediation: "start tachyk agent with --landlock",
};
impl Rule for AgentLandlock {
    fn meta(&self) -> &'static RuleMeta {
        &AGENT_LANDLOCK
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        if ctx.agents.is_empty() {
            return Outcome::na("no local tachyk agent process found");
        }
        let without: Vec<String> = ctx
            .agents
            .iter()
            .filter(|a| !a.flag("landlock", None))
            .map(|a| a.pid.to_string())
            .collect();
        if without.is_empty() {
            Outcome::pass(format!(
                "{} local agent(s), all started with --landlock",
                ctx.agents.len()
            ))
        } else {
            Outcome::warn(format!(
                "agent pid(s) without --landlock: {}",
                without.join(", ")
            ))
        }
    }
}

struct CertificateLifetime;
static CERTIFICATE_LIFETIME: RuleMeta = RuleMeta {
    id: "hardening.certs.lifetime",
    title: "PKI certificates are valid and not close to expiry",
    critical: false,
    cis: &[],
    remediation: "renew or rotate the certificates (tachyk cert) before they expire",
};
impl Rule for CertificateLifetime {
    fn meta(&self) -> &'static RuleMeta {
        &CERTIFICATE_LIFETIME
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(dir) = ctx.data_dir.as_deref() else {
            return Outcome::na("data directory not found; pass --data-dir <path>");
        };
        let cert_root = if pki_dir(ctx).is_some_and(|p| p.parent() != Some(dir)) {
            dir.parent().unwrap_or(dir)
        } else {
            dir
        };
        if pki_dir(ctx).is_none() {
            return Outcome::na("no PKI directory found");
        }
        let (certs, errors) = collect_certificates(cert_root);
        if !errors.is_empty() {
            return Outcome::fail(format!("unreadable certificates: {}", errors.join("; ")));
        }
        if certs.is_empty() {
            return Outcome::na("no certificates found");
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let expired: Vec<&str> = certs
            .iter()
            .filter(|c| c.not_after_unix <= now)
            .map(|c| c.file.as_str())
            .collect();
        let soon: Vec<String> = certs
            .iter()
            .filter(|c| c.not_after_unix > now && c.days_remaining < CERT_WARN_DAYS)
            .map(|c| format!("{} ({} days)", c.file, c.days_remaining))
            .collect();
        if !expired.is_empty() {
            Outcome::fail(format!("expired certificates: {}", expired.join(", ")))
        } else if !soon.is_empty() {
            Outcome::warn(format!(
                "certificates expiring in less than {CERT_WARN_DAYS} days: {}",
                soon.join(", ")
            ))
        } else {
            let min = certs.iter().map(|c| c.days_remaining).min().unwrap_or(0);
            Outcome::pass(format!(
                "{} certificates valid; earliest expiry in {min} days",
                certs.len()
            ))
        }
    }
}

struct BackupEncryption;
static BACKUP_ENCRYPTION: RuleMeta = RuleMeta {
    id: "hardening.backup.encryption",
    title: "Scheduled backups are encrypted client-side",
    critical: false,
    cis: &[],
    remediation: "set --s3-backup-encryption-key-file to a 256-bit key file with 0600 permissions",
};
impl Rule for BackupEncryption {
    fn meta(&self) -> &'static RuleMeta {
        &BACKUP_ENCRYPTION
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        if serve
            .opt("s3-backup-bucket", Some("TACHYK_S3_BACKUP_BUCKET"))
            .is_none()
        {
            return Outcome::na("scheduled S3 backups are not configured");
        }
        match serve.opt(
            "s3-backup-encryption-key-file",
            Some("TACHYK_S3_BACKUP_ENCRYPTION_KEY_FILE"),
        ) {
            Some(k) => {
                let p = resolve_from(serve, &k);
                match mode_of(&p) {
                    Some(m) if within(m, 0o600) => Outcome::pass(format!(
                        "backup encryption key {} mode {}",
                        p.display(),
                        fmt_mode(m)
                    )),
                    Some(m) => Outcome::fail(format!(
                        "backup encryption key {} mode {} is accessible by group or others",
                        p.display(),
                        fmt_mode(m)
                    )),
                    None => Outcome::fail(format!(
                        "backup encryption key {} does not exist",
                        p.display()
                    )),
                }
            }
            None => Outcome::warn(
                "scheduled S3 backups are configured without --s3-backup-encryption-key-file",
            ),
        }
    }
}

struct ApiExposure;
static API_EXPOSURE: RuleMeta = RuleMeta {
    id: "hardening.network.api-exposure",
    title: "An unauthenticated Kubernetes API is not reachable beyond loopback",
    critical: true,
    cis: &[],
    remediation: "bind --k8s-http to 127.0.0.1 or enable --rbac with tokens or OIDC before exposing the API",
};
impl Rule for ApiExposure {
    fn meta(&self) -> &'static RuleMeta {
        &API_EXPOSURE
    }
    fn evaluate(&self, ctx: &Context) -> Outcome {
        let Some(serve) = &ctx.serve else {
            return serve_missing();
        };
        let Some((host, port)) = k8s_bind(serve) else {
            return Outcome::na("the Kubernetes API listener (--k8s-http) is not enabled");
        };
        let auth = auth_enabled(serve);
        if is_loopback_host(&host) {
            Outcome::pass(format!(
                "Kubernetes API listener {host}:{port} is bound to loopback"
            ))
        } else if !auth.is_empty() {
            Outcome::pass(format!(
                "Kubernetes API listener {host}:{port} is non-loopback with authentication via {}",
                auth.join(", ")
            ))
        } else {
            Outcome::fail(format!(
                "Kubernetes API listener {host}:{port} is reachable beyond loopback without authentication"
            ))
        }
    }
}

struct KernelCveFloor {
    cve: &'static str,
    subsystem: &'static str,
    min: (u32, u32, u32),
}

/// Minimum patched Linux kernel versions for subsystems tachyk relies on
/// (eBPF, io_uring, netfilter, overlayfs, userns, cgroups, kTLS, XDP, Landlock, seccomp).
const LINUX_KERNEL_CVE_FLOORS: &[KernelCveFloor] = &[
    KernelCveFloor {
        cve: "CVE-2022-0185",
        subsystem: "userns",
        min: (5, 16, 2),
    },
    KernelCveFloor {
        cve: "CVE-2022-0492",
        subsystem: "cgroups",
        min: (5, 16, 8),
    },
    KernelCveFloor {
        cve: "CVE-2023-0461",
        subsystem: "ktls",
        min: (6, 1, 12),
    },
    KernelCveFloor {
        cve: "CVE-2023-2163",
        subsystem: "ebpf",
        min: (6, 3, 1),
    },
    KernelCveFloor {
        cve: "CVE-2023-2598",
        subsystem: "io_uring",
        min: (6, 3, 2),
    },
    KernelCveFloor {
        cve: "CVE-2023-32629",
        subsystem: "overlayfs",
        min: (6, 5, 0),
    },
    KernelCveFloor {
        cve: "CVE-2024-0582",
        subsystem: "io_uring",
        min: (6, 6, 5),
    },
    KernelCveFloor {
        cve: "CVE-2024-1086",
        subsystem: "netfilter",
        min: (6, 6, 15),
    },
    KernelCveFloor {
        cve: "CVE-2024-26581",
        subsystem: "netfilter",
        min: (6, 6, 18),
    },
    KernelCveFloor {
        cve: "CVE-2024-36971",
        subsystem: "xdp",
        min: (6, 6, 33),
    },
];

fn parse_kernel_release(raw: &str) -> Option<(u32, u32, u32)> {
    let base = raw.trim().split(['-', '+', ' ']).next()?;
    let mut parts = base.split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    let patch: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    Some((major, minor, patch))
}

fn evaluate_kernel_cve_release(raw: &str) -> Outcome {
    let Some(ver) = parse_kernel_release(raw) else {
        return Outcome::warn(format!(
            "cannot parse Linux kernel release '{raw}' for subsystem CVE checks"
        ));
    };
    let hits: Vec<String> = LINUX_KERNEL_CVE_FLOORS
        .iter()
        .filter(|f| ver < f.min)
        .map(|f| {
            format!(
                "{} ({}, fixed >= {}.{}.{})",
                f.cve, f.subsystem, f.min.0, f.min.1, f.min.2
            )
        })
        .collect();
    if hits.is_empty() {
        Outcome::pass(format!(
            "Linux kernel {}.{}.{} meets minimum subsystem CVE baseline (>= 6.6.33)",
            ver.0, ver.1, ver.2
        ))
    } else {
        Outcome::warn(format!(
            "Linux kernel {}.{}.{} is below patched floor for {} subsystem CVE(s): {}",
            ver.0,
            ver.1,
            ver.2,
            hits.len(),
            hits.join(", ")
        ))
    }
}

struct LinuxKernelCveBaseline;
static LINUX_KERNEL_CVE_META: RuleMeta = RuleMeta {
    id: "hardening.kernel.cve-baseline",
    title: "Linux kernel meets minimum subsystem CVE baseline",
    critical: false,
    cis: &[],
    remediation: "Upgrade the host Linux kernel to >= 6.6.33 (or a vendor-patched LTS kernel backporting the listed subsystem fixes).",
};
impl Rule for LinuxKernelCveBaseline {
    fn meta(&self) -> &'static RuleMeta {
        &LINUX_KERNEL_CVE_META
    }
    fn evaluate(&self, _ctx: &Context) -> Outcome {
        match fs::read_to_string("/proc/sys/kernel/osrelease") {
            Ok(raw) => evaluate_kernel_cve_release(&raw),
            Err(_) => Outcome::na("non-Linux host or /proc/sys/kernel/osrelease unavailable"),
        }
    }
}

struct EtcdNotApplicable;
static ETCD_NA: RuleMeta = RuleMeta {
    id: "hardening.datastore.etcd",
    title: "etcd configuration checks",
    critical: false,
    cis: &[cis_eq(
        "2.1",
        "Ensure that the --cert-file and --key-file arguments are set as appropriate",
        "tachyk does not run etcd; cluster state is held in the embedded store and Raft log, whose protection is checked by hardening.files.data-dir-permissions",
    )],
    remediation: "none",
};
impl Rule for EtcdNotApplicable {
    fn meta(&self) -> &'static RuleMeta {
        &ETCD_NA
    }
    fn evaluate(&self, _ctx: &Context) -> Outcome {
        Outcome::na("tachyk does not run etcd (section 2 of the benchmark does not apply)")
    }
}

struct KubeletNotApplicable;
static KUBELET_NA: RuleMeta = RuleMeta {
    id: "hardening.node.kubelet-endpoint",
    title: "Kubelet anonymous authentication and read-only port",
    critical: false,
    cis: &[
        cis_eq(
            "4.2.1",
            "Ensure that the --anonymous-auth argument is set to false",
            "the tachyk node agent does not expose a kubelet HTTPS API or read-only port",
        ),
        cis_eq(
            "4.2.4",
            "Verify that if defined, the --read-only-port argument is set to 0",
            "the tachyk node agent does not expose a kubelet read-only port",
        ),
    ],
    remediation: "none",
};
impl Rule for KubeletNotApplicable {
    fn meta(&self) -> &'static RuleMeta {
        &KUBELET_NA
    }
    fn evaluate(&self, _ctx: &Context) -> Outcome {
        Outcome::na("tachyk node agents do not expose a kubelet API or read-only port")
    }
}

/// The built-in hardening ruleset.
pub struct HardeningRuleset;

impl Ruleset for HardeningRuleset {
    fn name(&self) -> &'static str {
        "hardening"
    }
    fn description(&self) -> &'static str {
        "tachyk-aware hardening checks mapped to CIS Kubernetes Benchmark v2.0 controls"
    }
    fn rules(&self) -> Vec<Box<dyn Rule>> {
        vec![
            Box::new(ApiExposure),
            Box::new(AnonymousAuth),
            Box::new(RbacEnabled),
            Box::new(RemoteUserHeader),
            Box::new(StaticTokens),
            Box::new(ClusterAdminBindings),
            Box::new(AnonymousBindings),
            Box::new(WildcardRoles),
            Box::new(DataDirPermissions),
            Box::new(PkiKeyPermissions),
            Box::new(PkiCertPermissions),
            Box::new(KeyOwnership),
            Box::new(KubeconfigPermissions),
            Box::new(EncryptionKeyPermissions),
            Box::new(SecretsEncryption),
            Box::new(EncryptionProviders),
            Box::new(ApiTransport),
            Box::new(NativeMtls),
            Box::new(StrongCiphers),
            Box::new(AuditEnabled),
            Box::new(AuditPolicy),
            Box::new(AuditLogPermissions),
            Box::new(PodSecurity),
            Box::new(AdmissionPolicies),
            Box::new(NetworkPolicies),
            Box::new(ServeSeccomp),
            Box::new(ServeLandlock),
            Box::new(ServeNoDumpable),
            Box::new(AgentSeccomp),
            Box::new(AgentLandlock),
            Box::new(CertificateLifetime),
            Box::new(BackupEncryption),
            Box::new(EtcdNotApplicable),
            Box::new(KubeletNotApplicable),
            Box::new(LinuxKernelCveBaseline),
        ]
    }
}

/// All registered rulesets. Add new profiles here.
pub fn registry() -> Vec<Box<dyn Ruleset>> {
    vec![Box::new(HardeningRuleset)]
}

pub fn find_ruleset(name: &str) -> Option<Box<dyn Ruleset>> {
    registry().into_iter().find(|r| r.name() == name)
}

// ---------------------------------------------------------------------------
// Evaluation and rendering
// ---------------------------------------------------------------------------

/// When a non-passing result makes the command exit non-zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    Fail,
    Warn,
    None,
}

impl FailOn {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "fail" => Ok(Self::Fail),
            "warn" => Ok(Self::Warn),
            "none" => Ok(Self::None),
            other => Err(format!(
                "unsupported --fail-on '{other}' (expected 'fail', 'warn', or 'none')"
            )),
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Self::Fail => "fail",
            Self::Warn => "warn",
            Self::None => "none",
        }
    }
}

/// Evaluates every rule of `ruleset` against `ctx`.
pub fn evaluate(ruleset: &dyn Ruleset, ctx: &Context, fail_on: FailOn) -> HardeningReport {
    let mut findings = Vec::new();
    let mut summary = Summary::default();
    for rule in ruleset.rules() {
        let meta = rule.meta();
        let outcome = rule.evaluate(ctx);
        match outcome.status {
            Status::Pass => summary.pass += 1,
            Status::Warn => summary.warn += 1,
            Status::Fail => {
                summary.fail += 1;
                if meta.critical {
                    summary.critical_fail += 1;
                }
            }
            Status::NotApplicable => summary.not_applicable += 1,
        }
        let remediation = match outcome.status {
            Status::Fail | Status::Warn if meta.remediation != "none" => {
                Some(meta.remediation.to_string())
            }
            _ => None,
        };
        findings.push(Finding {
            id: meta.id.to_string(),
            title: meta.title.to_string(),
            status: outcome.status,
            critical: meta.critical,
            evidence: outcome.evidence,
            remediation,
            cis: meta.cis.to_vec(),
        });
    }
    let healthy = match fail_on {
        FailOn::Fail => summary.fail == 0,
        FailOn::Warn => summary.fail == 0 && summary.warn == 0,
        FailOn::None => true,
    };
    HardeningReport {
        schema_version: 1,
        tachyk_version: env!("CARGO_PKG_VERSION").to_string(),
        profile: ruleset.name().to_string(),
        benchmark: CIS_BENCHMARK,
        fail_on: fail_on.as_str().to_string(),
        healthy,
        summary,
        inspected: Inspected {
            data_dir: ctx.data_dir.as_ref().map(|d| d.display().to_string()),
            serve_pid: ctx.serve.as_ref().map(|s| s.pid),
            agent_pids: ctx.agents.iter().map(|a| a.pid).collect(),
            api: ctx.api.as_ref().map(|a| a.base.clone()),
            notes: ctx.notes.clone(),
        },
        findings,
    }
}

fn cis_label(c: &CisControl) -> String {
    match c.mapping {
        Mapping::Direct => format!("CIS {} {}", c.id, c.title),
        Mapping::TachykEquivalent => format!("CIS {} {} (tachyk equivalent)", c.id, c.title),
    }
}

/// Renders the report as plain text.
pub fn render_text(report: &HardeningReport, color: bool) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "tachyk doctor {} - profile {} ({})\n",
        report.tachyk_version, report.profile, report.benchmark
    ));
    let ins = &report.inspected;
    out.push_str(&format!(
        "Inspected: data-dir {}, serve pid {}, agents {}, API {}\n\n",
        ins.data_dir.as_deref().unwrap_or("not found"),
        ins.serve_pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "not found".into()),
        if ins.agent_pids.is_empty() {
            "none".to_string()
        } else {
            ins.agent_pids
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(",")
        },
        ins.api.as_deref().unwrap_or("not probed"),
    ));
    for note in &ins.notes {
        out.push_str(&format!("Note: {note}\n"));
    }
    if !ins.notes.is_empty() {
        out.push('\n');
    }
    let width = report
        .findings
        .iter()
        .map(|f| f.id.len())
        .max()
        .unwrap_or(10);
    for f in &report.findings {
        let label = f.status.label();
        let status = if color {
            format!("{}{:<4}\x1b[0m", f.status.color(), label)
        } else {
            format!("{label:<4}")
        };
        out.push_str(&format!(
            "{status}  {:<width$}  {}{}\n",
            f.id,
            f.title,
            if f.critical { " [critical]" } else { "" }
        ));
        out.push_str(&format!(
            "{:<4}  {:<width$}  evidence: {}\n",
            "", "", f.evidence
        ));
        for c in &f.cis {
            out.push_str(&format!("{:<4}  {:<width$}  {}\n", "", "", cis_label(c)));
            if let Some(r) = c.rationale {
                out.push_str(&format!("{:<4}  {:<width$}    rationale: {r}\n", "", ""));
            }
        }
        if let Some(r) = &f.remediation {
            out.push_str(&format!("{:<4}  {:<width$}  remediation: {r}\n", "", ""));
        }
    }
    let s = &report.summary;
    out.push_str(&format!(
        "\nSummary: {} pass, {} fail ({} critical), {} warn, {} not applicable (fail-on {})\n",
        s.pass, s.fail, s.critical_fail, s.warn, s.not_applicable, report.fail_on
    ));
    out
}

/// Renders the report as SARIF 2.1.0.
pub fn render_sarif(report: &HardeningReport) -> Value {
    let rules: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "id": f.id,
                "name": f.id,
                "shortDescription": { "text": f.title },
                "help": { "text": f.remediation.clone().unwrap_or_else(|| f.title.clone()) },
                "properties": {
                    "critical": f.critical,
                    "cis": f.cis,
                }
            })
        })
        .collect();
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let (kind, level) = match f.status {
                Status::Pass => ("pass", "none"),
                Status::Fail => ("fail", "error"),
                Status::Warn => ("fail", "warning"),
                Status::NotApplicable => ("notApplicable", "none"),
            };
            json!({
                "ruleId": f.id,
                "kind": kind,
                "level": level,
                "message": { "text": format!("{}: {}", f.title, f.evidence) },
                "properties": {
                    "status": f.status,
                    "critical": f.critical,
                    "evidence": f.evidence,
                    "remediation": f.remediation,
                }
            })
        })
        .collect();
    json!({
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "tachyk doctor",
                "version": report.tachyk_version,
                "informationUri": "https://tachyk.dev",
                "rules": rules,
            }},
            "invocations": [{ "executionSuccessful": true }],
            "properties": {
                "profile": report.profile,
                "benchmark": report.benchmark,
                "summary": report.summary,
                "inspected": report.inspected,
            },
            "results": results,
        }]
    })
}

/// Options for `tachyk doctor --profile`.
#[derive(Debug, Clone)]
pub struct ProfileOptions {
    pub profile: String,
    pub format: String,
    pub fail_on: String,
    pub data_dir: Option<PathBuf>,
    pub api: Option<String>,
    pub tls_ca: Option<PathBuf>,
}

/// Entry point for `tachyk doctor --profile <name>`.
pub async fn run_profile(opts: ProfileOptions) -> Result<(), Box<dyn std::error::Error>> {
    let Some(ruleset) = find_ruleset(&opts.profile) else {
        return Err(format!(
            "unknown --profile '{}' (available: {})",
            opts.profile,
            registry()
                .iter()
                .map(|r| format!("{} ({})", r.name(), r.description()))
                .collect::<Vec<_>>()
                .join(", ")
        )
        .into());
    };
    if !matches!(opts.format.as_str(), "text" | "json" | "sarif") {
        return Err(format!(
            "unsupported --format '{}' for --profile {} (expected 'text', 'json', or 'sarif')",
            opts.format, opts.profile
        )
        .into());
    }
    let fail_on = FailOn::parse(&opts.fail_on)?;
    let ctx = collect(&CollectOptions {
        data_dir: opts.data_dir,
        api: opts.api,
        tls_ca: opts.tls_ca,
    })
    .await;
    let report = evaluate(ruleset.as_ref(), &ctx, fail_on);
    match opts.format.as_str() {
        "json" => {
            let value = serde_json::to_value(&report)?;
            println!(
                "{}",
                redact_json_to_string(&value, RedactionOptions::default())
            );
        }
        "sarif" => {
            let value = render_sarif(&report);
            println!(
                "{}",
                redact_json_to_string(&value, RedactionOptions::default())
            );
        }
        _ => {
            let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
            print!("{}", render_text(&report, color));
        }
    }
    if !report.healthy {
        std::process::exit(if report.summary.fail > 0 { 1 } else { 2 });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn chmod(p: &Path, mode: u32) {
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn proc_with(args: &[&str]) -> ProcessInfo {
        ProcessInfo {
            pid: 4242,
            args: std::iter::once("tachyk")
                .chain(args.iter().copied())
                .map(str::to_string)
                .collect(),
            cwd: PathBuf::from("/"),
            uid: fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0),
            ..Default::default()
        }
    }

    fn status_of(rule: &dyn Rule, ctx: &Context) -> Status {
        rule.evaluate(ctx).status
    }

    #[test]
    fn linux_kernel_cve_baseline_detects_vulnerable_versions() {
        let old = evaluate_kernel_cve_release("5.15.0-101-generic");
        assert_eq!(old.status, Status::Warn);
        assert!(old.evidence.contains("CVE-2024-1086"));
        assert!(old.evidence.contains("CVE-2023-2598"));

        let patched = evaluate_kernel_cve_release("6.8.12-tachyk");
        assert_eq!(patched.status, Status::Pass);
    }

    #[test]
    fn registry_exposes_hardening_profile_with_unique_rule_ids() {
        let rs = find_ruleset("hardening").expect("hardening profile registered");
        let rules = rs.rules();
        let mut ids: Vec<&str> = rules.iter().map(|r| r.meta().id).collect();
        let n = ids.len();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), n, "rule ids must be unique");
        assert!(n >= 25);
        assert!(find_ruleset("does-not-exist").is_none());
    }

    #[test]
    fn cis_references_use_known_v2_ids() {
        // Control IDs present in CIS Kubernetes Benchmark v2.0.
        let known = [
            "1.1.11", "1.1.13", "1.1.19", "1.1.20", "1.1.21", "1.2.1", "1.2.2", "1.2.6", "1.2.8",
            "1.2.16", "1.2.24", "1.2.25", "1.2.27", "1.2.28", "1.2.29", "2.1", "3.2.1", "4.2.1",
            "4.2.4", "4.2.14", "5.1.1", "5.1.3", "5.2.1", "5.3.2",
        ];
        for rule in HardeningRuleset.rules() {
            for c in rule.meta().cis {
                assert!(
                    known.contains(&c.id),
                    "{} references unknown CIS id {}",
                    rule.meta().id,
                    c.id
                );
                assert_eq!(c.benchmark, CIS_BENCHMARK);
                if c.mapping == Mapping::TachykEquivalent {
                    assert!(c.rationale.is_some_and(|r| !r.is_empty()));
                }
            }
        }
    }

    #[test]
    fn parses_flags_and_env_of_processes() {
        let p = proc_with(&[
            "--data-dir",
            "rel",
            "serve",
            "--k8s-http=127.0.0.1:6443",
            "--rbac",
        ]);
        assert_eq!(p.subcommand(), Some("serve"));
        assert_eq!(p.data_dir(), PathBuf::from("/rel"));
        assert_eq!(p.opt("k8s-http", None).as_deref(), Some("127.0.0.1:6443"));
        assert!(p.flag("rbac", None));
        assert!(!p.flag("seccomp", None));
        let mut q = proc_with(&["serve"]);
        q.env
            .insert("TACHYK_MULTI_TENANCY_ISOLATION".into(), "true".into());
        assert!(q.flag(
            "multi-tenancy-isolation",
            Some("TACHYK_MULTI_TENANCY_ISOLATION")
        ));
    }

    #[test]
    fn data_dir_permissions_rule() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context {
            data_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        chmod(dir.path(), 0o700);
        assert_eq!(status_of(&DataDirPermissions, &ctx), Status::Pass);
        chmod(dir.path(), 0o750);
        assert_eq!(status_of(&DataDirPermissions, &ctx), Status::Warn);
        fs::write(dir.path().join("wal.log"), b"x").unwrap();
        chmod(dir.path(), 0o755);
        assert_eq!(status_of(&DataDirPermissions, &ctx), Status::Fail);
        assert_eq!(
            status_of(&DataDirPermissions, &Context::default()),
            Status::NotApplicable
        );
    }

    #[test]
    fn pki_key_and_cert_permission_rules() {
        let dir = tempfile::tempdir().unwrap();
        let pki = dir.path().join("pki");
        fs::create_dir_all(&pki).unwrap();
        fs::write(pki.join("ca.key"), b"k").unwrap();
        fs::write(pki.join("ca.crt"), b"c").unwrap();
        let ctx = Context {
            data_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        chmod(&pki.join("ca.key"), 0o644);
        chmod(&pki.join("ca.crt"), 0o644);
        assert_eq!(status_of(&PkiKeyPermissions, &ctx), Status::Fail);
        assert_eq!(status_of(&PkiCertPermissions, &ctx), Status::Pass);
        chmod(&pki.join("ca.key"), 0o600);
        assert_eq!(status_of(&PkiKeyPermissions, &ctx), Status::Pass);
        chmod(&pki.join("ca.crt"), 0o666);
        assert_eq!(status_of(&PkiCertPermissions, &ctx), Status::Fail);
        let spiffe = dir.path().join("spiffe");
        fs::create_dir_all(&spiffe).unwrap();
        fs::write(spiffe.join("spiffe-ca.key"), b"k").unwrap();
        chmod(&spiffe.join("spiffe-ca.key"), 0o640);
        assert_eq!(status_of(&PkiKeyPermissions, &ctx), Status::Fail);
    }

    #[test]
    fn kubeconfig_permission_rule() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = Context {
            data_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        assert_eq!(
            status_of(&KubeconfigPermissions, &ctx),
            Status::NotApplicable
        );
        let kc = dir.path().join("kubeconfig.yaml");
        fs::write(&kc, b"apiVersion: v1").unwrap();
        chmod(&kc, 0o600);
        assert_eq!(status_of(&KubeconfigPermissions, &ctx), Status::Pass);
        chmod(&kc, 0o644);
        assert_eq!(status_of(&KubeconfigPermissions, &ctx), Status::Fail);
    }

    fn api_with_anon(code: u16) -> ApiObservation {
        ApiObservation {
            anonymous_https: Some(Probe::Status(code)),
            ..Default::default()
        }
    }

    #[test]
    fn anonymous_auth_rule_uses_probe_then_flags() {
        let ctx = Context {
            api: Some(api_with_anon(401)),
            ..Default::default()
        };
        assert_eq!(status_of(&AnonymousAuth, &ctx), Status::Pass);
        let ctx = Context {
            api: Some(api_with_anon(200)),
            ..Default::default()
        };
        assert_eq!(status_of(&AnonymousAuth, &ctx), Status::Fail);
        let ctx = Context {
            api: Some(api_with_anon(403)),
            ..Default::default()
        };
        assert_eq!(status_of(&AnonymousAuth, &ctx), Status::Warn);
        let ctx = Context {
            serve: Some(proc_with(&["serve"])),
            ..Default::default()
        };
        assert_eq!(status_of(&AnonymousAuth, &ctx), Status::Fail);
    }

    #[test]
    fn rbac_and_remote_user_rules() {
        let open = Context {
            serve: Some(proc_with(&["serve"])),
            ..Default::default()
        };
        assert_eq!(status_of(&RbacEnabled, &open), Status::Fail);
        assert_eq!(status_of(&RemoteUserHeader, &open), Status::NotApplicable);
        let rbac_only = Context {
            serve: Some(proc_with(&["serve", "--rbac"])),
            ..Default::default()
        };
        assert_eq!(status_of(&RbacEnabled, &rbac_only), Status::Pass);
        assert_eq!(status_of(&RemoteUserHeader, &rbac_only), Status::Fail);
        let rbac_token = Context {
            serve: Some(proc_with(&["serve", "--rbac", "--k8s-token", "t=admin"])),
            ..Default::default()
        };
        assert_eq!(status_of(&RemoteUserHeader, &rbac_token), Status::Pass);
        assert_eq!(status_of(&StaticTokens, &rbac_token), Status::Warn);
        assert_eq!(status_of(&StaticTokens, &rbac_only), Status::Pass);
        assert_eq!(
            status_of(&RbacEnabled, &Context::default()),
            Status::NotApplicable
        );
    }

    #[test]
    fn api_exposure_rule() {
        let exposed = Context {
            serve: Some(proc_with(&["serve", "--k8s-http", "0.0.0.0:6443"])),
            ..Default::default()
        };
        assert_eq!(status_of(&ApiExposure, &exposed), Status::Fail);
        let exposed_rbac = Context {
            serve: Some(proc_with(&[
                "serve",
                "--k8s-http",
                "0.0.0.0:6443",
                "--rbac",
            ])),
            ..Default::default()
        };
        assert_eq!(status_of(&ApiExposure, &exposed_rbac), Status::Pass);
        let local = Context {
            serve: Some(proc_with(&["serve", "--k8s-http", "127.0.0.1:6443"])),
            ..Default::default()
        };
        assert_eq!(status_of(&ApiExposure, &local), Status::Pass);
    }

    #[test]
    fn transport_rule() {
        let plain_loop = Context {
            serve: Some(proc_with(&["serve", "--k8s-http", "127.0.0.1:6443"])),
            api: Some(ApiObservation {
                port: 6443,
                plaintext_version: Some(Probe::Status(200)),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(status_of(&ApiTransport, &plain_loop), Status::Warn);
        let plain_public = Context {
            serve: Some(proc_with(&["serve", "--k8s-http", "0.0.0.0:6443"])),
            api: Some(ApiObservation {
                port: 6443,
                plaintext_version: Some(Probe::Status(200)),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(status_of(&ApiTransport, &plain_public), Status::Fail);
        let tls_only = Context {
            api: Some(ApiObservation {
                port: 6443,
                plaintext_version: Some(Probe::Unreachable("x".into())),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(status_of(&ApiTransport, &tls_only), Status::Pass);
    }

    #[test]
    fn secrets_encryption_rules_and_provider_order() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("wal.log"),
            b"....k8s/v1/secrets/default/db{\"kind\":\"Secret\",\"data\":{\"p\":\"eA==\"}}",
        )
        .unwrap();
        let none = Context {
            data_dir: Some(dir.path().to_path_buf()),
            serve: Some(proc_with(&["serve"])),
            ..Default::default()
        };
        let out = SecretsEncryption.evaluate(&none);
        assert_eq!(out.status, Status::Fail);
        assert!(
            out.evidence.contains("stored Secret records: 1"),
            "{}",
            out.evidence
        );
        assert_eq!(
            status_of(&EncryptionProviders, &none),
            Status::NotApplicable
        );

        let key = dir.path().join("kek");
        fs::write(&key, b"k").unwrap();
        chmod(&key, 0o600);
        let mut serve = proc_with(&["serve"]);
        serve.args.push("--secrets-encryption-key-file".into());
        serve.args.push(key.display().to_string());
        let keyed = Context {
            data_dir: Some(dir.path().to_path_buf()),
            serve: Some(serve),
            ..Default::default()
        };
        assert_eq!(
            status_of(&SecretsEncryption, &keyed),
            Status::Fail,
            "plaintext stored secrets must fail"
        );
        assert_eq!(status_of(&EncryptionKeyPermissions, &keyed), Status::Pass);
        chmod(&key, 0o644);
        assert_eq!(status_of(&EncryptionKeyPermissions, &keyed), Status::Fail);

        let cfg = dir.path().join("enc.yaml");
        fs::write(&cfg, "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n  - resources: [secrets]\n    providers:\n      - identity: {}\n      - aesgcm:\n          keys:\n            - name: k1\n              secret: abc\n").unwrap();
        let mut serve = proc_with(&["serve"]);
        serve
            .args
            .push(format!("--encryption-provider-config={}", cfg.display()));
        let ident = Context {
            serve: Some(serve),
            ..Default::default()
        };
        assert_eq!(status_of(&EncryptionProviders, &ident), Status::Fail);

        fs::write(&cfg, "resources:\n  - resources: [secrets]\n    providers:\n      - aesgcm:\n          keys: []\n      - identity: {}\n").unwrap();
        let mut serve = proc_with(&["serve"]);
        serve.args.push("--encryption-provider-config".into());
        serve.args.push(cfg.display().to_string());
        let ok = Context {
            serve: Some(serve),
            ..Default::default()
        };
        assert_eq!(status_of(&EncryptionProviders, &ok), Status::Warn);
    }

    #[test]
    fn audit_rules() {
        let none = Context {
            serve: Some(proc_with(&["serve"])),
            ..Default::default()
        };
        assert_eq!(status_of(&AuditEnabled, &none), Status::Fail);
        assert_eq!(status_of(&AuditPolicy, &none), Status::NotApplicable);
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit.jsonl");
        fs::write(&log, b"{}").unwrap();
        chmod(&log, 0o600);
        let mut serve = proc_with(&["serve", "--audit-log"]);
        serve.args.push(log.display().to_string());
        let with_log = Context {
            serve: Some(serve),
            ..Default::default()
        };
        assert_eq!(status_of(&AuditEnabled, &with_log), Status::Pass);
        assert_eq!(status_of(&AuditLogPermissions, &with_log), Status::Pass);
        chmod(&log, 0o644);
        assert_eq!(status_of(&AuditLogPermissions, &with_log), Status::Warn);
        let mut serve = proc_with(&["serve"]);
        serve.env.insert(
            "TACHYK_AUDIT_WEBHOOK_URL".into(),
            "https://siem.example".into(),
        );
        let streaming = Context {
            serve: Some(serve),
            ..Default::default()
        };
        assert_eq!(status_of(&AuditEnabled, &streaming), Status::Pass);
        assert_eq!(status_of(&AuditPolicy, &streaming), Status::Warn);
    }

    #[test]
    fn policy_rules_from_api_lists() {
        let mut api = ApiObservation::default();
        api.lists.insert(
            "/api/v1/namespaces".into(),
            Ok(vec![json!({"metadata": {"name": "default"}})]),
        );
        api.lists.insert(
            "/apis/networking.k8s.io/v1/networkpolicies".into(),
            Ok(vec![]),
        );
        api.lists.insert(
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings".into(),
            Ok(vec![json!({"metadata": {"name": "anon-admin"}, "roleRef": {"name": "cluster-admin"}, "subjects": [{"kind": "Group", "name": "system:unauthenticated"}]})]),
        );
        api.lists.insert(
            "/apis/rbac.authorization.k8s.io/v1/rolebindings".into(),
            Ok(vec![]),
        );
        let ctx = Context {
            api: Some(api.clone()),
            ..Default::default()
        };
        assert_eq!(status_of(&NetworkPolicies, &ctx), Status::Warn);
        assert_eq!(status_of(&PodSecurity, &ctx), Status::Warn);
        assert_eq!(status_of(&ClusterAdminBindings, &ctx), Status::Fail);
        assert_eq!(status_of(&AnonymousBindings, &ctx), Status::Fail);

        api.lists.insert("/api/v1/namespaces".into(), Ok(vec![json!({"metadata": {"name": "default", "labels": {"pod-security.kubernetes.io/enforce": "restricted"}}})]));
        api.lists.insert(
            "/apis/networking.k8s.io/v1/networkpolicies".into(),
            Ok(vec![
                json!({"metadata": {"name": "deny", "namespace": "default"}}),
            ]),
        );
        api.lists.insert(
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings".into(),
            Ok(vec![]),
        );
        let ctx = Context {
            api: Some(api),
            ..Default::default()
        };
        assert_eq!(status_of(&NetworkPolicies, &ctx), Status::Pass);
        assert_eq!(status_of(&PodSecurity, &ctx), Status::Pass);
        assert_eq!(status_of(&ClusterAdminBindings, &ctx), Status::Pass);
        assert_eq!(status_of(&AnonymousBindings, &ctx), Status::Pass);
        assert_eq!(
            status_of(&NetworkPolicies, &Context::default()),
            Status::NotApplicable
        );
    }

    #[test]
    fn sandbox_rules() {
        let mut serve = proc_with(&["serve", "--seccomp", "--no-dumpable"]);
        serve.status.insert("Seccomp".into(), "2".into());
        let ctx = Context {
            serve: Some(serve),
            ..Default::default()
        };
        assert_eq!(status_of(&ServeSeccomp, &ctx), Status::Pass);
        assert_eq!(status_of(&ServeNoDumpable, &ctx), Status::Pass);
        assert_eq!(status_of(&ServeLandlock, &ctx), Status::Warn);
        let plain = Context {
            serve: Some(proc_with(&["serve"])),
            ..Default::default()
        };
        assert_eq!(status_of(&ServeSeccomp, &plain), Status::Warn);
        assert_eq!(status_of(&AgentSeccomp, &plain), Status::NotApplicable);
        let agents = Context {
            agents: vec![proc_with(&["agent", "--seccomp"])],
            ..Default::default()
        };
        assert_eq!(status_of(&AgentSeccomp, &agents), Status::Pass);
        assert_eq!(status_of(&AgentLandlock, &agents), Status::Warn);
    }

    #[test]
    fn metrics_parser() {
        let m = "# HELP x\ntachyk_seccomp_enforced{component=\"serve\"} 1\n";
        assert_eq!(
            metric_value(m, "tachyk_seccomp_enforced", "serve"),
            Some(1.0)
        );
        assert_eq!(metric_value(m, "tachyk_landlock_enforced", "serve"), None);
    }

    #[test]
    fn verified_client_reports_unreadable_ca() {
        let err = verified_client(Some(Path::new("/nonexistent/tachyk-ca.crt"))).unwrap_err();
        assert!(err.contains("/nonexistent/tachyk-ca.crt"));
        assert!(verified_client(None).is_ok());
    }

    #[test]
    fn verified_client_rejects_non_pem_ca() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.crt");
        fs::write(
            &ca,
            b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(verified_client(Some(&ca)).is_err());
    }

    #[test]
    fn certificate_errors_are_detected_through_the_source_chain() {
        #[derive(Debug)]
        struct Outer(std::io::Error);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("error sending request")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let untrusted = Outer(std::io::Error::other(
            "invalid peer certificate: UnknownIssuer",
        ));
        assert!(is_certificate_error(&untrusted));
        assert_eq!(
            root_cause(&untrusted),
            "invalid peer certificate: UnknownIssuer"
        );
        let refused = Outer(std::io::Error::other("connection refused"));
        assert!(!is_certificate_error(&refused));
    }

    #[test]
    fn tls_client_hello_is_well_formed() {
        let h = tls_client_hello(0x0301);
        assert_eq!(h[0], 0x16);
        assert_eq!(&h[1..3], &[0x03, 0x01]);
        assert_eq!(h[5], 0x01);
        assert_eq!(u16::from_be_bytes([h[3], h[4]]) as usize, h.len() - 5);
    }

    #[test]
    fn fail_on_controls_health_and_exit_semantics() {
        let ctx = Context {
            serve: Some(proc_with(&["serve"])),
            ..Default::default()
        };
        let r = evaluate(&HardeningRuleset, &ctx, FailOn::Fail);
        assert!(r.summary.fail > 0 && r.summary.critical_fail > 0);
        assert!(!r.healthy);
        let r = evaluate(&HardeningRuleset, &ctx, FailOn::None);
        assert!(r.healthy);
        assert!(FailOn::parse("bogus").is_err());
    }

    #[test]
    fn renderers_include_status_and_cis_mapping() {
        let ctx = Context {
            serve: Some(proc_with(&["serve"])),
            ..Default::default()
        };
        let r = evaluate(&HardeningRuleset, &ctx, FailOn::Fail);
        let text = render_text(&r, false);
        assert!(text.contains("hardening.auth.rbac"));
        assert!(text.contains("tachyk equivalent"));
        assert!(!text.contains("==="));
        let sarif = render_sarif(&r);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(
            sarif["runs"][0]["results"].as_array().unwrap().len(),
            r.findings.len()
        );
        let json = serde_json::to_value(&r).unwrap();
        assert!(!json["findings"][0]["status"].as_str().unwrap().is_empty());
    }

    #[test]
    fn wildcard_roles_rule() {
        let mut api = ApiObservation::default();
        api.lists.insert(
            "/apis/rbac.authorization.k8s.io/v1/clusterroles".into(),
            Ok(vec![
                json!({"metadata": {"name": "reader"}, "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]}),
            ]),
        );
        api.lists.insert(
            "/apis/rbac.authorization.k8s.io/v1/roles".into(),
            Ok(vec![]),
        );
        let ctx = Context {
            api: Some(api.clone()),
            ..Default::default()
        };
        assert_eq!(status_of(&WildcardRoles, &ctx), Status::Pass);
        api.lists.insert(
            "/apis/rbac.authorization.k8s.io/v1/roles".into(),
            Ok(vec![
                json!({"metadata": {"name": "all", "namespace": "team"}, "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}),
            ]),
        );
        let ctx = Context {
            api: Some(api),
            ..Default::default()
        };
        let out = WildcardRoles.evaluate(&ctx);
        assert_eq!(out.status, Status::Warn);
        assert!(out.evidence.contains("team/all"), "{}", out.evidence);
        assert_eq!(
            status_of(&WildcardRoles, &Context::default()),
            Status::NotApplicable
        );
    }

    #[test]
    fn key_ownership_rule() {
        let dir = tempfile::tempdir().unwrap();
        let pki = dir.path().join("pki");
        fs::create_dir_all(&pki).unwrap();
        chmod(&pki, 0o755);
        fs::write(pki.join("ca.crt"), b"c").unwrap();
        // The directory mode depends on the runner's umask; set it explicitly.
        chmod(&pki, 0o700);
        chmod(&pki.join("ca.crt"), 0o644);
        let ctx = Context {
            data_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        assert_eq!(status_of(&KeyOwnership, &ctx), Status::Pass);
        chmod(&pki.join("ca.crt"), 0o666);
        assert_eq!(status_of(&KeyOwnership, &ctx), Status::Fail);
        assert_eq!(
            status_of(&KeyOwnership, &Context::default()),
            Status::NotApplicable
        );
    }

    #[test]
    fn native_mtls_rule() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("client-ca.crt");
        fs::write(&ca, b"ca").unwrap();
        let ca = ca.to_str().unwrap().to_string();
        let ctx = Context {
            serve: Some(proc_with(&[
                "serve",
                "--tls-cert",
                &ca,
                "--tls-key",
                &ca,
                "--tls-client-ca",
                &ca,
            ])),
            ..Default::default()
        };
        assert_eq!(status_of(&NativeMtls, &ctx), Status::Pass);
        let ctx = Context {
            serve: Some(proc_with(&["serve"])),
            ..Default::default()
        };
        assert_eq!(status_of(&NativeMtls, &ctx), Status::Warn);
        let ctx = Context {
            serve: Some(proc_with(&[
                "serve",
                "--tls-cert",
                &ca,
                "--tls-key",
                &ca,
                "--tls-client-ca",
                "/nonexistent/gb309-client-ca.crt",
            ])),
            ..Default::default()
        };
        assert_eq!(status_of(&NativeMtls, &ctx), Status::Fail);
    }

    #[test]
    fn strong_ciphers_rule_needs_a_tls_endpoint() {
        assert_eq!(
            status_of(&StrongCiphers, &Context::default()),
            Status::NotApplicable
        );
        let api = ApiObservation {
            port: 1,
            anonymous_https: Some(Probe::Unreachable("refused".into())),
            ..Default::default()
        };
        let ctx = Context {
            api: Some(api),
            ..Default::default()
        };
        assert_eq!(status_of(&StrongCiphers, &ctx), Status::NotApplicable);
    }

    #[test]
    fn certificate_lifetime_rule() {
        let dir = tempfile::tempdir().unwrap();
        let pki = dir.path().join("pki");
        fs::create_dir_all(&pki).unwrap();
        let ctx = Context {
            data_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        assert_eq!(status_of(&CertificateLifetime, &ctx), Status::NotApplicable);
        fs::write(pki.join("broken.crt"), b"not a certificate").unwrap();
        assert_eq!(status_of(&CertificateLifetime, &ctx), Status::Fail);
        assert_eq!(
            status_of(&CertificateLifetime, &Context::default()),
            Status::NotApplicable
        );
    }

    #[test]
    fn backup_encryption_rule() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("backup.key");
        fs::write(&key, [7u8; 32]).unwrap();
        let key_s = key.to_str().unwrap().to_string();
        let ctx = Context {
            serve: Some(proc_with(&["serve"])),
            ..Default::default()
        };
        assert_eq!(status_of(&BackupEncryption, &ctx), Status::NotApplicable);
        let ctx = Context {
            serve: Some(proc_with(&["serve", "--s3-backup-bucket", "b"])),
            ..Default::default()
        };
        assert_eq!(status_of(&BackupEncryption, &ctx), Status::Warn);
        chmod(&key, 0o600);
        let ctx = Context {
            serve: Some(proc_with(&[
                "serve",
                "--s3-backup-bucket",
                "b",
                "--s3-backup-encryption-key-file",
                &key_s,
            ])),
            ..Default::default()
        };
        assert_eq!(status_of(&BackupEncryption, &ctx), Status::Pass);
        chmod(&key, 0o644);
        assert_eq!(status_of(&BackupEncryption, &ctx), Status::Fail);
    }

    #[test]
    fn not_applicable_component_rules() {
        assert_eq!(
            status_of(&EtcdNotApplicable, &Context::default()),
            Status::NotApplicable
        );
        assert_eq!(
            status_of(&KubeletNotApplicable, &Context::default()),
            Status::NotApplicable
        );
    }

    #[test]
    fn admission_policy_rule() {
        let mut api = ApiObservation::default();
        api.lists.insert(
            "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations".into(),
            Ok(vec![]),
        );
        api.lists.insert(
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies".into(),
            Ok(vec![]),
        );
        let ctx = Context {
            api: Some(api.clone()),
            ..Default::default()
        };
        assert_eq!(status_of(&AdmissionPolicies, &ctx), Status::Warn);
        api.lists.insert(
            "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies".into(),
            Ok(vec![json!({"metadata": {"name": "p"}})]),
        );
        let ctx = Context {
            api: Some(api),
            ..Default::default()
        };
        assert_eq!(status_of(&AdmissionPolicies, &ctx), Status::Pass);
    }
}
