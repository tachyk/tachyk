use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tachyk_scheduler::{RestartPolicy, now_ms};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

#[derive(Debug, Error)]
pub enum InitContainerError {
    #[error("init container '{name}' failed to spawn: {source}")]
    SpawnFailed {
        name: String,
        #[source]
        source: std::io::Error,
    },
    #[error("init container '{name}' exited with code {exit_code}: {stderr}")]
    NonZeroExit {
        name: String,
        exit_code: i32,
        stderr: String,
    },
    #[error("init container '{name}' timed out after {timeout_ms}ms")]
    TimedOut { name: String, timeout_ms: u64 },
    #[error("init container execution cancelled")]
    Cancelled,
    #[error("init container '{name}' has empty command")]
    EmptyCommand { name: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitContainerSpec {
    pub name: String,
    pub command: Vec<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub working_dir: Option<PathBuf>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitContainerResult {
    pub name: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub attempts: u32,
}

/// Runs initContainers strictly sequentially to exit code 0 before main containers start.
pub async fn run_init_containers(
    specs: &[InitContainerSpec],
    restart_policy: RestartPolicy,
    max_retries_on_failure: u32,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<Vec<InitContainerResult>, InitContainerError> {
    let mut results = Vec::with_capacity(specs.len());

    for spec in specs {
        if *cancel_rx.borrow() {
            return Err(InitContainerError::Cancelled);
        }
        if spec.command.is_empty() {
            return Err(InitContainerError::EmptyCommand {
                name: spec.name.clone(),
            });
        }

        let mut attempts = 0u32;
        loop {
            attempts = attempts.saturating_add(1);
            let started = Instant::now();

            let mut cmd = Command::new(&spec.command[0]);
            if spec.command.len() > 1 {
                cmd.args(&spec.command[1..]);
            }
            cmd.args(&spec.args);
            cmd.envs(&spec.env);
            if let Some(dir) = &spec.working_dir {
                cmd.current_dir(dir);
            }
            cmd.stdout(std::process::Stdio::piped());
            cmd.stderr(std::process::Stdio::piped());
            cmd.kill_on_drop(true);

            let child = cmd
                .spawn()
                .map_err(|source| InitContainerError::SpawnFailed {
                    name: spec.name.clone(),
                    source,
                })?;

            let timeout = spec.timeout_secs.map(Duration::from_secs);
            let wait_fut = child.wait_with_output();

            let outcome = if let Some(limit) = timeout {
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        return Err(InitContainerError::Cancelled);
                    }
                    res = tokio::time::timeout(limit, wait_fut) => {
                        match res {
                            Ok(inner) => inner.map_err(|source| InitContainerError::SpawnFailed {
                                name: spec.name.clone(),
                                source,
                            })?,
                            Err(_) => {
                                return Err(InitContainerError::TimedOut {
                                    name: spec.name.clone(),
                                    timeout_ms: limit.as_millis() as u64,
                                });
                            }
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => {
                        return Err(InitContainerError::Cancelled);
                    }
                    res = wait_fut => res.map_err(|source| InitContainerError::SpawnFailed {
                        name: spec.name.clone(),
                        source,
                    })?,
                }
            };

            let exit_code = outcome.status.code().unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&outcome.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&outcome.stderr).into_owned();

            if exit_code == 0 {
                results.push(InitContainerResult {
                    name: spec.name.clone(),
                    exit_code,
                    stdout,
                    stderr,
                    duration_ms: started.elapsed().as_millis() as u64,
                    attempts,
                });
                break;
            }

            let can_retry = match restart_policy {
                RestartPolicy::Never => false,
                RestartPolicy::OnFailure | RestartPolicy::Always => {
                    attempts <= max_retries_on_failure
                }
            };
            if !can_retry {
                return Err(InitContainerError::NonZeroExit {
                    name: spec.name.clone(),
                    exit_code,
                    stderr,
                });
            }

            let backoff_ms = (25u64.saturating_mul(1u64 << attempts.min(5))).min(500);
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => return Err(InitContainerError::Cancelled),
                () = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
            }
        }
    }

    Ok(results)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HttpScheme {
    #[default]
    Http,
    Https,
}

/// TLS settings for an HTTPS `httpGet` probe or lifecycle hook.
///
/// By default tachyk behaves like the Kubernetes kubelet, which skips
/// certificate verification for HTTPS probes (see
/// `pkg/probe/http/http.go`, `InsecureSkipVerify: true`). Setting `verify`
/// to `true` turns on full rustls verification: the certificate chain must
/// lead to a trusted root, the certificate must be valid at the current
/// time, and the host name (or `server_name`, if set) must match the
/// certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeTls {
    /// Verify the server certificate. Default `false` (kubelet-compatible).
    #[serde(default)]
    pub verify: bool,
    /// PEM CA bundle used as the only trust anchors when `verify` is true.
    /// When absent, the Mozilla root set built into the TLS stack is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
    /// Name sent as SNI and checked against the certificate instead of the
    /// probe host. Useful when the probe connects to a pod IP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// Set when the probe's TLS annotations are invalid or reference a
    /// missing CA bundle. The probe then fails without connecting, so a
    /// configuration mistake never silently falls back to no verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProbeAction {
    HttpGet {
        host: String,
        port: u16,
        path: String,
        #[serde(default)]
        scheme: HttpScheme,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// TLS policy for `scheme: HTTPS`. The default keeps the kubelet behavior.
        #[serde(default)]
        tls: ProbeTls,
    },
    TcpSocket {
        host: String,
        port: u16,
    },
    Grpc {
        host: String,
        port: u16,
        #[serde(default)]
        service: String,
    },
    Exec {
        command: Vec<String>,
        #[serde(default)]
        env: BTreeMap<String, String>,
        #[serde(default)]
        working_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSpec {
    pub action: ProbeAction,
    #[serde(default)]
    pub initial_delay_seconds: u32,
    #[serde(default = "default_period_seconds")]
    pub period_seconds: u32,
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u32,
    #[serde(default = "default_success_threshold")]
    pub success_threshold: u32,
    #[serde(default = "default_failure_threshold")]
    pub failure_threshold: u32,
    #[serde(skip)]
    pub initial_delay_override: Option<Duration>,
    #[serde(skip)]
    pub period_override: Option<Duration>,
    #[serde(skip)]
    pub timeout_override: Option<Duration>,
}

fn default_period_seconds() -> u32 {
    10
}

fn default_timeout_seconds() -> u32 {
    1
}

fn default_success_threshold() -> u32 {
    1
}

fn default_failure_threshold() -> u32 {
    3
}

impl ProbeSpec {
    pub fn new(action: ProbeAction) -> Self {
        Self {
            action,
            initial_delay_seconds: 0,
            period_seconds: default_period_seconds(),
            timeout_seconds: default_timeout_seconds(),
            success_threshold: default_success_threshold(),
            failure_threshold: default_failure_threshold(),
            initial_delay_override: None,
            period_override: None,
            timeout_override: None,
        }
    }

    pub fn with_timings(
        mut self,
        initial_delay: Duration,
        period: Duration,
        timeout: Duration,
    ) -> Self {
        self.initial_delay_override = Some(initial_delay);
        self.period_override = Some(period);
        self.timeout_override = Some(timeout);
        self
    }

    pub fn effective_initial_delay(&self) -> Duration {
        self.initial_delay_override
            .unwrap_or_else(|| Duration::from_secs(u64::from(self.initial_delay_seconds)))
    }

    pub fn effective_period(&self) -> Duration {
        self.period_override.unwrap_or_else(|| {
            let secs = if self.period_seconds == 0 {
                default_period_seconds()
            } else {
                self.period_seconds
            };
            Duration::from_secs(u64::from(secs))
        })
    }

    pub fn effective_timeout(&self) -> Duration {
        self.timeout_override.unwrap_or_else(|| {
            let secs = if self.timeout_seconds == 0 {
                default_timeout_seconds()
            } else {
                self.timeout_seconds
            };
            Duration::from_secs(u64::from(secs))
        })
    }

    pub fn effective_success_threshold(&self) -> u32 {
        if self.success_threshold == 0 {
            default_success_threshold()
        } else {
            self.success_threshold
        }
    }

    pub fn effective_failure_threshold(&self) -> u32 {
        if self.failure_threshold == 0 {
            default_failure_threshold()
        } else {
            self.failure_threshold
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodProbeConfig {
    #[serde(default)]
    pub startup: Option<ProbeSpec>,
    #[serde(default)]
    pub liveness: Option<ProbeSpec>,
    #[serde(default)]
    pub readiness: Option<ProbeSpec>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleHookHandler {
    #[serde(default)]
    pub action: Option<ProbeAction>,
    #[serde(default)]
    pub sleep_seconds: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodLifecycleConfig {
    #[serde(default)]
    pub post_start: Option<LifecycleHookHandler>,
    #[serde(default)]
    pub pre_stop: Option<LifecycleHookHandler>,
}

impl ProbeAction {
    /// Replaces empty or loopback (`127.0.0.1` / `localhost`) probe target hosts with `pod_ip`
    /// so host-side HTTP/TCP/gRPC probes reach pods running inside isolated Linux network namespaces.
    pub fn rewrite_loopback_host(&mut self, pod_ip: &str) {
        if pod_ip.is_empty() || pod_ip == "127.0.0.1" {
            return;
        }
        let target = match self {
            Self::HttpGet { host, .. } | Self::TcpSocket { host, .. } | Self::Grpc { host, .. } => {
                host
            }
            Self::Exec { .. } => return,
        };
        if target.is_empty() || target == "127.0.0.1" || target == "localhost" {
            *target = pod_ip.to_string();
        }
    }
}

impl PodLifecycleConfig {
    /// Rewrites loopback HTTP/TCP/gRPC lifecycle hook hosts to `pod_ip` for isolated pod netns.
    pub fn rewrite_loopback_host(&mut self, pod_ip: &str) {
        if let Some(h) = self.post_start.as_mut()
            && let Some(a) = h.action.as_mut()
        {
            a.rewrite_loopback_host(pod_ip);
        }
        if let Some(h) = self.pre_stop.as_mut()
            && let Some(a) = h.action.as_mut()
        {
            a.rewrite_loopback_host(pod_ip);
        }
    }

    pub fn rewrite_exec_for_oci(
        &mut self,
        oci_bin: &std::path::Path,
        oci_root: Option<&std::path::Path>,
        cid: &str,
    ) {
        let bin = oci_bin.to_string_lossy().into_owned();
        let root_str = oci_root.map(|r| r.to_string_lossy().into_owned());
        let rewrite = |handler: &mut LifecycleHookHandler| {
            if let Some(ProbeAction::Exec {
                command,
                working_dir,
                ..
            }) = handler.action.as_mut()
                && !command.is_empty()
            {
                let mut wrapped = Vec::with_capacity(command.len() + 6);
                wrapped.push(bin.clone());
                if let Some(ref r) = root_str {
                    wrapped.push("--root".to_string());
                    wrapped.push(r.clone());
                }
                wrapped.push("exec".to_string());
                wrapped.push(cid.to_string());
                // crun treats a literal "--" as the executable name, so the
                // container command follows the container id directly.
                wrapped.append(command);
                *command = wrapped;
                *working_dir = None;
            }
        };
        if let Some(h) = self.post_start.as_mut() {
            rewrite(h);
        }
        if let Some(h) = self.pre_stop.as_mut() {
            rewrite(h);
        }
    }
}

pub async fn execute_lifecycle_hook(
    handler: &LifecycleHookHandler,
    timeout: Duration,
) -> ProbeCheckOutcome {
    if let Some(secs) = handler.sleep_seconds {
        let dur = Duration::from_secs(secs).min(timeout);
        tokio::time::sleep(dur).await;
        return ProbeCheckOutcome {
            success: true,
            detail: format!("sleep {secs}s ok"),
            latency_ms: dur.as_millis() as u64,
        };
    }
    if let Some(ref action) = handler.action {
        return execute_probe(action, timeout).await;
    }
    ProbeCheckOutcome {
        success: true,
        detail: "empty lifecycle hook".to_string(),
        latency_ms: 0,
    }
}

/// Runs a container `postStart` lifecycle hook, retrying transient startup failures
/// (such as OCI container state initialization or localhost listener bind races)
/// until `timeout` elapses.
pub async fn execute_post_start_hook(
    handler: &LifecycleHookHandler,
    timeout: Duration,
) -> ProbeCheckOutcome {
    if handler.sleep_seconds.is_some() || handler.action.is_none() {
        return execute_lifecycle_hook(handler, timeout).await;
    }
    let deadline = Instant::now() + timeout;
    let mut last = ProbeCheckOutcome {
        success: false,
        detail: "postStart hook timed out".to_string(),
        latency_ms: 0,
    };
    loop {
        let now = Instant::now();
        if now >= deadline {
            return last;
        }
        let remaining = deadline.saturating_duration_since(now);
        let attempt_timeout = remaining.min(Duration::from_secs(3));
        last = execute_lifecycle_hook(handler, attempt_timeout).await;
        if last.success {
            return last;
        }
        let now_after = Instant::now();
        if now_after >= deadline {
            return last;
        }
        let delay = Duration::from_millis(150).min(deadline.saturating_duration_since(now_after));
        tokio::time::sleep(delay).await;
    }
}

impl PodProbeConfig {
    /// Rewrites loopback HTTP/TCP/gRPC probe hosts to `pod_ip` for isolated pod netns.
    pub fn rewrite_loopback_host(&mut self, pod_ip: &str) {
        if let Some(s) = self.startup.as_mut() {
            s.action.rewrite_loopback_host(pod_ip);
        }
        if let Some(s) = self.liveness.as_mut() {
            s.action.rewrite_loopback_host(pod_ip);
        }
        if let Some(s) = self.readiness.as_mut() {
            s.action.rewrite_loopback_host(pod_ip);
        }
    }

    /// Rewrites any `Exec` probe action to run inside the OCI container via `<oci_bin> exec <cid> -- <cmd...>`.
    pub fn rewrite_exec_for_oci(
        &mut self,
        oci_bin: &std::path::Path,
        oci_root: Option<&std::path::Path>,
        cid: &str,
    ) {
        let bin = oci_bin.to_string_lossy().into_owned();
        let root_str = oci_root.map(|r| r.to_string_lossy().into_owned());
        let rewrite = |spec: &mut ProbeSpec| {
            if let ProbeAction::Exec {
                command,
                working_dir,
                ..
            } = &mut spec.action
                && !command.is_empty()
            {
                let mut wrapped = Vec::with_capacity(command.len() + 6);
                wrapped.push(bin.clone());
                if let Some(ref r) = root_str {
                    wrapped.push("--root".to_string());
                    wrapped.push(r.clone());
                }
                wrapped.push("exec".to_string());
                wrapped.push(cid.to_string());
                // crun treats a literal "--" as the executable name, so the
                // container command follows the container id directly.
                wrapped.append(command);
                *command = wrapped;
                *working_dir = None;
            }
        };
        if let Some(s) = self.startup.as_mut() {
            rewrite(s);
        }
        if let Some(s) = self.liveness.as_mut() {
            rewrite(s);
        }
        if let Some(s) = self.readiness.as_mut() {
            rewrite(s);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeCheckOutcome {
    pub success: bool,
    pub detail: String,
    pub latency_ms: u64,
}

pub async fn execute_probe(action: &ProbeAction, timeout: Duration) -> ProbeCheckOutcome {
    let started = Instant::now();
    let res = match action {
        ProbeAction::TcpSocket { host, port } => {
            match tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), *port))).await {
                Ok(Ok(_stream)) => Ok("tcp connect ok".to_string()),
                Ok(Err(e)) => Err(format!("tcp connect failed: {e}")),
                Err(_) => Err("tcp probe timed out".to_string()),
            }
        }
        ProbeAction::Grpc {
            host,
            port,
            service,
        } => grpc_health_check(host, *port, service, timeout).await,
        ProbeAction::HttpGet {
            host,
            port,
            path,
            scheme,
            headers,
            tls,
        } => match scheme {
            HttpScheme::Http => http_get_plain(host, *port, path, headers, timeout).await,
            HttpScheme::Https => http_get_tls(host, *port, path, headers, tls, timeout).await,
        },
        ProbeAction::Exec {
            command,
            env,
            working_dir,
        } => {
            if command.is_empty() {
                Err("exec probe has empty command".to_string())
            } else {
                let mut cmd = Command::new(&command[0]);
                if command.len() > 1 {
                    cmd.args(&command[1..]);
                }
                cmd.envs(env);
                if let Some(dir) = working_dir {
                    cmd.current_dir(dir);
                }
                cmd.stdout(std::process::Stdio::null());
                cmd.stderr(std::process::Stdio::piped());
                cmd.kill_on_drop(true);
                match cmd.spawn() {
                    Ok(child) => {
                        match tokio::time::timeout(timeout, child.wait_with_output()).await {
                            Ok(Ok(out)) if out.status.success() => Ok("exec exit 0".to_string()),
                            Ok(Ok(out)) => Err(format!(
                                "exec exit {}: {}",
                                out.status.code().unwrap_or(-1),
                                String::from_utf8_lossy(&out.stderr).trim()
                            )),
                            Ok(Err(e)) => Err(format!("exec wait failed: {e}")),
                            Err(_) => Err("exec probe timed out".to_string()),
                        }
                    }
                    Err(e) => Err(format!("exec spawn failed: {e}")),
                }
            }
        }
    };

    let latency_ms = started.elapsed().as_millis() as u64;
    match res {
        Ok(detail) => ProbeCheckOutcome {
            success: true,
            detail,
            latency_ms,
        },
        Err(detail) => ProbeCheckOutcome {
            success: false,
            detail,
            latency_ms,
        },
    }
}

async fn http_get_plain(
    host: &str,
    port: u16,
    path: &str,
    headers: &BTreeMap<String, String>,
    timeout: Duration,
) -> Result<String, String> {
    let req_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let has_custom_host = headers.keys().any(|k| k.eq_ignore_ascii_case("host"));
    let mut raw = if has_custom_host {
        format!("GET {req_path} HTTP/1.1\r\nUser-Agent: tachyk-probe/1.0\r\nConnection: close\r\n")
    } else {
        format!(
            "GET {req_path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: tachyk-probe/1.0\r\nConnection: close\r\n"
        )
    };
    for (k, v) in headers {
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    raw.push_str("\r\n");

    let work = async {
        let mut stream = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("http connect failed: {e}"))?;
        stream
            .write_all(raw.as_bytes())
            .await
            .map_err(|e| format!("http write failed: {e}"))?;
        let mut buf = [0u8; 512];
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("http read failed: {e}"))?;
        if n == 0 {
            return Err("empty HTTP response".to_string());
        }
        let head = String::from_utf8_lossy(&buf[..n]);
        let status_line = head.lines().next().unwrap_or("");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("malformed HTTP status line: {status_line}"))?;
        if (200..400).contains(&code) {
            Ok(format!("HTTP {code}"))
        } else {
            Err(format!("HTTP {code}"))
        }
    };

    match tokio::time::timeout(timeout, work).await {
        Ok(inner) => inner,
        Err(_) => Err("http probe timed out".to_string()),
    }
}

fn encode_hpack_literal_name(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00); // Literal Header Field without Indexing - New Name
    encode_hpack_string(out, name.as_bytes());
    encode_hpack_string(out, value.as_bytes());
}

fn encode_hpack_string(out: &mut Vec<u8>, bytes: &[u8]) {
    let mut len = bytes.len();
    if len < 127 {
        out.push(len as u8);
    } else {
        out.push(0x7f);
        len -= 127;
        while len >= 128 {
            out.push(((len & 0x7f) | 0x80) as u8);
            len >>= 7;
        }
        out.push(len as u8);
    }
    out.extend_from_slice(bytes);
}

fn write_h2_frame(out: &mut Vec<u8>, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(frame_type);
    out.push(flags);
    out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
}

fn encode_grpc_health_request(service: &str) -> Vec<u8> {
    let mut proto = Vec::new();
    if !service.is_empty() {
        proto.push(0x0a); // field 1 (string service), wire type 2
        let mut len = service.len();
        while len >= 0x80 {
            proto.push(((len & 0x7f) | 0x80) as u8);
            len >>= 7;
        }
        proto.push(len as u8);
        proto.extend_from_slice(service.as_bytes());
    }
    let mut framed = Vec::with_capacity(5 + proto.len());
    framed.push(0x00); // uncompressed
    framed.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    framed.extend_from_slice(&proto);
    framed
}

fn parse_grpc_health_serving_status(grpc_payload: &[u8]) -> Result<u64, String> {
    if grpc_payload.len() < 5 {
        return Err(format!(
            "grpc health response too short ({} bytes)",
            grpc_payload.len()
        ));
    }
    if grpc_payload[0] != 0 {
        return Err("compressed grpc health response not supported".to_string());
    }
    let msg_len = u32::from_be_bytes([
        grpc_payload[1],
        grpc_payload[2],
        grpc_payload[3],
        grpc_payload[4],
    ]) as usize;
    if grpc_payload.len() < 5 + msg_len {
        return Err("truncated grpc health response frame".to_string());
    }
    let msg = &grpc_payload[5..5 + msg_len];
    let mut idx = 0usize;
    let mut status = 0u64; // UNKNOWN
    while idx < msg.len() {
        let tag = msg[idx];
        idx += 1;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if wire_type == 0 {
            let mut val = 0u64;
            let mut shift = 0u32;
            while idx < msg.len() {
                let b = msg[idx];
                idx += 1;
                val |= u64::from(b & 0x7f) << shift;
                if b & 0x80 == 0 {
                    break;
                }
                shift = shift.saturating_add(7);
            }
            if field_num == 1 {
                status = val;
            }
        } else if wire_type == 2 {
            let mut len = 0usize;
            let mut shift = 0u32;
            while idx < msg.len() {
                let b = msg[idx];
                idx += 1;
                len |= ((b & 0x7f) as usize) << shift;
                if b & 0x80 == 0 {
                    break;
                }
                shift = shift.saturating_add(7);
            }
            idx = idx.saturating_add(len).min(msg.len());
        } else {
            break;
        }
    }
    Ok(status)
}

async fn grpc_health_check(
    host: &str,
    port: u16,
    service: &str,
    timeout: Duration,
) -> Result<String, String> {
    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const FRAME_DATA: u8 = 0x0;
    const FRAME_HEADERS: u8 = 0x1;
    const FRAME_RST_STREAM: u8 = 0x3;
    const FRAME_SETTINGS: u8 = 0x4;
    const FRAME_PING: u8 = 0x6;
    const FRAME_GOAWAY: u8 = 0x7;
    const FLAG_END_STREAM: u8 = 0x1;
    const FLAG_ACK: u8 = 0x1;
    const FLAG_END_HEADERS: u8 = 0x4;
    const FLAG_PADDED: u8 = 0x8;

    let work = async {
        let mut stream = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("grpc connect failed: {e}"))?;
        let _ = stream.set_nodelay(true);

        let mut req_buf = Vec::with_capacity(256);
        req_buf.extend_from_slice(H2_PREFACE);
        write_h2_frame(&mut req_buf, FRAME_SETTINGS, 0, 0, &[]);

        let mut hblock = Vec::with_capacity(128);
        hblock.push(0x83); // :method = POST
        hblock.push(0x86); // :scheme = http
        encode_hpack_literal_name(&mut hblock, ":path", "/grpc.health.v1.Health/Check");
        encode_hpack_literal_name(&mut hblock, ":authority", &format!("{host}:{port}"));
        encode_hpack_literal_name(&mut hblock, "content-type", "application/grpc");
        encode_hpack_literal_name(&mut hblock, "te", "trailers");
        write_h2_frame(&mut req_buf, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hblock);

        let body = encode_grpc_health_request(service);
        write_h2_frame(&mut req_buf, FRAME_DATA, FLAG_END_STREAM, 1, &body);

        stream
            .write_all(&req_buf)
            .await
            .map_err(|e| format!("grpc write failed: {e}"))?;

        let mut grpc_data = Vec::new();
        let mut hdr = [0u8; 9];
        for _ in 0..64 {
            if let Err(e) = stream.read_exact(&mut hdr).await {
                // A peer that closes with a TCP RST (for example because it
                // dropped the connection while a SETTINGS ACK was still
                // unread) surfaces as ConnectionReset instead of EOF. Once a
                // complete response payload has arrived, both endings mean
                // the same thing: the server finished sending.
                let peer_closed = matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                );
                if peer_closed && !grpc_data.is_empty() {
                    break;
                }
                return Err(format!("grpc read header failed: {e}"));
            }
            let flen = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
            let ftype = hdr[3];
            let flags = hdr[4];
            let sid = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
            if flen > 1024 * 1024 {
                return Err("grpc frame too large".to_string());
            }
            let mut payload = vec![0u8; flen];
            if flen > 0 {
                stream
                    .read_exact(&mut payload)
                    .await
                    .map_err(|e| format!("grpc read payload failed: {e}"))?;
            }
            match ftype {
                FRAME_SETTINGS if (flags & FLAG_ACK) == 0 => {
                    let mut ack = Vec::with_capacity(9);
                    write_h2_frame(&mut ack, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                    let _ = stream.write_all(&ack).await;
                }
                FRAME_PING if (flags & FLAG_ACK) == 0 && payload.len() == 8 => {
                    let mut ack = Vec::with_capacity(17);
                    write_h2_frame(&mut ack, FRAME_PING, FLAG_ACK, 0, &payload);
                    let _ = stream.write_all(&ack).await;
                }
                FRAME_DATA if sid == 1 => {
                    let mut slice = payload.as_slice();
                    if (flags & FLAG_PADDED) != 0 && !slice.is_empty() {
                        let pad = slice[0] as usize;
                        slice = &slice[1..slice.len().saturating_sub(pad)];
                    }
                    grpc_data.extend_from_slice(slice);
                    if (flags & FLAG_END_STREAM) != 0 {
                        break;
                    }
                }
                FRAME_HEADERS if sid == 1 => {
                    if (flags & FLAG_END_STREAM) != 0 {
                        break;
                    }
                }
                FRAME_RST_STREAM if sid == 1 => {
                    return Err("grpc stream reset by peer".to_string());
                }
                FRAME_GOAWAY => {
                    if !grpc_data.is_empty() {
                        break;
                    }
                    return Err("grpc server sent GOAWAY".to_string());
                }
                _ => {}
            }
        }

        let status = parse_grpc_health_serving_status(&grpc_data)?;
        if status == 1 {
            Ok("grpc SERVING".to_string())
        } else {
            Err(format!("grpc health status={status}"))
        }
    };

    match tokio::time::timeout(timeout, work).await {
        Ok(inner) => inner,
        Err(_) => Err("grpc probe timed out".to_string()),
    }
}

fn ensure_rustls_crypto_provider() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Upper bound for a CA bundle accepted by an HTTPS probe.
const MAX_PROBE_CA_PEM_BYTES: usize = 1024 * 1024;

fn is_valid_tls_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'_'))
}

fn format_url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// Builds the HTTP client for the kubelet-compatible default path of HTTPS
/// probes: the TLS handshake is performed, but the server certificate is not
/// verified.
///
/// This is intentional and matches upstream Kubernetes. The kubelet documents
/// that "If scheme field is set to HTTPS, the kubelet sends an HTTPS request
/// skipping the certificate verification", and
/// `pkg/probe/http/http.go` sets `InsecureSkipVerify: true`. Workloads rely on
/// this because probe endpoints commonly serve self-signed certificates or
/// certificates issued for a different name than the pod IP the probe connects
/// to. Changing the default would break those workloads.
///
/// The exception is narrow: it applies only to `httpGet` probes and lifecycle
/// hooks with `scheme: HTTPS` that do not opt in to verification through the
/// `probes.tachyk.dev/<probe>-tls-verify` annotation. The request carries only
/// the configured probe headers, does not follow redirects, and only the HTTP
/// status code is used. Probes that opt in use
/// [`verified_https_probe_client`] instead.
fn kubelet_compatible_unverified_https_probe_client(
    timeout: Duration,
) -> Result<reqwest::Client, String> {
    // nosemgrep: semgrep.blocking.tachyk-no-disabled-tls-verification -- Kubernetes kubelet HTTPS probes skip TLS cert verification by spec
    reqwest::Client::builder()
        .timeout(timeout)
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("https client init failed: {e}"))
}

/// Builds the HTTP client for HTTPS probes that opt in to certificate
/// verification. rustls verifies the chain against the supplied CA bundle (or
/// the built-in Mozilla roots when none is supplied), checks the validity
/// period, and checks that the host name matches the certificate.
async fn verified_https_probe_client(
    host: &str,
    port: u16,
    tls: &ProbeTls,
    timeout: Duration,
) -> Result<(reqwest::Client, String), String> {
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none());

    if let Some(ca_pem) = tls.ca_pem.as_deref() {
        if ca_pem.len() > MAX_PROBE_CA_PEM_BYTES {
            return Err("https probe CA bundle is too large".to_string());
        }
        let roots = reqwest::Certificate::from_pem_bundle(ca_pem.as_bytes())
            .map_err(|e| format!("https probe CA bundle is invalid: {e}"))?;
        if roots.is_empty() {
            return Err("https probe CA bundle contains no certificates".to_string());
        }
        // Trust only the referenced bundle, not the public root set.
        builder = builder.tls_built_in_root_certs(false);
        for root in roots {
            builder = builder.add_root_certificate(root);
        }
    }

    let request_host = match tls.server_name.as_deref() {
        Some(name) => {
            let name = name.trim_start_matches('[').trim_end_matches(']');
            if !is_valid_tls_server_name(name) {
                return Err("https probe TLS server name is invalid".to_string());
            }
            if name != host {
                // Connect to the probe target, but send `name` as SNI and
                // verify the certificate against `name`.
                let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port))
                    .await
                    .map_err(|e| format!("https probe host lookup failed: {e}"))?
                    .collect();
                if addrs.is_empty() {
                    return Err("https probe host lookup returned no addresses".to_string());
                }
                builder = builder.resolve_to_addrs(name, &addrs);
            }
            name
        }
        None => host,
    };

    let client = builder
        .build()
        .map_err(|e| format!("https client init failed: {e}"))?;
    Ok((client, request_host.to_string()))
}

async fn http_get_tls(
    host: &str,
    port: u16,
    path: &str,
    headers: &BTreeMap<String, String>,
    tls: &ProbeTls,
    timeout: Duration,
) -> Result<String, String> {
    ensure_rustls_crypto_provider();
    if let Some(err) = tls.config_error.as_deref() {
        return Err(format!("https probe TLS configuration error: {err}"));
    }
    let req_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let (client, url_host) = if tls.verify {
        verified_https_probe_client(host, port, tls, timeout).await?
    } else {
        (
            kubelet_compatible_unverified_https_probe_client(timeout)?,
            host.to_string(),
        )
    };
    let url = format!("https://{}:{port}{req_path}", format_url_host(&url_host));
    let mut req = client.get(&url);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let resp = req.send().await.map_err(|e| {
        if tls.verify {
            format!("https request failed (certificate verification enabled): {e}")
        } else {
            format!("https request failed: {e}")
        }
    })?;
    let code = resp.status().as_u16();
    if (200..400).contains(&code) {
        Ok(format!("HTTPS {code}"))
    } else {
        Err(format!("HTTPS {code}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodProbeSnapshot {
    pub started: bool,
    pub ready: bool,
    pub alive: bool,
    pub startup_failures: u32,
    pub liveness_failures: u32,
    pub readiness_successes: u32,
    pub readiness_failures: u32,
    pub last_message: Option<String>,
    pub updated_at_ms: u64,
}

/// Live probe state for a single pod, observable by Service endpoint controllers.
pub struct PodReadinessState {
    tx: watch::Sender<PodProbeSnapshot>,
}

impl PodReadinessState {
    pub fn new(has_startup: bool, has_readiness: bool) -> Arc<Self> {
        let initial = PodProbeSnapshot {
            started: !has_startup,
            ready: !has_startup && !has_readiness,
            alive: true,
            startup_failures: 0,
            liveness_failures: 0,
            readiness_successes: 0,
            readiness_failures: 0,
            last_message: None,
            updated_at_ms: now_ms(),
        };
        let (tx, _rx) = watch::channel(initial);
        Arc::new(Self { tx })
    }

    pub fn snapshot(&self) -> PodProbeSnapshot {
        self.tx.borrow().clone()
    }

    pub fn is_ready(&self) -> bool {
        let s = self.tx.borrow();
        s.started && s.alive && s.ready
    }

    pub fn is_alive(&self) -> bool {
        self.tx.borrow().alive
    }

    pub fn is_started(&self) -> bool {
        self.tx.borrow().started
    }

    pub fn subscribe(&self) -> watch::Receiver<PodProbeSnapshot> {
        self.tx.subscribe()
    }

    pub fn update<F>(&self, f: F)
    where
        F: FnOnce(&mut PodProbeSnapshot),
    {
        self.tx.send_modify(|snap| {
            f(snap);
            snap.updated_at_ms = now_ms();
        });
    }
}

/// Node-wide registry mapping pod keys to their live readiness/liveness state.
#[derive(Default)]
pub struct PodReadinessRegistry {
    pods: Mutex<HashMap<String, Arc<PodReadinessState>>>,
}

impl PodReadinessRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub async fn register(&self, pod_key: &str, cfg: &PodProbeConfig) -> Arc<PodReadinessState> {
        let state = PodReadinessState::new(cfg.startup.is_some(), cfg.readiness.is_some());
        let mut guard = self.pods.lock().await;
        guard.insert(pod_key.to_string(), Arc::clone(&state));
        state
    }

    pub async fn get(&self, pod_key: &str) -> Option<Arc<PodReadinessState>> {
        let guard = self.pods.lock().await;
        guard.get(pod_key).cloned()
    }

    pub async fn remove(&self, pod_key: &str) {
        let mut guard = self.pods.lock().await;
        guard.remove(pod_key);
    }

    pub async fn ready_pods(&self) -> Vec<String> {
        let guard = self.pods.lock().await;
        guard
            .iter()
            .filter_map(|(k, st)| if st.is_ready() { Some(k.clone()) } else { None })
            .collect()
    }
}

pub struct ProbeRunner;

impl ProbeRunner {
    /// Spawns startup, liveness, and readiness probe loops wired into `state`.
    pub fn spawn(
        config: PodProbeConfig,
        state: Arc<PodReadinessState>,
        mut cancel_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            // Phase 1: startupProbe gates liveness and readiness.
            if let Some(startup) = config.startup {
                let passed = run_startup_probe(&startup, &state, &mut cancel_rx).await;
                if !passed {
                    return;
                }
                if config.readiness.is_none() {
                    state.update(|s| s.ready = true);
                }
            }

            // Phase 2: run liveness and readiness concurrently until cancelled or liveness fails.
            let (stop_tx, stop_rx) = watch::channel(false);
            let mut tasks = Vec::new();

            if let Some(readiness) = config.readiness {
                let st = Arc::clone(&state);
                let mut rx = stop_rx.clone();
                tasks.push(tokio::spawn(async move {
                    run_readiness_loop(readiness, st, &mut rx).await;
                }));
            }

            if let Some(liveness) = config.liveness {
                let st = Arc::clone(&state);
                let mut rx = stop_rx.clone();
                let stop_parent = stop_tx.clone();
                tasks.push(tokio::spawn(async move {
                    run_liveness_loop(liveness, st, &mut rx).await;
                    let _ = stop_parent.send(true);
                }));
            }

            let mut stop_wait = stop_rx;
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    let _ = stop_tx.send(true);
                }
                _ = stop_wait.changed() => {}
            }

            for t in tasks {
                let _ = t.await;
            }
        })
    }
}

async fn run_startup_probe(
    spec: &ProbeSpec,
    state: &Arc<PodReadinessState>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> bool {
    if !sleep_or_cancel(spec.effective_initial_delay(), cancel_rx).await {
        return false;
    }
    let success_threshold = spec.effective_success_threshold();
    let failure_threshold = spec.effective_failure_threshold();
    let mut consecutive_ok = 0u32;
    let mut consecutive_err = 0u32;

    loop {
        if *cancel_rx.borrow() {
            return false;
        }
        let out = execute_probe(&spec.action, spec.effective_timeout()).await;
        if out.success {
            consecutive_ok = consecutive_ok.saturating_add(1);
            consecutive_err = 0;
            if consecutive_ok >= success_threshold {
                state.update(|s| {
                    s.started = true;
                    s.startup_failures = 0;
                    s.last_message = Some(format!("startup ok: {}", out.detail));
                });
                return true;
            }
        } else {
            consecutive_ok = 0;
            consecutive_err = consecutive_err.saturating_add(1);
            state.update(|s| {
                s.startup_failures = consecutive_err;
                s.last_message = Some(format!("startup failed: {}", out.detail));
                if consecutive_err >= failure_threshold {
                    s.alive = false;
                    s.ready = false;
                }
            });
            if consecutive_err >= failure_threshold {
                return false;
            }
        }

        if !sleep_or_cancel(spec.effective_period(), cancel_rx).await {
            return false;
        }
    }
}

async fn run_readiness_loop(
    spec: ProbeSpec,
    state: Arc<PodReadinessState>,
    stop_rx: &mut watch::Receiver<bool>,
) {
    if !sleep_or_cancel(spec.effective_initial_delay(), stop_rx).await {
        return;
    }
    let success_threshold = spec.effective_success_threshold();
    let failure_threshold = spec.effective_failure_threshold();
    let mut consecutive_ok = 0u32;
    let mut consecutive_err = 0u32;

    loop {
        if *stop_rx.borrow() {
            return;
        }
        let out = execute_probe(&spec.action, spec.effective_timeout()).await;
        if out.success {
            consecutive_ok = consecutive_ok.saturating_add(1);
            consecutive_err = 0;
            state.update(|s| {
                s.readiness_successes = consecutive_ok;
                s.readiness_failures = 0;
                s.last_message = Some(format!("readiness ok: {}", out.detail));
                if consecutive_ok >= success_threshold {
                    s.ready = true;
                }
            });
        } else {
            consecutive_ok = 0;
            consecutive_err = consecutive_err.saturating_add(1);
            state.update(|s| {
                s.readiness_successes = 0;
                s.readiness_failures = consecutive_err;
                s.last_message = Some(format!("readiness failed: {}", out.detail));
                if consecutive_err >= failure_threshold {
                    s.ready = false;
                }
            });
        }

        if !sleep_or_cancel(spec.effective_period(), stop_rx).await {
            return;
        }
    }
}

async fn run_liveness_loop(
    spec: ProbeSpec,
    state: Arc<PodReadinessState>,
    stop_rx: &mut watch::Receiver<bool>,
) {
    if !sleep_or_cancel(spec.effective_initial_delay(), stop_rx).await {
        return;
    }
    let failure_threshold = spec.effective_failure_threshold();
    let mut consecutive_err = 0u32;

    loop {
        if *stop_rx.borrow() {
            return;
        }
        let out = execute_probe(&spec.action, spec.effective_timeout()).await;
        if out.success {
            consecutive_err = 0;
            state.update(|s| {
                s.liveness_failures = 0;
                s.last_message = Some(format!("liveness ok: {}", out.detail));
            });
        } else {
            consecutive_err = consecutive_err.saturating_add(1);
            state.update(|s| {
                s.liveness_failures = consecutive_err;
                s.last_message = Some(format!("liveness failed: {}", out.detail));
                if consecutive_err >= failure_threshold {
                    s.alive = false;
                    s.ready = false;
                }
            });
            if consecutive_err >= failure_threshold {
                return;
            }
        }

        if !sleep_or_cancel(spec.effective_period(), stop_rx).await {
            return;
        }
    }
}

async fn sleep_or_cancel(dur: Duration, cancel_rx: &mut watch::Receiver<bool>) -> bool {
    if dur.is_zero() {
        return !*cancel_rx.borrow();
    }
    tokio::select! {
        biased;
        _ = cancel_rx.changed() => false,
        () = tokio::time::sleep(dur) => !*cancel_rx.borrow(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn init_containers_run_in_order_and_propagate_failure() {
        let tmp = tempdir().unwrap();
        let log_file = tmp.path().join("order.log");
        let log_str = log_file.display().to_string();

        let specs = vec![
            InitContainerSpec {
                name: "step-1".to_string(),
                command: vec!["/bin/sh".to_string()],
                args: vec!["-c".to_string(), format!("printf '1\n' >> {log_str}")],
                env: BTreeMap::new(),
                working_dir: None,
                timeout_secs: Some(5),
            },
            InitContainerSpec {
                name: "step-2".to_string(),
                command: vec!["/bin/sh".to_string()],
                args: vec!["-c".to_string(), format!("printf '2\n' >> {log_str}")],
                env: BTreeMap::new(),
                working_dir: None,
                timeout_secs: Some(5),
            },
        ];

        let (_tx, mut rx) = watch::channel(false);
        let results = run_init_containers(&specs, RestartPolicy::Never, 0, &mut rx)
            .await
            .unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(std::fs::read_to_string(&log_file).unwrap(), "1\n2\n");

        // Failure in step-1 must block step-2 from running.
        let fail_log = tmp.path().join("fail.log");
        let fail_str = fail_log.display().to_string();
        let failing = vec![
            InitContainerSpec {
                name: "bad-init".to_string(),
                command: vec!["/bin/sh".to_string()],
                args: vec!["-c".to_string(), "echo boom >&2; exit 7".to_string()],
                env: BTreeMap::new(),
                working_dir: None,
                timeout_secs: Some(5),
            },
            InitContainerSpec {
                name: "never-runs".to_string(),
                command: vec!["/bin/sh".to_string()],
                args: vec!["-c".to_string(), format!("printf 'ran' > {fail_str}")],
                env: BTreeMap::new(),
                working_dir: None,
                timeout_secs: Some(5),
            },
        ];

        let err = run_init_containers(&failing, RestartPolicy::Never, 0, &mut rx)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            InitContainerError::NonZeroExit { exit_code: 7, .. }
        ));
        assert!(!fail_log.exists());
    }

    #[tokio::test]
    async fn http_tcp_and_exec_probes_drive_pod_readiness_state() {
        // Spawn a tiny HTTP server whose /readyz status can be flipped live.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let healthy = Arc::new(AtomicBool::new(true));
        let srv_healthy = Arc::clone(&healthy);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let is_ok = srv_healthy.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let _ = sock.read(&mut buf).await;
                    let resp = if is_ok {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".as_slice()
                    } else {
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\n\r\nerr"
                            .as_slice()
                    };
                    let _ = sock.write_all(resp).await;
                });
            }
        });

        let mut startup = ProbeSpec::new(ProbeAction::TcpSocket {
            host: "127.0.0.1".to_string(),
            port: addr.port(),
        })
        .with_timings(
            Duration::from_millis(5),
            Duration::from_millis(15),
            Duration::from_millis(200),
        );
        startup.success_threshold = 1;

        let mut readiness = ProbeSpec::new(ProbeAction::HttpGet {
            host: "127.0.0.1".to_string(),
            port: addr.port(),
            path: "/readyz".to_string(),
            scheme: HttpScheme::Http,
            headers: BTreeMap::new(),
            tls: Default::default(),
        })
        .with_timings(
            Duration::from_millis(5),
            Duration::from_millis(20),
            Duration::from_millis(200),
        );
        readiness.success_threshold = 2;
        readiness.failure_threshold = 2;

        let mut liveness = ProbeSpec::new(ProbeAction::Exec {
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "exit 0".to_string(),
            ],
            env: BTreeMap::new(),
            working_dir: None,
        })
        .with_timings(
            Duration::from_millis(5),
            Duration::from_millis(25),
            Duration::from_millis(200),
        );
        liveness.failure_threshold = 2;

        let cfg = PodProbeConfig {
            startup: Some(startup),
            liveness: Some(liveness),
            readiness: Some(readiness),
        };
        let registry = PodReadinessRegistry::new();
        let state = registry.register("pods/default/web", &cfg).await;
        assert!(!state.is_started());
        assert!(!state.is_ready());

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let runner = ProbeRunner::spawn(cfg, Arc::clone(&state), cancel_rx);

        // Wait for startup + 2 readiness successes.
        let mut sub = state.subscribe();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !sub.borrow().ready {
                sub.changed().await.unwrap();
            }
        })
        .await
        .expect("pod should become ready");
        assert!(state.is_started());
        assert!(state.is_alive());
        assert_eq!(
            registry.ready_pods().await,
            vec!["pods/default/web".to_string()]
        );

        // Flip HTTP readiness to 503 and verify readiness transitions to false.
        healthy.store(false, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(2), async {
            while sub.borrow().ready {
                sub.changed().await.unwrap();
            }
        })
        .await
        .expect("pod should become unready after 503s");
        assert!(registry.ready_pods().await.is_empty());

        let _ = cancel_tx.send(true);
        let _ = runner.await;
        srv.abort();
    }

    #[tokio::test]
    async fn liveness_failure_marks_pod_not_alive() {
        let mut liveness = ProbeSpec::new(ProbeAction::Exec {
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "exit 1".to_string(),
            ],
            env: BTreeMap::new(),
            working_dir: None,
        })
        .with_timings(
            Duration::from_millis(5),
            Duration::from_millis(15),
            Duration::from_millis(200),
        );
        liveness.failure_threshold = 2;

        let cfg = PodProbeConfig {
            startup: None,
            liveness: Some(liveness),
            readiness: None,
        };
        let state = PodReadinessState::new(false, false);
        assert!(state.is_alive());

        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let runner = ProbeRunner::spawn(cfg, Arc::clone(&state), cancel_rx);
        tokio::time::timeout(Duration::from_secs(2), runner)
            .await
            .expect("liveness runner should exit on failure")
            .unwrap();
        assert!(!state.is_alive());
        assert!(!state.is_ready());
    }

    #[test]
    fn rewrite_exec_for_oci_wraps_exec_probes_with_oci_exec() {
        let mut cfg = PodProbeConfig {
            startup: None,
            liveness: Some(ProbeSpec::new(ProbeAction::Exec {
                command: vec!["cat".to_string(), "/tmp/healthy".to_string()],
                env: BTreeMap::new(),
                working_dir: Some(PathBuf::from("/app")),
            })),
            readiness: Some(ProbeSpec::new(ProbeAction::HttpGet {
                host: "127.0.0.1".to_string(),
                port: 8443,
                path: "/readyz".to_string(),
                scheme: HttpScheme::Https,
                headers: BTreeMap::new(),
                tls: Default::default(),
            })),
        };
        cfg.rewrite_exec_for_oci(
            std::path::Path::new("/usr/bin/crun"),
            Some(std::path::Path::new("/var/lib/tachyk/.oci-state")),
            "ctr-123",
        );
        match &cfg.liveness.as_ref().unwrap().action {
            ProbeAction::Exec {
                command,
                working_dir,
                ..
            } => {
                assert_eq!(
                    command,
                    &vec![
                        "/usr/bin/crun".to_string(),
                        "--root".to_string(),
                        "/var/lib/tachyk/.oci-state".to_string(),
                        "exec".to_string(),
                        "ctr-123".to_string(),
                        "cat".to_string(),
                        "/tmp/healthy".to_string()
                    ]
                );
                assert!(working_dir.is_none());
            }
            other => panic!("expected Exec action, got {other:?}"),
        }
        assert!(matches!(
            cfg.readiness.as_ref().unwrap().action,
            ProbeAction::HttpGet {
                scheme: HttpScheme::Https,
                port: 8443,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn https_probe_initializes_rustls_provider_without_panicking() {
        // Bind and immediately drop a loopback listener to obtain an unused port.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let action = ProbeAction::HttpGet {
            host: "127.0.0.1".to_string(),
            port,
            path: "/readyz".to_string(),
            scheme: HttpScheme::Https,
            headers: BTreeMap::new(),
            tls: Default::default(),
        };
        let out = execute_probe(&action, Duration::from_secs(2)).await;
        assert!(!out.success);
        assert!(
            out.detail.contains("https request failed"),
            "expected clean connection error instead of panic, got: {}",
            out.detail
        );
    }

    #[tokio::test]
    async fn grpc_health_probe_distinguishes_serving_and_not_serving() {
        async fn spawn_mock_grpc_health(serving_status: u8) -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut preface = [0u8; 24];
                let _ = sock.read_exact(&mut preface).await;
                let mut resp = Vec::new();
                write_h2_frame(&mut resp, 0x4, 0, 0, &[]); // server SETTINGS
                write_h2_frame(&mut resp, 0x1, 0x4, 1, &[0x88]); // HEADERS :status=200
                // gRPC frame: [0, 0,0,0,2, 0x08, serving_status]
                let body = [0u8, 0, 0, 0, 2, 0x08, serving_status];
                write_h2_frame(&mut resp, 0x0, 0x0, 1, &body);
                write_h2_frame(&mut resp, 0x1, 0x5, 1, &[]); // trailers END_STREAM|END_HEADERS
                let _ = sock.write_all(&resp).await;
                let _ = sock.shutdown().await;
            });
            port
        }

        let serving_port = spawn_mock_grpc_health(1).await;
        let ok = execute_probe(
            &ProbeAction::Grpc {
                host: "127.0.0.1".to_string(),
                port: serving_port,
                service: "liveness".to_string(),
            },
            Duration::from_secs(2),
        )
        .await;
        assert!(ok.success, "expected SERVING probe to succeed: {:?}", ok);

        let not_serving_port = spawn_mock_grpc_health(2).await;
        let fail = execute_probe(
            &ProbeAction::Grpc {
                host: "127.0.0.1".to_string(),
                port: not_serving_port,
                service: String::new(),
            },
            Duration::from_secs(2),
        )
        .await;
        assert!(
            !fail.success,
            "expected NOT_SERVING probe to fail: {:?}",
            fail
        );
    }

    #[tokio::test]
    async fn http_get_plain_does_not_duplicate_custom_host_header() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
            req
        });

        let mut headers = BTreeMap::new();
        headers.insert("Host".to_string(), "custom.example.test".to_string());
        let out = execute_probe(
            &ProbeAction::HttpGet {
                host: "127.0.0.1".to_string(),
                port: addr.port(),
                path: "/healthz".to_string(),
                scheme: HttpScheme::Http,
                headers,
                tls: Default::default(),
            },
            Duration::from_secs(2),
        )
        .await;
        assert!(out.success, "expected HTTP probe ok: {:?}", out);
        let req = srv.await.unwrap();
        let host_lines = req
            .lines()
            .filter(|l| l.to_ascii_lowercase().starts_with("host:"))
            .count();
        assert_eq!(
            host_lines, 1,
            "expected exactly one Host header, got: {req}"
        );
        assert!(req.contains("Host: custom.example.test"));
    }

    #[tokio::test]
    async fn post_start_hook_retries_until_listener_is_ready() {
        // Reserve a free port, drop listener, then re-bind after 200ms to simulate container startup.
        let probe_sock = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let srv = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        });

        let handler = LifecycleHookHandler {
            action: Some(ProbeAction::HttpGet {
                host: "127.0.0.1".to_string(),
                port,
                path: "/started".to_string(),
                scheme: HttpScheme::Http,
                headers: BTreeMap::new(),
                tls: Default::default(),
            }),
            sleep_seconds: None,
        };
        let out = execute_post_start_hook(&handler, Duration::from_secs(3)).await;
        assert!(
            out.success,
            "expected postStart retry to succeed: {:?}",
            out
        );
        srv.await.unwrap();
    }

    #[test]
    fn lifecycle_rewrite_exec_for_oci_inserts_double_dash_before_sh_c() {
        let mut cfg = PodLifecycleConfig {
            post_start: Some(LifecycleHookHandler {
                action: Some(ProbeAction::Exec {
                    command: vec![
                        "sh".to_string(),
                        "-c".to_string(),
                        "curl http://10.244.2.3:8080/echo?msg=poststart".to_string(),
                    ],
                    env: BTreeMap::new(),
                    working_dir: Some(PathBuf::from("/")),
                }),
                sleep_seconds: None,
            }),
            pre_stop: Some(LifecycleHookHandler {
                action: Some(ProbeAction::Exec {
                    command: vec![
                        "sh".to_string(),
                        "-c".to_string(),
                        "curl http://10.244.2.3:8080/echo?msg=prestop".to_string(),
                    ],
                    env: BTreeMap::new(),
                    working_dir: None,
                }),
                sleep_seconds: None,
            }),
        };
        cfg.rewrite_exec_for_oci(
            std::path::Path::new("/usr/local/bin/crun"),
            Some(std::path::Path::new("/var/lib/tachyk/.oci-state")),
            "ctr-hook-1",
        );
        for (name, hook) in [("postStart", &cfg.post_start), ("preStop", &cfg.pre_stop)] {
            match hook.as_ref().and_then(|h| h.action.as_ref()) {
                Some(ProbeAction::Exec {
                    command,
                    working_dir,
                    ..
                }) => {
                    assert_eq!(
                        &command[..5],
                        &[
                            "/usr/local/bin/crun",
                            "--root",
                            "/var/lib/tachyk/.oci-state",
                            "exec",
                            "ctr-hook-1",
                        ],
                        "{name} must pass the container command directly to crun exec"
                    );
                    assert_eq!(command[5], "sh");
                    assert_eq!(command[6], "-c");
                    assert!(working_dir.is_none());
                }
                other => panic!("expected Exec action for {name}, got {other:?}"),
            }
        }
    }

    #[test]
    fn probe_spec_zero_defaults_match_kubernetes_spec() {
        let spec: ProbeSpec = serde_json::from_str(
            r#"{
                "action": { "TcpSocket": { "host": "127.0.0.1", "port": 8080 } },
                "initial_delay_seconds": 0,
                "period_seconds": 0,
                "timeout_seconds": 0,
                "success_threshold": 0,
                "failure_threshold": 0
            }"#,
        )
        .unwrap();
        assert_eq!(spec.effective_initial_delay(), Duration::from_secs(0));
        assert_eq!(spec.effective_period(), Duration::from_secs(10));
        assert_eq!(spec.effective_timeout(), Duration::from_secs(1));
        assert_eq!(spec.effective_success_threshold(), 1);
        assert_eq!(spec.effective_failure_threshold(), 3);
    }

    #[tokio::test]
    async fn tcp_liveness_probe_does_not_restart_healthy_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            for _ in 0..8 {
                if let Ok((_sock, _)) = listener.accept().await {}
            }
        });

        let mut liveness = ProbeSpec::new(ProbeAction::TcpSocket {
            host: "127.0.0.1".to_string(),
            port,
        })
        .with_timings(
            Duration::from_millis(20),
            Duration::from_millis(40),
            Duration::from_secs(1),
        );
        liveness.failure_threshold = 1;

        let state = PodReadinessState::new(false, false);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let runner = ProbeRunner::spawn(
            PodProbeConfig {
                startup: None,
                liveness: Some(liveness),
                readiness: None,
            },
            Arc::clone(&state),
            cancel_rx,
        );

        tokio::time::sleep(Duration::from_millis(220)).await;
        let snap = state.snapshot();
        assert!(
            snap.alive,
            "healthy tcp listener must not fail liveness: {snap:?}"
        );
        assert_eq!(snap.liveness_failures, 0);

        let _ = cancel_tx.send(true);
        let _ = runner.await;
        srv.abort();
    }

    #[tokio::test]
    async fn grpc_liveness_probe_does_not_restart_healthy_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let mut resp = Vec::new();
                    write_h2_frame(&mut resp, 0x4, 0, 0, &[]); // server SETTINGS
                    let grpc_frame = [0u8, 0, 0, 0, 2, 0x08, 1]; // SERVING
                    write_h2_frame(&mut resp, 0x0, 0x0, 1, &grpc_frame); // DATA without END_STREAM, then close
                    let _ = sock.write_all(&resp).await;
                });
            }
        });

        let mut liveness = ProbeSpec::new(ProbeAction::Grpc {
            host: "127.0.0.1".to_string(),
            port,
            service: String::new(),
        })
        .with_timings(
            Duration::from_millis(20),
            Duration::from_millis(40),
            Duration::from_secs(2),
        );
        liveness.failure_threshold = 1;

        let state = PodReadinessState::new(false, false);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let runner = ProbeRunner::spawn(
            PodProbeConfig {
                startup: None,
                liveness: Some(liveness),
                readiness: None,
            },
            Arc::clone(&state),
            cancel_rx,
        );

        tokio::time::sleep(Duration::from_millis(220)).await;
        let snap = state.snapshot();
        assert!(
            snap.alive,
            "healthy grpc server must not fail liveness: {snap:?}"
        );
        assert_eq!(snap.liveness_failures, 0);

        let _ = cancel_tx.send(true);
        let _ = runner.await;
        srv.abort();
    }

    /// Closes the socket with a TCP RST instead of a FIN by enabling
    /// SO_LINGER with a zero timeout before the socket is dropped.
    #[cfg(unix)]
    fn reset_on_close(sock: &tokio::net::TcpStream) {
        use std::os::fd::AsRawFd;
        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        // SAFETY: sock owns a valid socket descriptor, and linger is a
        // properly initialized libc::linger whose size is passed along.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                std::ptr::from_ref(&linger).cast(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "setsockopt(SO_LINGER) failed");
    }

    #[tokio::test]
    async fn grpc_probe_accepts_serving_response_before_connection_reset() {
        // The server answers SERVING and then closes with SO_LINGER=0, which
        // sends a TCP RST instead of a FIN. The reset is deterministic here,
        // unlike the timing-dependent reset a server can cause by closing
        // while request bytes or a SETTINGS ACK are still unread.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let mut resp = Vec::new();
                write_h2_frame(&mut resp, 0x4, 0, 0, &[]); // server SETTINGS
                let grpc_frame = [0u8, 0, 0, 0, 2, 0x08, 1]; // SERVING
                write_h2_frame(&mut resp, 0x0, 0x0, 1, &grpc_frame);
                sock.write_all(&resp).await.unwrap();
                // Give the client time to consume the response and block
                // while waiting for the next frame before the reset.
                tokio::time::sleep(Duration::from_millis(50)).await;
                reset_on_close(&sock);
                drop(sock);
            }
        });

        for _ in 0..4 {
            let result = execute_probe(
                &ProbeAction::Grpc {
                    host: "127.0.0.1".to_string(),
                    port,
                    service: String::new(),
                },
                Duration::from_secs(2),
            )
            .await;
            assert!(
                result.success,
                "SERVING response followed by a connection reset must pass: {result:?}"
            );
        }
        srv.abort();
    }

    #[tokio::test]
    async fn grpc_probe_fails_when_connection_resets_before_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            reset_on_close(&sock);
            drop(sock);
        });

        let result = execute_probe(
            &ProbeAction::Grpc {
                host: "127.0.0.1".to_string(),
                port,
                service: String::new(),
            },
            Duration::from_secs(2),
        )
        .await;
        assert!(
            !result.success,
            "connection reset without a response must fail: {result:?}"
        );
        srv.abort();
    }

    // HTTPS probe TLS verification tests.
    //
    // Certificates are generated at test runtime so the tests never depend on
    // stored private keys or expire with fixed certificate validity periods.
    struct ProbeTlsFixtures {
        ca1: String,
        ca2: String,
        good: (String, String),
        wronghost: (String, String),
        expired: (String, String),
    }

    fn probe_tls_fixtures() -> &'static ProbeTlsFixtures {
        static FIXTURES: std::sync::OnceLock<ProbeTlsFixtures> = std::sync::OnceLock::new();
        FIXTURES.get_or_init(|| {
            use rcgen::{
                BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer,
                KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
            };

            let epoch = std::time::SystemTime::UNIX_EPOCH;
            let day = Duration::from_secs(86_400);
            let now = std::time::SystemTime::now();

            let make_ca = |name: &str| {
                let mut params = CertificateParams::default();
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
                let mut dn = DistinguishedName::new();
                dn.push(DnType::CommonName, name);
                params.distinguished_name = dn;
                params.not_before = (epoch + day * 365).into();
                params.not_after = (now + day * 2).into();
                let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
                let cert = params.self_signed(&key).unwrap();
                (cert.pem(), Issuer::new(params, key))
            };
            let (ca1, issuer) = make_ca("probe-test-ca1");
            let (ca2, _) = make_ca("probe-test-ca2");

            let make_leaf = |names: Vec<String>, expired: bool| {
                let mut params = CertificateParams::new(names).unwrap();
                if expired {
                    params.not_before = (epoch + day * 18_262).into();
                    params.not_after = (epoch + day * 18_263).into();
                } else {
                    params.not_before = (now - day).into();
                    params.not_after = (now + day).into();
                }
                let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
                let cert = params.signed_by(&key, &issuer).unwrap();
                (cert.pem(), key.serialize_pem())
            };

            ProbeTlsFixtures {
                ca1,
                ca2,
                good: make_leaf(
                    vec!["probe.test".to_string(), "127.0.0.1".to_string()],
                    false,
                ),
                wronghost: make_leaf(vec!["other.test".to_string()], false),
                expired: make_leaf(
                    vec!["probe.test".to_string(), "127.0.0.1".to_string()],
                    true,
                ),
            }
        })
    }

    fn pem_certs(pem: &str) -> Vec<rustls::pki_types::CertificateDer<'static>> {
        use rustls::pki_types::pem::PemObject;
        rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
            .map(|c| c.unwrap())
            .collect()
    }

    fn pem_key(pem: &str) -> rustls::pki_types::PrivateKeyDer<'static> {
        use rustls::pki_types::pem::PemObject;
        rustls::pki_types::PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap()
    }

    /// Starts a local HTTPS server that answers every request with 200.
    async fn spawn_https_probe_server(cert_pem: &str, key_pem: &str) -> u16 {
        ensure_rustls_crypto_provider();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(pem_certs(cert_pem), pem_key(key_pem))
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buf = [0u8; 2048];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        port
    }

    fn https_action(port: u16, tls: ProbeTls) -> ProbeAction {
        ProbeAction::HttpGet {
            host: "127.0.0.1".to_string(),
            port,
            path: "/healthz".to_string(),
            scheme: HttpScheme::Https,
            headers: BTreeMap::new(),
            tls,
        }
    }

    fn verify_with_ca(ca: &str) -> ProbeTls {
        ProbeTls {
            verify: true,
            ca_pem: Some(ca.to_string()),
            ..ProbeTls::default()
        }
    }

    #[tokio::test]
    async fn https_probe_default_skips_certificate_verification_like_kubelet() {
        let port =
            spawn_https_probe_server(&probe_tls_fixtures().good.0, &probe_tls_fixtures().good.1)
                .await;
        // Default policy: no verification, so an untrusted certificate passes.
        let out = execute_probe(
            &https_action(port, ProbeTls::default()),
            Duration::from_secs(5),
        )
        .await;
        assert!(out.success, "default HTTPS probe should pass: {out:?}");

        let explicit_off = ProbeTls {
            verify: false,
            ..ProbeTls::default()
        };
        let out = execute_probe(&https_action(port, explicit_off), Duration::from_secs(5)).await;
        assert!(out.success, "verify=false should keep the default: {out:?}");
    }

    #[tokio::test]
    async fn https_probe_legacy_json_without_tls_keeps_default() {
        let action: ProbeAction = serde_json::from_str(
            r#"{"HttpGet":{"host":"127.0.0.1","port":1,"path":"/","scheme":"Https","headers":{}}}"#,
        )
        .unwrap();
        match action {
            ProbeAction::HttpGet { tls, .. } => assert_eq!(tls, ProbeTls::default()),
            other => panic!("unexpected action {other:?}"),
        }
    }

    #[tokio::test]
    async fn https_probe_verify_accepts_certificate_from_trusted_ca() {
        let port =
            spawn_https_probe_server(&probe_tls_fixtures().good.0, &probe_tls_fixtures().good.1)
                .await;
        let out = execute_probe(
            &https_action(port, verify_with_ca(&probe_tls_fixtures().ca1)),
            Duration::from_secs(5),
        )
        .await;
        assert!(out.success, "trusted certificate should pass: {out:?}");
    }

    #[tokio::test]
    async fn https_probe_verify_rejects_wrong_ca() {
        let port =
            spawn_https_probe_server(&probe_tls_fixtures().good.0, &probe_tls_fixtures().good.1)
                .await;
        let out = execute_probe(
            &https_action(port, verify_with_ca(&probe_tls_fixtures().ca2)),
            Duration::from_secs(5),
        )
        .await;
        assert!(
            !out.success,
            "certificate from another CA must fail: {out:?}"
        );

        // Without a custom bundle the built-in public roots are used, which do
        // not include the test CA either.
        let out = execute_probe(
            &https_action(
                port,
                ProbeTls {
                    verify: true,
                    ..ProbeTls::default()
                },
            ),
            Duration::from_secs(5),
        )
        .await;
        assert!(!out.success, "untrusted certificate must fail: {out:?}");
    }

    #[tokio::test]
    async fn https_probe_verify_rejects_wrong_hostname() {
        let port = spawn_https_probe_server(
            &probe_tls_fixtures().wronghost.0,
            &probe_tls_fixtures().wronghost.1,
        )
        .await;
        let out = execute_probe(
            &https_action(port, verify_with_ca(&probe_tls_fixtures().ca1)),
            Duration::from_secs(5),
        )
        .await;
        assert!(!out.success, "host name mismatch must fail: {out:?}");

        // With the matching server name, SNI and host name verification succeed.
        let mut tls = verify_with_ca(&probe_tls_fixtures().ca1);
        tls.server_name = Some("other.test".to_string());
        let out = execute_probe(&https_action(port, tls), Duration::from_secs(5)).await;
        assert!(out.success, "matching server name should pass: {out:?}");

        // A server name that does not match the certificate still fails.
        let mut tls = verify_with_ca(&probe_tls_fixtures().ca1);
        tls.server_name = Some("probe.test".to_string());
        let out = execute_probe(&https_action(port, tls), Duration::from_secs(5)).await;
        assert!(!out.success, "wrong server name must fail: {out:?}");
    }

    #[tokio::test]
    async fn https_probe_verify_rejects_expired_certificate() {
        let port = spawn_https_probe_server(
            &probe_tls_fixtures().expired.0,
            &probe_tls_fixtures().expired.1,
        )
        .await;
        let out = execute_probe(
            &https_action(port, verify_with_ca(&probe_tls_fixtures().ca1)),
            Duration::from_secs(5),
        )
        .await;
        assert!(!out.success, "expired certificate must fail: {out:?}");

        // The kubelet-compatible default still accepts it.
        let out = execute_probe(
            &https_action(port, ProbeTls::default()),
            Duration::from_secs(5),
        )
        .await;
        assert!(out.success, "default HTTPS probe should pass: {out:?}");
    }

    #[tokio::test]
    async fn https_probe_configuration_error_fails_closed() {
        let port =
            spawn_https_probe_server(&probe_tls_fixtures().good.0, &probe_tls_fixtures().good.1)
                .await;
        let tls = ProbeTls {
            verify: true,
            config_error: Some("CA bundle configmap 'missing' not found".to_string()),
            ..ProbeTls::default()
        };
        let out = execute_probe(&https_action(port, tls), Duration::from_secs(5)).await;
        assert!(
            !out.success,
            "configuration errors must fail the probe: {out:?}"
        );
        assert!(out.detail.contains("configuration error"), "{out:?}");

        let tls = ProbeTls {
            verify: true,
            ca_pem: Some("not a certificate".to_string()),
            ..ProbeTls::default()
        };
        let out = execute_probe(&https_action(port, tls), Duration::from_secs(5)).await;
        assert!(
            !out.success,
            "invalid CA bundle must fail the probe: {out:?}"
        );
    }
}
