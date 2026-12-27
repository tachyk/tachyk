use bytes::Bytes;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tachyk_scheduler::now_ms;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{ChildStdin, Command};
use tokio::sync::{Mutex, broadcast, mpsc, watch};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogStreamKind {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub timestamp_ms: u64,
    pub stream: LogStreamKind,
    pub line: String,
}

impl LogEntry {
    pub fn format_line(&self, include_timestamps: bool) -> String {
        if include_timestamps {
            format!("{} {}", format_utc_ms(self.timestamp_ms), self.line)
        } else {
            self.line.clone()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogQuery {
    pub tail_lines: Option<usize>,
    pub since_seconds: Option<u64>,
    pub since_time_ns: Option<u128>,
    pub timestamps: bool,
    pub follow: bool,
}

struct LogBufferInner {
    entries: VecDeque<LogEntry>,
    total_bytes: usize,
    max_lines: usize,
    max_bytes: usize,
}

/// Bounded ring buffer for pod logs with tail, since, timestamps, and async follow broadcast.
pub struct PodLogBuffer {
    inner: StdMutex<LogBufferInner>,
    tx: broadcast::Sender<LogEntry>,
}

impl PodLogBuffer {
    pub fn new(max_lines: usize, max_bytes: usize) -> Arc<Self> {
        let (tx, _rx) = broadcast::channel(1024);
        Arc::new(Self {
            inner: StdMutex::new(LogBufferInner {
                entries: VecDeque::new(),
                total_bytes: 0,
                max_lines: max_lines.max(1),
                max_bytes: max_bytes.max(64),
            }),
            tx,
        })
    }

    pub fn push(&self, stream: LogStreamKind, line: impl Into<String>) {
        self.push_with_timestamp(now_ms(), stream, line);
    }

    pub fn push_with_timestamp(
        &self,
        timestamp_ms: u64,
        stream: LogStreamKind,
        line: impl Into<String>,
    ) {
        let entry = LogEntry {
            timestamp_ms,
            stream,
            line: line.into(),
        };
        let entry_len = entry.line.len();
        {
            let mut guard = self.inner.lock().expect("log buffer lock poisoned");
            while !guard.entries.is_empty()
                && (guard.entries.len() >= guard.max_lines
                    || guard.total_bytes.saturating_add(entry_len) > guard.max_bytes)
            {
                if let Some(oldest) = guard.entries.pop_front() {
                    guard.total_bytes = guard.total_bytes.saturating_sub(oldest.line.len());
                }
            }
            guard.total_bytes = guard.total_bytes.saturating_add(entry_len);
            guard.entries.push_back(entry.clone());
        }
        let _ = self.tx.send(entry);
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("log buffer lock poisoned")
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn query(&self, q: &LogQuery) -> Vec<String> {
        let guard = self.inner.lock().expect("log buffer lock poisoned");
        Self::collect_filtered(&guard, q, now_ms())
    }

    /// Atomically captures the matching historical snapshot and subscribes to live updates.
    pub fn follow(&self, q: &LogQuery) -> (Vec<String>, broadcast::Receiver<LogEntry>) {
        let guard = self.inner.lock().expect("log buffer lock poisoned");
        let snapshot = Self::collect_filtered(&guard, q, now_ms());
        let rx = self.tx.subscribe();
        (snapshot, rx)
    }

    pub fn ingest_reader<R>(self: &Arc<Self>, stream: LogStreamKind, reader: R) -> JoinHandle<()>
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        let buf = Arc::clone(self);
        tokio::spawn(async move {
            let mut lines = BufReader::new(reader).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                buf.push(stream, line);
            }
        })
    }

    fn collect_filtered(guard: &LogBufferInner, q: &LogQuery, now: u64) -> Vec<String> {
        let cutoff = q
            .since_time_ns
            .map(|ns| (ns / 1_000_000) as u64)
            .or_else(|| {
                q.since_seconds
                    .map(|secs| now.saturating_sub(secs.saturating_mul(1000)))
            });
        let filtered: Vec<&LogEntry> = guard
            .entries
            .iter()
            .filter(|e| cutoff.is_none_or(|min_ts| e.timestamp_ms >= min_ts))
            .collect();
        let start = match q.tail_lines {
            Some(n) if n < filtered.len() => filtered.len() - n,
            _ => 0,
        };
        filtered[start..]
            .iter()
            .map(|e| e.format_line(q.timestamps))
            .collect()
    }
}

/// Node-wide registry mapping pod keys to their bounded log ring buffers.
#[derive(Default)]
pub struct PodLogRegistry {
    buffers: Mutex<HashMap<String, Arc<PodLogBuffer>>>,
}

impl PodLogRegistry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub async fn get_or_create(&self, pod_key: &str) -> Arc<PodLogBuffer> {
        let mut guard = self.buffers.lock().await;
        Arc::clone(
            guard
                .entry(pod_key.to_string())
                .or_insert_with(|| PodLogBuffer::new(4096, 4 * 1024 * 1024)),
        )
    }

    pub async fn get(&self, pod_key: &str) -> Option<Arc<PodLogBuffer>> {
        let guard = self.buffers.lock().await;
        guard.get(pod_key).cloned()
    }

    pub async fn remove(&self, pod_key: &str) {
        let mut guard = self.buffers.lock().await;
        guard.remove(pod_key);
    }
}

#[derive(Debug, Error)]
pub enum ExecError {
    #[error("exec command cannot be empty")]
    EmptyCommand,
    #[error("failed to spawn exec process: {0}")]
    SpawnFailed(#[from] std::io::Error),
    #[error("exec session timed out after {0}ms")]
    TimedOut(u64),
}

#[derive(Debug, Clone)]
pub struct ExecRequest {
    pub command: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub working_dir: Option<PathBuf>,
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
    pub target_pid: Option<u32>,
    pub enter_namespaces: bool,
    pub timeout: Option<Duration>,
}

impl ExecRequest {
    pub fn new(command: Vec<String>) -> Self {
        Self {
            command,
            env: BTreeMap::new(),
            working_dir: None,
            stdin: false,
            stdout: true,
            stderr: true,
            target_pid: None,
            enter_namespaces: false,
            timeout: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecOutputChunk {
    Stdout(Bytes),
    Stderr(Bytes),
    Exit(i32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Non-blocking stdio/command execution session streaming stdout, stderr, and exit code.
pub struct PodExecSession {
    stdin: Option<ChildStdin>,
    output_rx: mpsc::Receiver<ExecOutputChunk>,
    task: JoinHandle<()>,
}

impl PodExecSession {
    pub fn spawn(req: ExecRequest) -> Result<Self, ExecError> {
        if req.command.is_empty() {
            return Err(ExecError::EmptyCommand);
        }

        let mut cmd = build_exec_command(&req);
        cmd.envs(&req.env);
        if let Some(dir) = &req.working_dir {
            cmd.current_dir(dir);
        }
        cmd.stdin(if req.stdin {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        });
        cmd.stdout(if req.stdout {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        });
        cmd.stderr(if req.stderr {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        });
        cmd.kill_on_drop(true);

        let mut child = cmd.spawn()?;
        let stdin = child.stdin.take();
        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();

        let (tx, output_rx) = mpsc::channel(256);
        let timeout = req.timeout;

        let task = tokio::spawn(async move {
            let mut io_tasks = Vec::new();
            if let Some(mut out) = child_stdout {
                let tx_out = tx.clone();
                io_tasks.push(tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match out.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tx_out
                                    .send(ExecOutputChunk::Stdout(Bytes::copy_from_slice(
                                        &buf[..n],
                                    )))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                }));
            }
            if let Some(mut err) = child_stderr {
                let tx_err = tx.clone();
                io_tasks.push(tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match err.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if tx_err
                                    .send(ExecOutputChunk::Stderr(Bytes::copy_from_slice(
                                        &buf[..n],
                                    )))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                }));
            }

            let exit_code = if let Some(limit) = timeout {
                match tokio::time::timeout(limit, child.wait()).await {
                    Ok(Ok(st)) => st.code().unwrap_or(-1),
                    Ok(Err(_)) => -1,
                    Err(_) => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        -124
                    }
                }
            } else {
                match child.wait().await {
                    Ok(st) => st.code().unwrap_or(-1),
                    Err(_) => -1,
                }
            };

            for t in io_tasks {
                let _ = t.await;
            }
            let _ = tx.send(ExecOutputChunk::Exit(exit_code)).await;
        });

        Ok(Self {
            stdin,
            output_rx,
            task,
        })
    }

    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    pub async fn next_chunk(&mut self) -> Option<ExecOutputChunk> {
        self.output_rx.recv().await
    }

    pub async fn wait_collect(mut self) -> ExecResult {
        // Close stdin if caller did not take it so commands reading EOF terminate cleanly.
        drop(self.stdin.take());
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = -1;
        while let Some(chunk) = self.output_rx.recv().await {
            match chunk {
                ExecOutputChunk::Stdout(b) => stdout.extend_from_slice(&b),
                ExecOutputChunk::Stderr(b) => stderr.extend_from_slice(&b),
                ExecOutputChunk::Exit(code) => exit_code = code,
            }
        }
        let _ = self.task.await;
        ExecResult {
            exit_code,
            stdout,
            stderr,
        }
    }
}

pub const POD_EXEC_REQ_PREFIX: &str = "pod_exec_req/";
pub const POD_EXEC_IN_PREFIX: &str = "pod_exec_in/";
pub const POD_EXEC_OUT_PREFIX: &str = "pod_exec_out/";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RemoteExecRequest {
    pub req_id: String,
    pub binary: String,
    #[serde(default)]
    pub root: Option<String>,
    pub container_id: String,
    pub command: Vec<String>,
    #[serde(default)]
    pub stdin: bool,
    #[serde(default = "default_true")]
    pub stdout: bool,
    #[serde(default = "default_true")]
    pub stderr: bool,
    #[serde(default = "default_exec_timeout_secs")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub pod_name: Option<String>,
    #[serde(default)]
    pub container_name: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_exec_timeout_secs() -> u64 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RemoteExecStdinChunk {
    Data { data_b64: String },
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RemoteExecOutputChunk {
    Stdout { data_b64: String },
    Stderr { data_b64: String },
    Exit { code: i32 },
    Error { message: String },
}

/// Resolves the OCI state root directory containing `container_id` on the local host.
pub fn detect_oci_container_root(container_id: &str, root: Option<&str>) -> Option<String> {
    use std::path::{Path, PathBuf};
    if let Some(r) = root.filter(|s| !s.is_empty()) {
        let base = Path::new(r).join(container_id);
        if base.join("status").exists() || base.join("state.json").exists() {
            return Some(r.to_string());
        }
        return None;
    }
    let mut roots: Vec<(PathBuf, &str)> = Vec::with_capacity(6);
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        roots.push((PathBuf::from(&xdg).join("crun"), "status"));
        roots.push((PathBuf::from(&xdg).join("runc"), "state.json"));
    }
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        roots.push((PathBuf::from(format!("/run/user/{euid}/crun")), "status"));
        roots.push((
            PathBuf::from(format!("/run/user/{euid}/runc")),
            "state.json",
        ));
    }
    roots.push((PathBuf::from("/run/crun"), "status"));
    roots.push((PathBuf::from("/run/runc"), "state.json"));
    for (dir, sentinel) in roots {
        if dir.join(container_id).join(sentinel).exists() {
            return Some(dir.to_string_lossy().into_owned());
        }
    }
    None
}

/// Returns true when the OCI container state directory exists on the local host.
pub fn is_oci_container_local(container_id: &str, root: Option<&str>) -> bool {
    detect_oci_container_root(container_id, root).is_some()
}

fn build_exec_command(req: &ExecRequest) -> Command {
    #[cfg(target_os = "linux")]
    if req.enter_namespaces
        && let Some(pid) = req.target_pid
        && std::path::Path::new("/usr/bin/nsenter").is_file()
    {
        let mut cmd = Command::new("/usr/bin/nsenter");
        cmd.args(["-t", &pid.to_string(), "-m", "-u", "-i", "-n", "-p", "--"]);
        cmd.args(&req.command);
        return cmd;
    }

    let mut cmd = Command::new(&req.command[0]);
    if req.command.len() > 1 {
        cmd.args(&req.command[1..]);
    }
    cmd
}

#[derive(Debug, Error)]
pub enum PortForwardError {
    #[error("failed to bind local port-forward address: {0}")]
    BindLocal(std::io::Error),
    #[error("failed to connect to pod target {addr}: {source}")]
    ConnectTarget {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("tunnel I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortForwardStats {
    pub bytes_client_to_pod: u64,
    pub bytes_pod_to_client: u64,
}

pub struct LocalPortForwarder {
    local_addr: SocketAddr,
    active_conns: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}

impl LocalPortForwarder {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Relaxed)
    }

    pub async fn join(self) {
        let _ = self.handle.await;
    }
}

/// Async bidirectional TCP proxy tunneling client streams to pod IP:port.
pub struct PortForwardTunnel;

impl PortForwardTunnel {
    pub async fn proxy_stream<S>(
        mut client: S,
        target_addr: SocketAddr,
    ) -> Result<PortForwardStats, PortForwardError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut upstream = TcpStream::connect(target_addr).await.map_err(|source| {
            PortForwardError::ConnectTarget {
                addr: target_addr,
                source,
            }
        })?;
        let _ = upstream.set_nodelay(true);
        let (c2p, p2c) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
        Ok(PortForwardStats {
            bytes_client_to_pod: c2p,
            bytes_pod_to_client: p2c,
        })
    }

    pub async fn bind_local(
        local_addr: SocketAddr,
        target_addr: SocketAddr,
        mut cancel_rx: watch::Receiver<bool>,
    ) -> Result<LocalPortForwarder, PortForwardError> {
        let listener = TcpListener::bind(local_addr)
            .await
            .map_err(PortForwardError::BindLocal)?;
        let bound_addr = listener.local_addr().map_err(PortForwardError::BindLocal)?;
        let active_conns = Arc::new(AtomicUsize::new(0));
        let conns_clone = Arc::clone(&active_conns);

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => break,
                    res = listener.accept() => {
                        let Ok((client, _)) = res else {
                            break;
                        };
                        let _ = client.set_nodelay(true);
                        let counter = Arc::clone(&conns_clone);
                        counter.fetch_add(1, Ordering::Relaxed);
                        tokio::spawn(async move {
                            let _ = Self::proxy_stream(client, target_addr).await;
                            counter.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                }
            }
        });

        Ok(LocalPortForwarder {
            local_addr: bound_addr,
            active_conns,
            handle,
        })
    }
}

fn format_utc_ms(epoch_ms: u64) -> String {
    let secs = (epoch_ms / 1000) as i64;
    let millis = epoch_ms % 1000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days algorithm (UTC Gregorian calendar).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn log_ring_buffer_tail_since_timestamps_and_follow() {
        let buf = PodLogBuffer::new(4, 1024);
        let base_ts = now_ms();
        buf.push_with_timestamp(
            base_ts.saturating_sub(10_000),
            LogStreamKind::Stdout,
            "old-1",
        );
        buf.push_with_timestamp(
            base_ts.saturating_sub(500),
            LogStreamKind::Stdout,
            "recent-1",
        );
        buf.push_with_timestamp(
            base_ts.saturating_sub(200),
            LogStreamKind::Stderr,
            "recent-2",
        );
        buf.push_with_timestamp(
            base_ts.saturating_sub(100),
            LogStreamKind::Stdout,
            "recent-3",
        );
        buf.push_with_timestamp(base_ts, LogStreamKind::Stdout, "recent-4");

        // Max lines = 4 evicted old-1.
        assert_eq!(buf.len(), 4);

        let tailed = buf.query(&LogQuery {
            tail_lines: Some(2),
            since_seconds: None,
            since_time_ns: None,
            timestamps: false,
            follow: false,
        });
        assert_eq!(tailed, vec!["recent-3", "recent-4"]);

        let with_ts = buf.query(&LogQuery {
            tail_lines: Some(1),
            since_seconds: Some(5),
            since_time_ns: None,
            timestamps: true,
            follow: false,
        });
        assert_eq!(with_ts.len(), 1);
        assert!(with_ts[0].contains("T") && with_ts[0].ends_with("Z recent-4"));

        let (snapshot, mut rx) = buf.follow(&LogQuery {
            tail_lines: Some(1),
            since_seconds: None,
            since_time_ns: None,
            timestamps: false,
            follow: true,
        });
        assert_eq!(snapshot, vec!["recent-4"]);

        buf.push(LogStreamKind::Stdout, "live-5");
        let live = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(live.line, "live-5");
    }

    #[tokio::test]
    async fn exec_session_streams_stdin_stdout_stderr_and_exit_code() {
        let mut req = ExecRequest::new(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "read line; echo out:$line; echo err:$line >&2; exit 3".to_string(),
        ]);
        req.stdin = true;

        let mut session = PodExecSession::spawn(req).unwrap();
        let mut stdin = session.take_stdin().unwrap();
        stdin.write_all(b"hello-exec\n").await.unwrap();
        drop(stdin);

        let res = session.wait_collect().await;
        assert_eq!(res.exit_code, 3);
        assert_eq!(
            String::from_utf8_lossy(&res.stdout).trim(),
            "out:hello-exec"
        );
        assert_eq!(
            String::from_utf8_lossy(&res.stderr).trim(),
            "err:hello-exec"
        );
    }

    #[tokio::test]
    async fn port_forward_tunnels_bidirectional_loopback_traffic() {
        // Spawn an echo server representing a pod container port.
        let pod_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pod_addr = pod_listener.local_addr().unwrap();
        let pod_srv = tokio::spawn(async move {
            let (mut sock, _) = pod_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"echo:").await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let fwd =
            PortForwardTunnel::bind_local("127.0.0.1:0".parse().unwrap(), pod_addr, cancel_rx)
                .await
                .unwrap();

        let mut client = TcpStream::connect(fwd.local_addr()).await.unwrap();
        client.write_all(b"ping-pod").await.unwrap();
        client.shutdown().await.unwrap();

        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"echo:ping-pod");

        let _ = cancel_tx.send(true);
        fwd.join().await;
        let _ = pod_srv.await;
    }

    #[test]
    fn detect_oci_container_root_finds_explicit_crun_and_runc_roots() {
        let dir = tempfile::tempdir().unwrap();
        let crun_root = dir.path().join("crun");
        let cid = "tachyk-test-123";
        std::fs::create_dir_all(crun_root.join(cid)).unwrap();
        std::fs::write(crun_root.join(cid).join("status"), b"{}").unwrap();

        let root_str = crun_root.to_str().unwrap();
        assert_eq!(
            detect_oci_container_root(cid, Some(root_str)).as_deref(),
            Some(root_str)
        );
        assert!(is_oci_container_local(cid, Some(root_str)));
        assert_eq!(
            detect_oci_container_root("missing-cid", Some(root_str)),
            None
        );
        assert!(!is_oci_container_local("missing-cid", Some(root_str)));

        let runc_root = dir.path().join("runc");
        std::fs::create_dir_all(runc_root.join("runc-cid")).unwrap();
        std::fs::write(runc_root.join("runc-cid").join("state.json"), b"{}").unwrap();
        let runc_str = runc_root.to_str().unwrap();
        assert_eq!(
            detect_oci_container_root("runc-cid", Some(runc_str)).as_deref(),
            Some(runc_str)
        );
    }
}
