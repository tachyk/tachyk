//! `tachyk cell` CLI — manage lightweight isolated virtual Kubernetes sub-clusters ("Cells").

use clap::Subcommand;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tachyk_compat::cell::{
    CellConfig, CellError, CellInstance, CellMetadata, CellSnapshotInfo, CellState, CellStatus,
    clone_store_dir, create_store_snapshot_on_disk, initialize_cell_on_disk, parse_duration,
    read_cell_metadata, validate_cell_name,
};
use tachyk_store::{Store, StoreConfig};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;

const DAEMON_STATE_FILE: &str = "daemon.json";
const CONTROL_SOCK_FILE: &str = "control.sock";
const SNAPSHOTS_DIR: &str = ".snapshots";
const SNAPSHOT_MANIFEST_FILE: &str = "snapshot.json";

#[derive(Subcommand, Debug)]
pub enum CellCmd {
    /// Create and start a new isolated virtual Kubernetes Cell.
    Create {
        /// Unique DNS-label name for the Cell (e.g. alpha, staging-eu).
        name: String,
        /// Idle timeout after which the Cell automatically sleeps (e.g. 5m, 30s, 0 to disable).
        #[arg(long)]
        idle_timeout: Option<String>,
        /// Scoped host namespace where Cell workloads are synced (default: tachyk-cell-<name>).
        #[arg(long)]
        host_namespace: Option<String>,
        /// Custom path to write the Cell's standalone kubeconfig YAML.
        #[arg(long)]
        kubeconfig: Option<PathBuf>,
        /// Local TCP port to bind the Cell's Kubernetes API server on 127.0.0.1 (0 = auto).
        #[arg(long)]
        port: Option<u16>,
        /// Disable TLS (plain HTTP on 127.0.0.1 for local testing).
        #[arg(long)]
        no_tls: bool,
    },
    /// List all Cells with state, API endpoint, uptime, last request time, and pod count.
    #[command(alias = "list")]
    Ls {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show detailed status for a single Cell.
    Status {
        /// Cell name.
        name: String,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Suspend a running Cell to Sleeping state (near-zero RAM/CPU, wakes on demand).
    Sleep {
        /// Cell name.
        name: String,
    },
    /// Wake a sleeping or stopped Cell immediately.
    Wake {
        /// Cell name.
        name: String,
    },
    /// Create an instant copy-on-write / hardlink snapshot of a Cell's state.
    Snapshot {
        /// Cell name.
        name: String,
        /// Unique snapshot identifier (e.g. pre-upgrade, v1).
        snapshot_id: String,
    },
    /// Instantly clone an existing Cell or snapshot (<cell>, <cell>@<snapshot>, or <snapshot>) into a new Cell.
    Clone {
        /// Source Cell name or snapshot reference.
        source: String,
        /// Name for the newly cloned isolated Cell.
        new_name: String,
        /// Optional idle timeout override for the cloned Cell.
        #[arg(long)]
        idle_timeout: Option<String>,
        /// Optional host namespace override for the cloned Cell.
        #[arg(long)]
        host_namespace: Option<String>,
        /// Custom kubeconfig output path for the cloned Cell.
        #[arg(long)]
        kubeconfig: Option<PathBuf>,
        /// Local TCP port override for the cloned Cell (0 = auto).
        #[arg(long)]
        port: Option<u16>,
    },
    /// Print the standalone kubeconfig YAML for a Cell to stdout.
    Kubeconfig {
        /// Cell name.
        name: String,
    },
    /// Stop and cleanly destroy a Cell and its local state.
    #[command(alias = "delete")]
    Rm {
        /// Cell name.
        name: String,
    },
    /// Internal detached daemon runner for a single Cell.
    #[command(name = "_daemon", hide = true)]
    Daemon {
        /// Cell name.
        #[arg(long)]
        name: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DaemonState {
    pid: u32,
    endpoint: String,
    port: u16,
    control_sock: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ControlRequest {
    Status,
    Sleep,
    Wake,
    Snapshot { snapshot_id: String },
    FlushAndSnapshot,
    Shutdown,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ControlResponse {
    Status { status: CellStatus },
    Snapshot { info: CellSnapshotInfo },
    Revision { revision: u64 },
    Ok,
    Error { message: String },
}

fn cells_root(data_dir: &Path) -> PathBuf {
    data_dir.join("cells")
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: kill(pid, 0) checks process existence without delivering a signal.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc == 0
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn stop_pid(pid: u32) {
    if !is_pid_alive(pid) {
        return;
    }
    #[cfg(unix)]
    {
        // SAFETY: Sending SIGTERM to the recorded tachyk cell daemon PID.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !is_pid_alive(pid) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        // SAFETY: Escalating to SIGKILL after grace timeout.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

fn read_daemon_state(cell_dir: &Path) -> Option<DaemonState> {
    let raw = fs::read_to_string(cell_dir.join(DAEMON_STATE_FILE)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_daemon_state(cell_dir: &Path, state: &DaemonState) -> Result<(), CellError> {
    let tmp = cell_dir.join("daemon.json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(state)?)?;
    fs::rename(tmp, cell_dir.join(DAEMON_STATE_FILE))?;
    Ok(())
}

async fn send_control(sock_path: &Path, req: &ControlRequest) -> Result<ControlResponse, String> {
    let stream = UnixStream::connect(sock_path)
        .await
        .map_err(|e| format!("failed to connect to cell control socket: {e}"))?;
    let (read_half, mut write_half) = stream.into_split();
    let mut line = serde_json::to_string(req).map_err(|e| e.to_string())?;
    line.push('\n');
    write_half
        .write_all(line.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    write_half.flush().await.map_err(|e| e.to_string())?;

    let mut reader = BufReader::new(read_half);
    let mut resp_line = String::new();
    reader
        .read_line(&mut resp_line)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&resp_line).map_err(|e| format!("invalid control response: {e}"))
}

async fn query_cell_status(cell_dir: &Path, meta: &CellMetadata) -> CellStatus {
    if let Some(ds) = read_daemon_state(cell_dir)
        && is_pid_alive(ds.pid)
        && let Ok(ControlResponse::Status { status }) =
            send_control(&ds.control_sock, &ControlRequest::Status).await
    {
        return status;
    }
    CellStatus {
        name: meta.name.clone(),
        state: CellState::Stopped,
        endpoint: meta.endpoint.clone(),
        host_namespace: meta.host_namespace.clone(),
        kubeconfig_path: meta.kubeconfig_path.clone(),
        uptime_secs: 0,
        last_request_unix_ms: 0,
        idle_timeout_ms: meta.idle_timeout_ms,
        pod_count: 0,
        wake_count: 0,
        sleep_count: 0,
        created_at_unix_ms: meta.created_at_unix_ms,
    }
}

async fn spawn_cell_daemon(
    data_dir: &Path,
    name: &str,
) -> Result<CellStatus, Box<dyn std::error::Error>> {
    let cell_dir = cells_root(data_dir).join(name);
    let log_file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(cell_dir.join("daemon.log"))?;
    let log_err = log_file.try_clone()?;

    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("cell")
        .arg("_daemon")
        .arg("--name")
        .arg(name)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setsid() is async-signal-safe and detaches the cell daemon into its own session.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn()?;
    let child_pid = child.id();

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Err(format!(
                "tachyk cell daemon for '{name}' exited prematurely ({status}); check {}/daemon.log",
                cell_dir.display()
            )
            .into());
        }
        if let Some(ds) = read_daemon_state(&cell_dir)
            && ds.pid == child_pid
            && let Ok(ControlResponse::Status { status }) =
                send_control(&ds.control_sock, &ControlRequest::Status).await
        {
            return Ok(status);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    stop_pid(child_pid);
    Err(format!("timed out waiting for cell '{name}' daemon to become ready").into())
}

async fn run_daemon(data_dir: &Path, name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let root = cells_root(data_dir);
    let cell_dir = root.join(name);
    let meta = read_cell_metadata(&cell_dir)?;
    let instance = CellInstance::start(cell_dir.clone(), meta, None).await?;

    let sock_path = cell_dir.join(CONTROL_SOCK_FILE);
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)?;

    let ds = DaemonState {
        pid: std::process::id(),
        endpoint: instance.metadata().endpoint.clone(),
        port: instance.metadata().port,
        control_sock: sock_path.clone(),
    };
    write_daemon_state(&cell_dir, &ds)?;

    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let mut stop_tx = Some(stop_tx);

    loop {
        tokio::select! {
            _ = &mut stop_rx => break,
            _ = tokio::signal::ctrl_c() => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    continue;
                };
                let (read_half, mut write_half) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_err() || line.trim().is_empty() {
                    continue;
                }
                let resp = match serde_json::from_str::<ControlRequest>(&line) {
                    Ok(ControlRequest::Status) => ControlResponse::Status {
                        status: instance.status().await,
                    },
                    Ok(ControlRequest::Sleep) => match instance.sleep().await {
                        Ok(status) => ControlResponse::Status { status },
                        Err(e) => ControlResponse::Error { message: e.to_string() },
                    },
                    Ok(ControlRequest::Wake) => match instance.wake().await {
                        Ok(status) => ControlResponse::Status { status },
                        Err(e) => ControlResponse::Error { message: e.to_string() },
                    },
                    Ok(ControlRequest::FlushAndSnapshot) => {
                        match instance.flush_and_snapshot_store().await {
                            Ok(revision) => ControlResponse::Revision { revision },
                            Err(e) => ControlResponse::Error { message: e.to_string() },
                        }
                    }
                    Ok(ControlRequest::Snapshot { snapshot_id }) => {
                        match instance.flush_and_snapshot_store().await {
                            Ok(revision) => {
                                match create_store_snapshot_on_disk(
                                    &root,
                                    &cell_dir,
                                    instance.metadata(),
                                    &snapshot_id,
                                    revision,
                                ) {
                                    Ok(info) => ControlResponse::Snapshot { info },
                                    Err(e) => ControlResponse::Error { message: e.to_string() },
                                }
                            }
                            Err(e) => ControlResponse::Error { message: e.to_string() },
                        }
                    }
                    Ok(ControlRequest::Shutdown) => {
                        if let Some(tx) = stop_tx.take() {
                            let _ = tx.send(());
                        }
                        ControlResponse::Ok
                    }
                    Err(e) => ControlResponse::Error {
                        message: format!("invalid request: {e}"),
                    },
                };
                if let Ok(mut out) = serde_json::to_string(&resp) {
                    out.push('\n');
                    let _ = write_half.write_all(out.as_bytes()).await;
                    let _ = write_half.flush().await;
                }
            }
        }
    }

    instance.shutdown().await;
    let _ = fs::remove_file(&sock_path);
    let _ = fs::remove_file(cell_dir.join(DAEMON_STATE_FILE));
    Ok(())
}

async fn resolve_cli_clone_source(
    root: &Path,
    source: &str,
) -> Result<(PathBuf, bool, String), Box<dyn std::error::Error>> {
    // 1. "<cell>@<snapshot>"
    if let Some((cell_name, snap_id)) = source.split_once('@') {
        let snap_dir = root.join(SNAPSHOTS_DIR).join(cell_name).join(snap_id);
        if !snap_dir.is_dir() {
            return Err(format!("snapshot '{source}' not found").into());
        }
        let default_tls = read_cell_metadata(&root.join(cell_name))
            .map(|m| m.tls)
            .unwrap_or(true);
        return Ok((snap_dir.join("store"), default_tls, source.to_string()));
    }

    // 2. Existing cell "<cell>"
    let cell_dir = root.join(source);
    if cell_dir.is_dir() && cell_dir.join("cell.json").is_file() {
        let meta = read_cell_metadata(&cell_dir)?;
        if let Some(ds) = read_daemon_state(&cell_dir)
            && is_pid_alive(ds.pid)
        {
            match send_control(&ds.control_sock, &ControlRequest::FlushAndSnapshot).await {
                Ok(ControlResponse::Revision { .. }) => {}
                Ok(ControlResponse::Error { message }) => return Err(message.into()),
                Err(e) => return Err(e.into()),
                _ => {}
            }
        } else {
            let store = Store::open(cell_dir.join("store"), StoreConfig::default())?;
            store.snapshot()?;
        }
        return Ok((cell_dir.join("store"), meta.tls, source.to_string()));
    }

    // 3. Unique snapshot id across all cells
    let snaps_root = root.join(SNAPSHOTS_DIR);
    if snaps_root.is_dir() {
        let mut matches = Vec::new();
        for cell_entry in fs::read_dir(&snaps_root)? {
            let cell_entry = cell_entry?;
            let candidate = cell_entry.path().join(source);
            if candidate.is_dir() && candidate.join(SNAPSHOT_MANIFEST_FILE).is_file() {
                let cell_name = cell_entry.file_name().to_string_lossy().into_owned();
                matches.push((cell_name, candidate));
            }
        }
        if matches.len() == 1 {
            let (cell_name, snap_dir) = matches.remove(0);
            let default_tls = read_cell_metadata(&root.join(&cell_name))
                .map(|m| m.tls)
                .unwrap_or(true);
            return Ok((
                snap_dir.join("store"),
                default_tls,
                format!("{cell_name}@{source}"),
            ));
        }
    }

    Err(format!("cell or snapshot '{source}' not found").into())
}

/// Entry point for `tachyk cell ...`.
pub async fn run_cell_cmd(data_dir: &Path, cmd: CellCmd) -> Result<(), Box<dyn std::error::Error>> {
    let root = cells_root(data_dir);
    match cmd {
        CellCmd::Create {
            name,
            idle_timeout,
            host_namespace,
            kubeconfig,
            port,
            no_tls,
        } => {
            let started = Instant::now();
            validate_cell_name(&name)?;
            let idle_dur = match idle_timeout {
                Some(ref s) => Some(parse_duration(s)?),
                None => None,
            };
            fs::create_dir_all(&root)?;
            let cell_dir = root.join(&name);
            if cell_dir.exists() {
                return Err(format!("cell '{name}' already exists").into());
            }

            let cfg = CellConfig {
                name: name.clone(),
                host_namespace,
                idle_timeout: idle_dur,
                port,
                kubeconfig_path: kubeconfig,
                tls: !no_tls,
            };
            initialize_cell_on_disk(&cell_dir, &cfg, None)?;
            let status = spawn_cell_daemon(data_dir, &name).await?;
            println!(
                "Cell '{}' created in {}ms",
                status.name,
                started.elapsed().as_millis()
            );
            println!("  state:          {}", status.state);
            println!("  endpoint:       {}", status.endpoint);
            println!("  host_namespace: {}", status.host_namespace);
            println!("  kubeconfig:     {}", status.kubeconfig_path.display());
            if let Some(ms) = status.idle_timeout_ms {
                println!("  idle_timeout:   {}ms", ms);
            }
            Ok(())
        }
        CellCmd::Ls { json } => {
            let mut rows = Vec::new();
            if root.is_dir() {
                let mut entries: Vec<_> = fs::read_dir(&root)?.filter_map(Result::ok).collect();
                entries.sort_by_key(|e| e.file_name());
                for entry in entries {
                    let path = entry.path();
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !path.is_dir() || name.starts_with('.') {
                        continue;
                    }
                    if let Ok(meta) = read_cell_metadata(&path) {
                        rows.push(query_cell_status(&path, &meta).await);
                    }
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&rows)?);
                return Ok(());
            }
            if rows.is_empty() {
                println!("No cells found.");
                return Ok(());
            }
            println!(
                "{:<18} {:<10} {:<28} {:<8} {:<16} {:<5}",
                "NAME", "STATE", "ENDPOINT", "UPTIME", "LAST_REQUEST_MS", "PODS"
            );
            for r in rows {
                println!(
                    "{:<18} {:<10} {:<28} {:<8} {:<16} {:<5}",
                    r.name,
                    r.state,
                    r.endpoint,
                    format!("{}s", r.uptime_secs),
                    r.last_request_unix_ms,
                    r.pod_count
                );
            }
            Ok(())
        }
        CellCmd::Status { name, json } => {
            let cell_dir = root.join(&name);
            if !cell_dir.is_dir() {
                return Err(format!("cell '{name}' not found").into());
            }
            let meta = read_cell_metadata(&cell_dir)?;
            let status = query_cell_status(&cell_dir, &meta).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!("Cell:           {}", status.name);
                println!("State:          {}", status.state);
                println!("Endpoint:       {}", status.endpoint);
                println!("Host Namespace: {}", status.host_namespace);
                println!("Kubeconfig:     {}", status.kubeconfig_path.display());
                println!("Uptime:         {}s", status.uptime_secs);
                println!("Last Request:   {} (unix ms)", status.last_request_unix_ms);
                println!("Pods:           {}", status.pod_count);
                println!(
                    "Sleeps / Wakes: {} / {}",
                    status.sleep_count, status.wake_count
                );
            }
            Ok(())
        }
        CellCmd::Sleep { name } => {
            let cell_dir = root.join(&name);
            let Some(ds) = read_daemon_state(&cell_dir) else {
                return Err(format!("cell '{name}' is not running").into());
            };
            if !is_pid_alive(ds.pid) {
                return Err(format!("cell '{name}' is not running").into());
            }
            match send_control(&ds.control_sock, &ControlRequest::Sleep).await? {
                ControlResponse::Status { status } => {
                    println!("Cell '{}' is now {}", status.name, status.state);
                    Ok(())
                }
                ControlResponse::Error { message } => Err(message.into()),
                _ => Ok(()),
            }
        }
        CellCmd::Wake { name } => {
            let cell_dir = root.join(&name);
            if !cell_dir.is_dir() {
                return Err(format!("cell '{name}' not found").into());
            }
            if let Some(ds) = read_daemon_state(&cell_dir)
                && is_pid_alive(ds.pid)
            {
                match send_control(&ds.control_sock, &ControlRequest::Wake).await? {
                    ControlResponse::Status { status } => {
                        println!(
                            "Cell '{}' is now {} at {}",
                            status.name, status.state, status.endpoint
                        );
                        return Ok(());
                    }
                    ControlResponse::Error { message } => return Err(message.into()),
                    _ => return Ok(()),
                }
            }
            let status = spawn_cell_daemon(data_dir, &name).await?;
            println!(
                "Cell '{}' started ({}) at {}",
                status.name, status.state, status.endpoint
            );
            Ok(())
        }
        CellCmd::Snapshot { name, snapshot_id } => {
            let started = Instant::now();
            validate_cell_name(&name)?;
            validate_cell_name(&snapshot_id)?;
            let cell_dir = root.join(&name);
            if !cell_dir.is_dir() {
                return Err(format!("cell '{name}' not found").into());
            }
            let info = if let Some(ds) = read_daemon_state(&cell_dir)
                && is_pid_alive(ds.pid)
            {
                match send_control(
                    &ds.control_sock,
                    &ControlRequest::Snapshot {
                        snapshot_id: snapshot_id.clone(),
                    },
                )
                .await?
                {
                    ControlResponse::Snapshot { info } => info,
                    ControlResponse::Error { message } => return Err(message.into()),
                    _ => return Err("unexpected control response".into()),
                }
            } else {
                let meta = read_cell_metadata(&cell_dir)?;
                let store = Store::open(cell_dir.join("store"), StoreConfig::default())?;
                let rev = store.snapshot()?.snapshot_rev;
                create_store_snapshot_on_disk(&root, &cell_dir, &meta, &snapshot_id, rev)?
            };
            println!(
                "Snapshot '{}@{}' created in {}ms (rev={}, hardlinked={}, copied={}, bytes={})",
                info.cell_name,
                info.snapshot_id,
                started.elapsed().as_millis(),
                info.revision,
                info.hardlinked_files,
                info.copied_files,
                info.total_bytes
            );
            Ok(())
        }
        CellCmd::Clone {
            source,
            new_name,
            idle_timeout,
            host_namespace,
            kubeconfig,
            port,
        } => {
            let started = Instant::now();
            validate_cell_name(&new_name)?;
            fs::create_dir_all(&root)?;
            let dest_dir = root.join(&new_name);
            if dest_dir.exists() {
                return Err(format!("cell '{new_name}' already exists").into());
            }

            let idle_dur = match idle_timeout {
                Some(ref s) => Some(parse_duration(s)?),
                None => None,
            };
            let (src_store, default_tls, cloned_from) =
                resolve_cli_clone_source(&root, &source).await?;
            let cfg = CellConfig {
                name: new_name.clone(),
                host_namespace,
                idle_timeout: idle_dur,
                port,
                kubeconfig_path: kubeconfig,
                tls: default_tls,
            };
            initialize_cell_on_disk(&dest_dir, &cfg, Some(cloned_from.clone()))?;
            clone_store_dir(&src_store, &dest_dir.join("store"))?;
            let status = spawn_cell_daemon(data_dir, &new_name).await?;
            println!(
                "Cell '{}' cloned from '{}' in {}ms",
                status.name,
                cloned_from,
                started.elapsed().as_millis()
            );
            println!("  state:          {}", status.state);
            println!("  endpoint:       {}", status.endpoint);
            println!("  host_namespace: {}", status.host_namespace);
            println!("  kubeconfig:     {}", status.kubeconfig_path.display());
            Ok(())
        }
        CellCmd::Kubeconfig { name } => {
            let cell_dir = root.join(&name);
            if !cell_dir.is_dir() {
                return Err(format!("cell '{name}' not found").into());
            }
            let meta = read_cell_metadata(&cell_dir)?;
            let yaml = fs::read_to_string(&meta.kubeconfig_path)?;
            print!("{yaml}");
            Ok(())
        }
        CellCmd::Rm { name } => {
            let cell_dir = root.join(&name);
            if !cell_dir.is_dir() {
                return Err(format!("cell '{name}' not found").into());
            }
            if let Some(ds) = read_daemon_state(&cell_dir)
                && is_pid_alive(ds.pid)
            {
                let _ = send_control(&ds.control_sock, &ControlRequest::Shutdown).await;
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline && is_pid_alive(ds.pid) {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                if is_pid_alive(ds.pid) {
                    stop_pid(ds.pid);
                }
            }
            fs::remove_dir_all(&cell_dir)?;
            println!("Cell '{name}' removed.");
            Ok(())
        }
        CellCmd::Daemon { name } => run_daemon(data_dir, &name).await,
    }
}

/// Returns sorted names of all Cells initialized under `<data_dir>/cells/`.
pub fn list_cell_names(data_dir: &Path) -> Vec<String> {
    let root = cells_root(data_dir);
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() && p.join("cell.json").is_file() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    names
}

/// Suspends (puts to sleep) the named Cell via its Auto-Sleep control socket.
///
/// Returns the resulting `CellStatus`. If the Cell exists on disk but its
/// daemon is not currently running, returns its offline status without error.
pub async fn suspend_cell(data_dir: &Path, name: &str) -> Result<CellStatus, String> {
    validate_cell_name(name).map_err(|e| e.to_string())?;
    let cell_dir = cells_root(data_dir).join(name);
    if !cell_dir.is_dir() || !cell_dir.join("cell.json").is_file() {
        return Err(format!("cell '{name}' not found"));
    }
    let meta = read_cell_metadata(&cell_dir).map_err(|e| e.to_string())?;
    if let Some(ds) = read_daemon_state(&cell_dir)
        && is_pid_alive(ds.pid)
    {
        match send_control(&ds.control_sock, &ControlRequest::Sleep).await {
            Ok(ControlResponse::Status { status }) => return Ok(status),
            Ok(ControlResponse::Error { message }) => return Err(message),
            Ok(_) => {}
            Err(e) => return Err(format!("failed to suspend cell '{name}': {e}")),
        }
    }
    Ok(query_cell_status(&cell_dir, &meta).await)
}

/// Resumes (wakes) the named Cell via its control socket, or starts its daemon
/// if it is currently stopped.
pub async fn resume_cell(data_dir: &Path, name: &str) -> Result<CellStatus, String> {
    validate_cell_name(name).map_err(|e| e.to_string())?;
    let cell_dir = cells_root(data_dir).join(name);
    if !cell_dir.is_dir() || !cell_dir.join("cell.json").is_file() {
        return Err(format!("cell '{name}' not found"));
    }
    if let Some(ds) = read_daemon_state(&cell_dir)
        && is_pid_alive(ds.pid)
    {
        match send_control(&ds.control_sock, &ControlRequest::Wake).await {
            Ok(ControlResponse::Status { status }) => return Ok(status),
            Ok(ControlResponse::Error { message }) => return Err(message),
            Ok(_) => {
                let meta = read_cell_metadata(&cell_dir).map_err(|e| e.to_string())?;
                return Ok(query_cell_status(&cell_dir, &meta).await);
            }
            Err(e) => return Err(format!("failed to resume cell '{name}': {e}")),
        }
    }
    spawn_cell_daemon(data_dir, name)
        .await
        .map_err(|e| format!("failed to start cell '{name}': {e}"))
}
