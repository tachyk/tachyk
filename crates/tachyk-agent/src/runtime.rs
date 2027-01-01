use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static OCI_CONTAINER_SEQ: AtomicU64 = AtomicU64::new(1);
use std::str::FromStr;
use std::time::Duration;
use tachyk_scheduler::Pod;
use tokio::process::{Child, Command};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuntimeMode {
    #[default]
    Auto,
    Oci,
    LinuxNs,
    Sandbox,
}

impl FromStr for RuntimeMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "oci" => Ok(Self::Oci),
            "linux-ns" | "linux_ns" | "ns" => Ok(Self::LinuxNs),
            "sandbox" | "process" => Ok(Self::Sandbox),
            other => Err(format!(
                "unknown runtime mode '{other}' (expected: auto, oci, linux-ns, sandbox)"
            )),
        }
    }
}

impl fmt::Display for RuntimeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Oci => f.write_str("oci"),
            Self::LinuxNs => f.write_str("linux-ns"),
            Self::Sandbox => f.write_str("sandbox"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeBackendKind {
    Oci { binary: PathBuf, name: String },
    LinuxNs { uts_ipc: bool },
    Sandbox,
}

impl RuntimeBackendKind {
    pub fn as_str(&self) -> String {
        match self {
            Self::Oci { name, .. } => format!("oci:{name}"),
            Self::LinuxNs { uts_ipc: true } => "linux-ns(user+pid+uts+ipc)".to_string(),
            Self::LinuxNs { uts_ipc: false } => "linux-ns(user+pid)".to_string(),
            Self::Sandbox => "sandbox".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeCapabilities {
    pub oci_binary: Option<(String, PathBuf)>,
    pub linux_user_pid_ns: bool,
    pub linux_uts_ipc_ns: bool,
    pub cgroups_v2_mounted: bool,
    pub cgroups_v2_writable: bool,
    pub pdeathsig_supported: bool,
    pub overlayfs_supported: bool,
    pub erofs_supported: bool,
    pub composefs_ready: bool,
}

impl RuntimeCapabilities {
    /// Probes host container/isolation capabilities non-fatally. Never panics or requires root.
    pub fn probe() -> Self {
        // Do not fall back to a host runc binary. tachyk ships crun in the appliance
        // and otherwise uses its built-in namespace runtime, so unpinned runc CVEs
        // are not executed by the agent.
        let oci_binary = find_in_path("crun").map(|p| ("crun".to_string(), p));

        #[cfg(target_os = "linux")]
        let (linux_user_pid_ns, linux_uts_ipc_ns) = {
            let pid_ok = StdCommand::new("unshare")
                .args(["-r", "-p", "-f", "--mount-proc", "true"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let uts_ipc_ok = if pid_ok {
                StdCommand::new("unshare")
                    .args(["-r", "-u", "-i", "true"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            } else {
                false
            };
            (pid_ok, uts_ipc_ok)
        };
        #[cfg(not(target_os = "linux"))]
        let (linux_user_pid_ns, linux_uts_ipc_ns) = (false, false);

        #[cfg(target_os = "linux")]
        let (cgroups_v2_mounted, cgroups_v2_writable) = probe_cgroups_v2();
        #[cfg(not(target_os = "linux"))]
        let (cgroups_v2_mounted, cgroups_v2_writable) = (false, false);

        let overlayfs_supported = probe_overlayfs_supported();
        let erofs_supported = crate::composefs::probe_erofs_supported();
        let composefs_ready =
            erofs_supported && overlayfs_supported && probe_overlayfs_metacopy_supported();

        Self {
            oci_binary,
            linux_user_pid_ns,
            linux_uts_ipc_ns,
            cgroups_v2_mounted,
            cgroups_v2_writable,
            pdeathsig_supported: cfg!(target_os = "linux"),
            overlayfs_supported,
            erofs_supported,
            composefs_ready,
        }
    }

    /// Selects the strongest permitted isolation backend, degrading gracefully if a requested
    /// backend is unavailable on this host.
    pub fn select_backend(&self, mode: RuntimeMode) -> RuntimeBackendKind {
        match mode {
            RuntimeMode::Auto => {
                if let Some((name, binary)) = &self.oci_binary {
                    RuntimeBackendKind::Oci {
                        binary: binary.clone(),
                        name: name.clone(),
                    }
                } else if self.linux_user_pid_ns {
                    RuntimeBackendKind::LinuxNs {
                        uts_ipc: self.linux_uts_ipc_ns,
                    }
                } else {
                    RuntimeBackendKind::Sandbox
                }
            }
            RuntimeMode::Oci => {
                if let Some((name, binary)) = &self.oci_binary {
                    RuntimeBackendKind::Oci {
                        binary: binary.clone(),
                        name: name.clone(),
                    }
                } else if self.linux_user_pid_ns {
                    RuntimeBackendKind::LinuxNs {
                        uts_ipc: self.linux_uts_ipc_ns,
                    }
                } else {
                    RuntimeBackendKind::Sandbox
                }
            }
            RuntimeMode::LinuxNs => {
                if self.linux_user_pid_ns {
                    RuntimeBackendKind::LinuxNs {
                        uts_ipc: self.linux_uts_ipc_ns,
                    }
                } else {
                    RuntimeBackendKind::Sandbox
                }
            }
            RuntimeMode::Sandbox => RuntimeBackendKind::Sandbox,
        }
    }
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn probe_cgroups_v2() -> (bool, bool) {
    let mounted = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
    if !mounted {
        return (false, false);
    }
    let test_dir = PathBuf::from(format!(
        "/sys/fs/cgroup/tachyk-probe-{}",
        std::process::id()
    ));
    let writable = if fs::create_dir(&test_dir).is_ok() {
        let _ = fs::remove_dir(&test_dir);
        true
    } else {
        false
    };
    (mounted, writable)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostResources {
    pub cpu_millis: u64,
    pub mem_mib: u64,
}

/// Auto-detects host CPU (millicores) and RAM (MiB) without external dependencies.
pub fn detect_host_resources() -> HostResources {
    let cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1) as u64;
    let cpu_millis = cpus.saturating_mul(1000);

    #[cfg(target_os = "linux")]
    let mem_mib = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|txt| {
            txt.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|kb| kb.parse::<u64>().ok())
                .map(|kb| (kb / 1024).max(256))
        })
        .unwrap_or(4096);
    #[cfg(not(target_os = "linux"))]
    let mem_mib = 4096;

    HostResources {
        cpu_millis,
        mem_mib,
    }
}

/// Optional Linux workload isolation settings applied when spawning a pod process.
#[derive(Debug, Clone, Default)]
pub struct WorkloadIsolationOptions {
    /// When true, applies `SeccompProfile::for_workload()` via async-signal-safe `pre_exec`
    /// on direct process workloads (`RuntimeBackendKind::Sandbox`).
    pub enable_seccomp: bool,
    /// When true, prepares a per-pod Linux Landlock LSM ruleset in the parent and enforces it
    /// via async-signal-safe `pre_exec` on direct process workloads (`RuntimeBackendKind::Sandbox`).
    pub enable_landlock: bool,
    /// When true, marks spawned workloads non-dumpable (`PR_SET_DUMPABLE(0)`) to block
    /// unprivileged `ptrace` and core dumps.
    pub disable_dumpable: bool,
    /// When true, drops dangerous Linux capabilities from the workload bounding set via
    /// best-effort `PR_CAPBSET_DROP`.
    pub drop_bounding_caps: bool,
    /// Optional cgroup v2 root directory (defaults to `/sys/fs/cgroup/tachyk` when `None`).
    pub cgroup_root: Option<PathBuf>,
    /// Container image rootfs storage driver (`auto`, `composefs`, or `overlayfs`).
    pub image_store: crate::composefs::ImageStoreMode,
}

pub struct SpawnedPodProcess {
    pub child: Child,
    pub pid: u32,
    pub pgid: i32,
    pub workdir: PathBuf,
    pub stdout_log: PathBuf,
    pub stderr_log: PathBuf,
    pub backend_name: String,
    pub oci_cleanup: Option<(PathBuf, String, PathBuf)>,
    pub overlay_merged: Option<PathBuf>,
    pub cgroup_dir: Option<PathBuf>,
    pub seccomp_enforced: bool,
    pub landlock_enforced: bool,
}

pub(crate) fn sanitize_path_component(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PodVolumeFile {
    pub path: String,
    pub content_b64: String,
    #[serde(default)]
    pub mode: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PodVolumeSpec {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub medium: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_path_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_pull_policy: Option<String>,
    #[serde(default)]
    pub files: Vec<PodVolumeFile>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerSecurityContext {
    #[serde(default)]
    pub run_as_user: Option<i64>,
    #[serde(default)]
    pub run_as_group: Option<i64>,
    #[serde(default)]
    pub fs_group: Option<i64>,
    #[serde(default)]
    pub run_as_non_root: Option<bool>,
    #[serde(default)]
    pub read_only_root_filesystem: Option<bool>,
    #[serde(default)]
    pub privileged: Option<bool>,
    #[serde(default)]
    pub allow_privilege_escalation: Option<bool>,
    #[serde(default)]
    pub sysctls: BTreeMap<String, String>,
    /// Effective seccomp profile type (RuntimeDefault, Localhost, or Unconfined).
    #[serde(default)]
    pub seccomp_profile: Option<String>,
    /// Pod spec.hostUsers. false requests a user namespace.
    #[serde(default)]
    pub host_users: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PodHostAlias {
    pub ip: String,
    #[serde(default)]
    pub hostnames: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerCgroupResources {
    #[serde(default)]
    pub cpu_request_millis: Option<u64>,
    #[serde(default)]
    pub cpu_limit_millis: Option<u64>,
    #[serde(default)]
    pub memory_request_bytes: Option<u64>,
    #[serde(default)]
    pub memory_limit_bytes: Option<u64>,
}

/// Converts Kubernetes CPU millicores request to OCI Linux CPU shares (range 2..=262144).
pub fn k8s_cpu_millis_to_oci_shares(millis: u64) -> u64 {
    ((millis.saturating_mul(1024)) / 1000).clamp(2, 262_144)
}

/// Builds an OCI `linux.resources` JSON object for container launch.
/// Returns `None` when no CPU or memory constraints are configured.
pub fn build_oci_linux_resources_json(res: &ContainerCgroupResources) -> Option<String> {
    let mut cpu_fields = Vec::new();
    if let Some(req_m) = res.cpu_request_millis.filter(|&v| v > 0) {
        cpu_fields.push(format!(
            r#""shares": {}"#,
            k8s_cpu_millis_to_oci_shares(req_m)
        ));
    }
    if let Some(lim_m) = res.cpu_limit_millis.filter(|&v| v > 0) {
        let quota = lim_m.saturating_mul(100);
        cpu_fields.push(format!(r#""quota": {quota}, "period": 100000"#));
    }
    let mut mem_fields = Vec::new();
    if let Some(lim_b) = res.memory_limit_bytes.filter(|&v| v > 0) {
        mem_fields.push(format!(r#""limit": {lim_b}"#));
    }
    if let Some(req_b) = res.memory_request_bytes.filter(|&v| v > 0) {
        mem_fields.push(format!(r#""reservation": {req_b}"#));
    }
    let mut parts = Vec::new();
    if !cpu_fields.is_empty() {
        parts.push(format!(r#""cpu": {{ {} }}"#, cpu_fields.join(", ")));
    }
    if !mem_fields.is_empty() {
        parts.push(format!(r#""memory": {{ {} }}"#, mem_fields.join(", ")));
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!("{{ {} }}", parts.join(", ")))
    }
}

/// Builds an OCI `LinuxResources` JSON payload for `crun update --resources -`.
/// Explicitly resets removed limits (`quota: -1`, `memory.limit: -1`) so cgroup v2
/// `cpu.max` and `memory.max` return to `max` on limit removal.
pub fn build_oci_update_resources_json(res: &ContainerCgroupResources) -> String {
    let shares = res
        .cpu_request_millis
        .filter(|&v| v > 0)
        .map(k8s_cpu_millis_to_oci_shares)
        .unwrap_or(2);
    let quota: i64 = res
        .cpu_limit_millis
        .filter(|&v| v > 0)
        .map(|m| (m.saturating_mul(100)).min(i64::MAX as u64) as i64)
        .unwrap_or(-1);
    let mem_limit: i64 = res
        .memory_limit_bytes
        .filter(|&v| v > 0)
        .map(|b| b.min(i64::MAX as u64) as i64)
        .unwrap_or(-1);
    let mut mem_parts = vec![format!(r#""limit": {mem_limit}"#)];
    if let Some(req_b) = res.memory_request_bytes.filter(|&v| v > 0) {
        mem_parts.push(format!(r#""reservation": {req_b}"#));
    }
    format!(
        r#"{{ "cpu": {{ "shares": {shares}, "quota": {quota}, "period": 100000 }}, "memory": {{ {} }} }}"#,
        mem_parts.join(", ")
    )
}

/// Applies an in-place cgroup resource update to a running OCI container via `<oci_bin> update`.
pub async fn apply_oci_cgroup_update(
    oci_bin: &str,
    oci_root: Option<&str>,
    container_id: &str,
    res: &ContainerCgroupResources,
) -> io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let payload = build_oci_update_resources_json(res);
    let mut cmd = tokio::process::Command::new(oci_bin);
    if let Some(root) = oci_root.filter(|s| !s.is_empty()) {
        cmd.args(["--root", root]);
    }
    cmd.args(["update", "--resources", "-", container_id]);
    cmd.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }
    let out = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "oci update timed out"))??;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::other(format!(
            "oci update failed: {}",
            err.trim()
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContainerVolumeMount {
    pub name: String,
    pub mount_path: String,
    #[serde(default)]
    pub sub_path: Option<String>,
    #[serde(default)]
    pub read_only: bool,
}

const INTERNAL_CONTROL_ENV_KEYS: &[&str] = &[
    "TACHYK_ROOTFS",
    "TACHYK_IMAGE",
    "TACHYK_VOLUMES_JSON",
    "TACHYK_MOUNTS_JSON",
    "TACHYK_CONTAINERS_JSON",
    "TACHYK_INIT_CONTAINERS_JSON",
    "TACHYK_INIT_LAUNCH_JSON",
    "TACHYK_PROBES_JSON",
    "TACHYK_WORKDIR",
    "TACHYK_POD_VOLUMES_DIR",
    "TACHYK_COMBINED_LOG",
    "TACHYK_SECURITY_CONTEXT_JSON",
    "TACHYK_HOST_ALIASES_JSON",
    "TACHYK_HOST_PORTS_JSON",
    "TACHYK_POD_HOSTNAME",
    "TACHYK_POD_SUBDOMAIN",
    "TACHYK_SET_HOSTNAME_AS_FQDN",
    "TACHYK_POD_NAMESPACE",
    "TACHYK_TERM_MSG_PATH",
    "TACHYK_TERM_MSG_POLICY",
    "TACHYK_DNS_CONFIG_JSON",
    "TACHYK_HOST_NETWORK",
    "TACHYK_POD_NETNS_PATH",
    "TACHYK_LIFECYCLE_JSON",
    "TACHYK_CONTAINER_STDIN",
    "TACHYK_CDI_INJECTION_JSON",
];

fn is_internal_control_env(k: &str) -> bool {
    INTERNAL_CONTROL_ENV_KEYS.contains(&k)
}

pub fn pod_workdir_folder_name(namespace: &str, name: &str) -> String {
    format!(
        "{}_{}",
        sanitize_path_component(namespace),
        sanitize_path_component(name)
    )
}

/// Deterministic OCI runtime state directory under `work_root` so `run`, `exec`,
/// `update`, `kill`, and `delete` always share the same `--root` regardless of `XDG_RUNTIME_DIR`.
pub fn oci_state_root(work_root: &Path) -> PathBuf {
    work_root.join(".oci-state")
}

/// Waits briefly for an OCI runtime (`crun` / `runc`) to materialize its container state
/// sentinel (`status` or `state.json`) under `state_root/<cid>` before probes, lifecycle
/// hooks, or `pods/exec` invoke `<oci_bin> exec <cid>`.
///
/// Short-circuits immediately if the child process exits so fast-exiting containers incur
/// no extra latency.
pub async fn wait_for_oci_state_ready(
    child: &mut Child,
    oci_cleanup: Option<&(PathBuf, String, PathBuf)>,
    timeout: Duration,
) -> bool {
    let Some((_, cid, state_root)) = oci_cleanup else {
        return true;
    };
    let cid_dir = state_root.join(cid);
    let crun_status = cid_dir.join("status");
    let runc_state = cid_dir.join("state.json");
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if crun_status.exists() || runc_state.exists() {
            return true;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            return false;
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return false;
        }
        let step = Duration::from_millis(10).min(deadline.saturating_duration_since(now));
        tokio::time::sleep(step).await;
    }
}

pub fn pod_workdir_path(work_root: &Path, namespace: &str, name: &str) -> PathBuf {
    work_root.join(pod_workdir_folder_name(namespace, name))
}

/// Materializes Pod volumes under `<pod_workdir>/volumes/<volume_name>`.
/// For `emptyDir`, ensures the directory exists without disturbing existing data.
/// For `files` volumes (configMap/secret/downwardAPI/projected/serviceAccount),
/// writes files atomically so running containers observe live downwardAPI updates.
fn apply_fs_group(path: &Path, fs_group: Option<u32>, is_dir: bool) {
    let Some(gid) = fs_group else {
        return;
    };
    let _ = crate::idmap::apply_fs_group_idmap_or_chown(path, gid, is_dir);
}

/// Adds read and execute permission for group and other on a directory the agent
/// created for pod workloads, so non-root containers can traverse it even when
/// the agent inherited a restrictive umask such as 0077. Existing owner bits and
/// special bits are kept. Secret volume directories keep their explicit 0700 mode.
#[cfg(unix)]
pub(crate) fn ensure_container_traversable_dir(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(dir)
        && meta.is_dir()
    {
        let mode = meta.permissions().mode();
        if mode & 0o055 != 0o055 {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o055));
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn ensure_container_traversable_dir(_dir: &Path) {}

/// Make an agent-owned directory readable and traversable without following a
/// symbolic link. This adds no write permission and does not change the
/// process-wide umask, so private files retain their restrictive modes.
#[cfg(unix)]
pub(crate) fn set_agent_traversable_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    let mode = file.metadata()?.permissions().mode() & 0o7777;
    if mode & 0o055 != 0o055 {
        file.set_permissions(fs::Permissions::from_mode(mode | 0o055))?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn set_agent_traversable_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Create a workload directory path and make every level below the agent's
/// work directory traversable, including intermediate pod directories.
/// Directories above the configured work directory are left unchanged.
pub(crate) fn prepare_container_workdir_dirs(work_root: &Path, dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let Ok(relative) = dir.strip_prefix(work_root) else {
        ensure_container_traversable_dir(dir);
        return Ok(());
    };
    // The configured work directory itself may be an operator-provided symlink.
    #[cfg(unix)]
    let mut current = fs::canonicalize(work_root)?;
    #[cfg(not(unix))]
    let mut current = work_root.to_path_buf();
    set_agent_traversable_dir(&current)?;
    for component in relative.components() {
        match component {
            std::path::Component::Normal(part) => {
                current.push(part);
                set_agent_traversable_dir(&current)?;
            }
            std::path::Component::CurDir => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "workload directory contains an invalid path component",
                ));
            }
        }
    }
    Ok(())
}

pub fn materialize_pod_volumes(volumes_root: &Path, volumes: &[PodVolumeSpec]) -> io::Result<()> {
    materialize_pod_volumes_with_fs_group(volumes_root, volumes, None)
}

pub fn materialize_pod_volumes_with_fs_group(
    volumes_root: &Path,
    volumes: &[PodVolumeSpec],
    fs_group: Option<u32>,
) -> io::Result<()> {
    fs::create_dir_all(volumes_root)?;
    ensure_container_traversable_dir(volumes_root);
    for vol in volumes {
        let vol_dir = volumes_root.join(sanitize_path_component(&vol.name));
        if vol.kind == "image" {
            // Image volumes are prepared asynchronously by the agent (OCI pull -> symlink).
            continue;
        }
        if (vol.kind == "persistentVolumeClaim" || vol.kind == "hostPath")
            && let Some(ref backing_str) = vol.host_path
            && !backing_str.is_empty()
        {
            let backing = Path::new(backing_str);
            let exists = fs::symlink_metadata(backing).is_ok();
            let mut is_dir_backing = backing.is_dir();
            if !exists {
                match vol.host_path_type.as_deref() {
                    Some("FileOrCreate") => {
                        if let Some(parent) = backing.parent() {
                            fs::create_dir_all(parent)?;
                        }
                        fs::OpenOptions::new()
                            .create(true)
                            .write(true)
                            .truncate(false)
                            .open(backing)?;
                        is_dir_backing = false;
                    }
                    Some(t @ ("File" | "Directory" | "Socket" | "CharDevice" | "BlockDevice")) => {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("hostPath {} does not exist (type={t})", backing.display()),
                        ));
                    }
                    _ => {
                        fs::create_dir_all(backing)?;
                        is_dir_backing = true;
                    }
                }
            }
            #[cfg(unix)]
            {
                let already_linked = fs::symlink_metadata(&vol_dir)
                    .ok()
                    .filter(|m| m.file_type().is_symlink())
                    .and_then(|_| fs::read_link(&vol_dir).ok())
                    .is_some_and(|t| t == backing);
                if !already_linked {
                    if let Ok(meta) = fs::symlink_metadata(&vol_dir) {
                        if meta.file_type().is_symlink() || meta.is_file() {
                            let _ = fs::remove_file(&vol_dir);
                        } else if meta.is_dir() {
                            let _ = fs::remove_dir_all(&vol_dir);
                        }
                    }
                    std::os::unix::fs::symlink(backing, &vol_dir)?;
                }
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(&vol_dir)?;
            }
            if is_dir_backing {
                apply_fs_group(backing, fs_group, true);
            }
            continue;
        }
        fs::create_dir_all(&vol_dir)?;
        // Projected, ConfigMap, Secret and DownwardAPI volumes share kind "files".
        // Their directory must be traversable by the container user regardless of
        // the agent umask. File modes stay as projected.
        if vol.kind == "files" || vol.kind == "projected" {
            ensure_container_traversable_dir(&vol_dir);
        }
        if vol.kind == "emptyDir" {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = if fs_group.is_some() { 0o2777 } else { 0o777 };
                let _ = fs::set_permissions(&vol_dir, fs::Permissions::from_mode(mode));
            }
            apply_fs_group(&vol_dir, fs_group, true);
            continue;
        }
        apply_fs_group(&vol_dir, fs_group, true);
        let mut expected = std::collections::BTreeSet::new();
        for f in &vol.files {
            let rel = f.path.trim_start_matches('/');
            if rel.is_empty() || rel.split('/').any(|c| c == "..") {
                continue;
            }
            expected.insert(rel.to_string());
            let target = vol_dir.join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
                ensure_container_traversable_dir(parent);
                apply_fs_group(parent, fs_group, true);
            }
            let bytes = BASE64_STD
                .decode(&f.content_b64)
                .unwrap_or_else(|_| f.content_b64.as_bytes().to_vec());
            let unchanged = fs::read(&target).is_ok_and(|cur| cur == bytes);
            if !unchanged {
                static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let tmp_name = format!(
                    ".{}.tmp-{}-{}",
                    target
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("file"),
                    std::process::id(),
                    seq
                );
                let tmp_path = target.with_file_name(tmp_name);
                fs::write(&tmp_path, &bytes)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let effective_mode = f.mode.unwrap_or(0o644) & 0o777;
                    let _ =
                        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(effective_mode));
                }
                apply_fs_group(&tmp_path, fs_group, false);
                fs::rename(&tmp_path, &target)?;
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let effective_mode = f.mode.unwrap_or(0o644) & 0o777;
                    let _ =
                        fs::set_permissions(&target, fs::Permissions::from_mode(effective_mode));
                }
                apply_fs_group(&target, fs_group, false);
            }
        }
        // Remove stale files (including nested KeyToPath files) dropped during a live update.
        prune_stale_volume_files(&vol_dir, &vol_dir, &expected);
    }
    Ok(())
}

fn prune_stale_volume_files(
    root: &Path,
    dir: &Path,
    expected: &std::collections::BTreeSet<String>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            prune_stale_volume_files(root, &path, expected);
            let is_empty = fs::read_dir(&path)
                .map(|mut it| it.next().is_none())
                .unwrap_or(false);
            if is_empty {
                let _ = fs::remove_dir(&path);
            }
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .ok()
                .and_then(|p| p.to_str())
                .unwrap_or("");
            if !expected.contains(rel) {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

pub fn extract_fs_group_from_env(env: &BTreeMap<String, String>) -> Option<u32> {
    env.get("TACHYK_SECURITY_CONTEXT_JSON")
        .and_then(|raw| serde_json::from_str::<ContainerSecurityContext>(raw).ok())
        .and_then(|sc| sc.fs_group)
        .and_then(|g| u32::try_from(g).ok())
}

pub fn materialize_volumes_from_env(
    volumes_root: &Path,
    env: &BTreeMap<String, String>,
) -> io::Result<()> {
    let Some(raw) = env.get("TACHYK_VOLUMES_JSON") else {
        return Ok(());
    };
    let volumes: Vec<PodVolumeSpec> = serde_json::from_str(raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let fs_group = extract_fs_group_from_env(env);
    materialize_pod_volumes_with_fs_group(volumes_root, &volumes, fs_group)?;
    if pod_env_requests_host_users_false(env) {
        prepare_userns_volume_views(volumes_root, &volumes)?;
    }
    Ok(())
}

fn pod_env_requests_host_users_false(env: &BTreeMap<String, String>) -> bool {
    env.get("TACHYK_SECURITY_CONTEXT_JSON")
        .and_then(|raw| serde_json::from_str::<ContainerSecurityContext>(raw).ok())
        .is_some_and(|sc| sc.host_users == Some(false))
}

fn volume_is_host_backed(vol: &PodVolumeSpec) -> bool {
    vol.kind == "hostPath" || vol.kind == "persistentVolumeClaim"
}

fn path_is_mountpoint(path: &Path) -> bool {
    let Ok(canon) = fs::canonicalize(path) else {
        return false;
    };
    let Ok(info) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    let want = canon.to_string_lossy();
    for line in info.lines() {
        let mut fields = line.split(' ');
        let Some(mount_point) = fields.nth(4) else {
            continue;
        };
        let decoded = mount_point
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\");
        if decoded == want {
            return true;
        }
    }
    false
}

fn userns_volume_mount_source(volumes_dir: &Path, name: &str, vol_root: PathBuf) -> PathBuf {
    let view = userns_volume_view_dir(volumes_dir, name);
    if path_is_mountpoint(&view) {
        view
    } else {
        vol_root
    }
}

fn userns_volume_view_dir(volumes_root: &Path, name: &str) -> PathBuf {
    volumes_root
        .parent()
        .unwrap_or(volumes_root)
        .join("volumes-userns")
        .join(sanitize_path_component(name))
}

/// Makes secret, configMap, projected, and emptyDir volumes readable inside a
/// pod user namespace without changing hostPath ownership.
///
/// Prefer an idmapped mount (MOUNT_ATTR_IDMAP) so host inodes stay unchanged.
/// If idmapped mounts are unavailable, shift ownership only for tachyk-created
/// pod-private volume directories.
fn prepare_userns_volume_views(volumes_root: &Path, volumes: &[PodVolumeSpec]) -> io::Result<()> {
    for vol in volumes {
        if volume_is_host_backed(vol) || vol.kind == "image" {
            continue;
        }
        let vol_dir = volumes_root.join(sanitize_path_component(&vol.name));
        let Ok(meta) = fs::symlink_metadata(&vol_dir) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let view = userns_volume_view_dir(volumes_root, &vol.name);
        #[cfg(target_os = "linux")]
        {
            if path_is_mountpoint(&view) || idmap_rootfs_for_userns(&vol_dir, &view).is_ok() {
                continue;
            }
        }
        shift_private_volume_owners(&vol_dir)?;
    }
    Ok(())
}

fn shift_private_volume_owners(root: &Path) -> io::Result<()> {
    if !root.exists() {
        return Ok(());
    }
    let meta = fs::symlink_metadata(root)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    shift_one_volume_owner(root)?;
    if !meta.is_dir() {
        return Ok(());
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            shift_one_volume_owner(&path)?;
            if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    Ok(())
}

fn shift_one_volume_owner(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path)?;
        let uid = meta.uid();
        let gid = meta.gid();
        let new_uid = if uid < POD_USERNS_SIZE {
            POD_USERNS_HOST_BASE + uid
        } else {
            uid
        };
        let new_gid = if gid < POD_USERNS_SIZE {
            POD_USERNS_HOST_BASE + gid
        } else {
            gid
        };
        if new_uid != uid || new_gid != gid {
            std::os::unix::fs::chown(path, Some(new_uid), Some(new_gid))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

/// Spawns a pod workload using the active runtime backend with isolated workdir,
/// sanitized environment, resource limits, process-group isolation, and log capture.
pub fn spawn_pod_process(
    backend: &RuntimeBackendKind,
    work_root: &Path,
    node_name: &str,
    pod: &Pod,
) -> io::Result<SpawnedPodProcess> {
    spawn_pod_process_with_isolation(
        backend,
        work_root,
        node_name,
        pod,
        &WorkloadIsolationOptions::default(),
    )
}

pub fn spawn_pod_process_with_isolation(
    backend: &RuntimeBackendKind,
    work_root: &Path,
    node_name: &str,
    pod: &Pod,
    isolation: &WorkloadIsolationOptions,
) -> io::Result<SpawnedPodProcess> {
    let workdir = pod_workdir_path(work_root, &pod.namespace, &pod.name);
    let volumes_dir = pod
        .runtime_spec
        .env
        .get("TACHYK_POD_VOLUMES_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| workdir.join("volumes"));
    spawn_pod_process_in_workdir_with_isolation(
        backend,
        work_root,
        &workdir,
        &volumes_dir,
        node_name,
        pod,
        isolation,
    )
}

pub fn spawn_pod_process_in_workdir(
    backend: &RuntimeBackendKind,
    work_root: &Path,
    workdir: &Path,
    volumes_dir: &Path,
    node_name: &str,
    pod: &Pod,
) -> io::Result<SpawnedPodProcess> {
    spawn_pod_process_in_workdir_with_isolation(
        backend,
        work_root,
        workdir,
        volumes_dir,
        node_name,
        pod,
        &WorkloadIsolationOptions::default(),
    )
}

pub fn spawn_pod_process_in_workdir_with_isolation(
    backend: &RuntimeBackendKind,
    work_root: &Path,
    workdir: &Path,
    volumes_dir: &Path,
    node_name: &str,
    pod: &Pod,
    isolation: &WorkloadIsolationOptions,
) -> io::Result<SpawnedPodProcess> {
    let dir_name = workdir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| sanitize_path_component(&pod.name));
    prepare_container_workdir_dirs(work_root, workdir)?;
    materialize_volumes_from_env(volumes_dir, &pod.runtime_spec.env)?;

    let combined_log = pod
        .runtime_spec
        .env
        .get("TACHYK_COMBINED_LOG")
        .is_some_and(|v| v == "1");
    let (stdout_log, stderr_log, stdout_file, stderr_file) = if combined_log {
        let out_log = workdir.join("output.log");
        let f1 = File::create(&out_log)?;
        let f2 = f1.try_clone()?;
        (out_log.clone(), out_log, f1, f2)
    } else {
        let out_log = workdir.join("stdout.log");
        let err_log = workdir.join("stderr.log");
        let f1 = File::create(&out_log)?;
        let f2 = File::create(&err_log)?;
        (out_log, err_log, f1, f2)
    };

    // Load optional OCI image config (Entrypoint/Cmd/Env/WorkingDir) when using a pulled rootfs.
    let img_cfg = pod
        .runtime_spec
        .env
        .get("TACHYK_ROOTFS")
        .filter(|s| !s.is_empty())
        .and_then(|p| crate::oci_image::read_image_config(Path::new(p)));

    // Build effective argv following Kubernetes command/args vs OCI Entrypoint/Cmd semantics.
    let (program, full_args): (String, Vec<String>) = if !pod.runtime_spec.command.is_empty() {
        let prog = pod.runtime_spec.command[0].clone();
        let mut args: Vec<String> = pod.runtime_spec.command[1..].to_vec();
        args.extend(pod.runtime_spec.args.iter().cloned());
        (prog, args)
    } else if let Some(ref cfg) = img_cfg {
        let mut combined = cfg.entrypoint.clone();
        if !pod.runtime_spec.args.is_empty() {
            combined.extend(pod.runtime_spec.args.iter().cloned());
        } else {
            combined.extend(cfg.cmd.iter().cloned());
        }
        if combined.is_empty() {
            ("true".to_string(), Vec::new())
        } else {
            let prog = combined.remove(0);
            (prog, combined)
        }
    } else if !pod.runtime_spec.args.is_empty() {
        let prog = pod.runtime_spec.args[0].clone();
        (prog, pod.runtime_spec.args[1..].to_vec())
    } else {
        ("true".to_string(), Vec::new())
    };

    let mut oci_cleanup = None;
    let mut overlay_merged = None;
    let mut cmd = match backend {
        RuntimeBackendKind::Oci { binary, .. } => {
            let seq = OCI_CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
            let cid = format!("tachyk-{}-{}-{seq}", dir_name, std::process::id());
            let state_root = oci_state_root(work_root);
            let _ = fs::create_dir_all(&state_root);
            let prepared = write_oci_config_with_template_and_store(
                work_root,
                workdir,
                &program,
                &full_args,
                node_name,
                pod,
                isolation.image_store,
            )?;
            if prepared.mounted_overlay {
                overlay_merged = Some(prepared.root_path);
            } else if current_euid_egid().0 == 0 && pod_requests_host_users_false(pod) {
                overlay_merged = Some(workdir.join("rootfs-userns"));
            }
            let _ = fs::write(workdir.join(".oci-cid"), cid.as_bytes());
            let _ = fs::write(
                workdir.join(".oci-root"),
                state_root.to_string_lossy().as_bytes(),
            );
            oci_cleanup = Some((binary.clone(), cid.clone(), state_root.clone()));
            let mut c = Command::new(binary);
            c.arg("--root")
                .arg(&state_root)
                .args(["run", "--bundle"])
                .arg(workdir)
                .arg(&cid);
            c
        }
        RuntimeBackendKind::LinuxNs { .. } => {
            // Namespaces (user, mount, pid, optional uts/ipc, pod netns) and
            // volume mounts are set up in `pre_exec` below, which replaces the
            // external `nsenter`/`unshare` launch. The workload is executed
            // directly, so it becomes PID 1 in its PID namespace.
            let mut c = Command::new(&program);
            c.args(&full_args);
            c
        }
        RuntimeBackendKind::Sandbox => {
            let mut c = Command::new(&program);
            c.args(&full_args);
            c
        }
    };

    let keep_stdin = pod
        .runtime_spec
        .env
        .get("TACHYK_CONTAINER_STDIN")
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    cmd.current_dir(workdir)
        .stdin(if keep_stdin {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", workdir)
        .env("TACHYK_POD_NAME", &pod.name)
        .env("TACHYK_POD_NAMESPACE", &pod.namespace)
        .env("TACHYK_NODE_NAME", node_name);

    if let Some(raw_cdi) = pod
        .runtime_spec
        .env
        .get(crate::gpu::TACHYK_CDI_INJECTION_ENV)
        && let Ok(cdi) = serde_json::from_str::<crate::gpu::ResolvedCdiInjection>(raw_cdi)
    {
        for kv in &cdi.env {
            if let Some((k, v)) = kv.split_once('=')
                && !pod.runtime_spec.env.contains_key(k)
            {
                cmd.env(k, v);
            }
        }
    }

    for (k, v) in &pod.runtime_spec.env {
        if !is_internal_control_env(k) {
            cmd.env(k, v);
        }
    }

    let mem_limit_mib = pod.mem_mib;
    // Pre-build the per-pod Landlock LSM ruleset in the parent before fork() so pre_exec
    // performs zero heap allocations (async-signal-safe). Only applied to direct process
    // workloads (Sandbox); OCI runtimes and unshare need broader filesystem access pre-exec.
    let prepared_landlock: Option<tachyk_api::PreparedLandlockRuleset> =
        if isolation.enable_landlock {
            let pod_tmp = workdir.join("tmp");
            let _ = fs::create_dir_all(&pod_tmp);
            cmd.env("TMPDIR", &pod_tmp);
            let prepared = if matches!(backend, RuntimeBackendKind::Sandbox) {
                let policy = tachyk_api::LandlockPolicy::for_workload(
                    workdir.to_path_buf(),
                    Some(volumes_dir.to_path_buf()),
                    Vec::new(),
                    Vec::new(),
                );
                tachyk_api::prepare_landlock_ruleset(&policy)
            } else {
                None
            };
            tachyk_api::record_landlock_workload_enforcement(prepared.is_some());
            prepared
        } else {
            None
        };
    let landlock_enforced = prepared_landlock.is_some();
    #[cfg(target_os = "linux")]
    let landlock_ruleset_fd: Option<i32> = prepared_landlock.as_ref().map(|r| r.raw_fd());
    #[cfg(target_os = "linux")]
    let disable_dumpable = isolation.disable_dumpable;
    #[cfg(target_os = "linux")]
    let drop_bounding_caps = isolation.drop_bounding_caps;

    // Pre-compile Seccomp-BPF filter in the parent before fork() so pre_exec performs
    // zero heap allocations (async-signal-safe). Only applied to direct process workloads
    // (Sandbox); OCI runtimes and unshare require mount/unshare before exec'ing the container.
    let pod_requests_runtime_default = pod
        .runtime_spec
        .env
        .get("TACHYK_SECURITY_CONTEXT_JSON")
        .and_then(|raw| serde_json::from_str::<ContainerSecurityContext>(raw).ok())
        .is_some_and(|sc| wants_runtime_default_seccomp(&sc));
    let seccomp_bpf: Option<Vec<tachyk_api::SockFilter>> = if (isolation.enable_seccomp
        || pod_requests_runtime_default)
        && matches!(
            backend,
            RuntimeBackendKind::Sandbox | RuntimeBackendKind::LinuxNs { .. }
        )
        && tachyk_api::probe_seccomp_available()
    {
        Some(tachyk_api::compile_bpf_program(
            &tachyk_api::SeccompProfile::for_workload(),
        ))
    } else {
        None
    };
    let seccomp_enforced = seccomp_bpf.is_some();
    #[cfg(target_os = "linux")]
    if let RuntimeBackendKind::LinuxNs { uts_ipc } = backend {
        let plan = plan_linux_ns_mounts(workdir, pod)?;
        let mut prepared = Vec::with_capacity(plan.len());
        for m in plan {
            prepared.push(PreparedLinuxNsMount {
                source: cstring_path(&m.source)?,
                destination: cstring_path(&m.destination)?,
                read_only: m.read_only,
                tmpfs: m.tmpfs,
            });
        }
        let netns = linux_ns_join_netns(pod)
            .map(std::ffi::CString::new)
            .transpose()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let setup = linux_ns_setup_pre_exec(netns, *uts_ipc, prepared);
        unsafe {
            cmd.pre_exec(setup);
        }
    }

    #[cfg(unix)]
    unsafe {
        cmd.pre_exec(move || {
            // Create a new session & process group so stop/eviction kills the entire subtree.
            let _ = libc::setsid();

            // Ensure child dies immediately if the Node-Agent receives SIGKILL (0 orphans).
            #[cfg(target_os = "linux")]
            {
                let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            }

            // Best-effort FD soft cap (4096 or existing hard limit).
            let mut rl_nofile = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl_nofile) == 0 {
                let target = 4096u64.min(rl_nofile.rlim_max);
                if target > 0 && target < rl_nofile.rlim_cur {
                    rl_nofile.rlim_cur = target;
                    let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl_nofile);
                }
            }

            // Best-effort heap/data cap when pod specifies a memory budget (>= 256 MiB).
            if mem_limit_mib >= 256 {
                let bytes = mem_limit_mib.saturating_mul(1024 * 1024);
                let mut rl_data = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_DATA, &mut rl_data) == 0 {
                    let target = bytes.min(rl_data.rlim_max);
                    rl_data.rlim_cur = target;
                    let _ = libc::setrlimit(libc::RLIMIT_DATA, &rl_data);
                }
            }

            #[cfg(target_os = "linux")]
            if disable_dumpable || drop_bounding_caps {
                tachyk_api::apply_workload_process_hardening_pre_exec(
                    disable_dumpable,
                    drop_bounding_caps,
                );
            }

            #[cfg(target_os = "linux")]
            if let Some(fd) = landlock_ruleset_fd
                && let Err(errno) = tachyk_api::enforce_prepared_landlock_ruleset(fd)
            {
                return Err(io::Error::from_raw_os_error(errno));
            }

            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            if let Some(ref insns) = seccomp_bpf
                && let Err(errno) = tachyk_api::install_precompiled_seccomp_bpf(insns)
            {
                return Err(io::Error::from_raw_os_error(errno));
            }

            Ok(())
        });
    }

    let child = cmd.spawn()?;
    // Close parent's copy of the Landlock ruleset fd now that fork()+exec() completed.
    drop(prepared_landlock);
    let pid = child.id().unwrap_or(0);
    let pgid = i32::try_from(pid).unwrap_or(0);

    // Best-effort cgroup v2 resource enforcement (graceful fallback when unprivileged).
    let cgroup_dir = if pod.cpu_millis > 0 || pod.mem_mib > 0 || isolation.cgroup_root.is_some() {
        let limits = crate::cgroup::CgroupLimits::from_k8s_resources(
            (pod.cpu_millis > 0).then_some(pod.cpu_millis),
            (pod.mem_mib > 0).then_some(pod.mem_mib.saturating_mul(1024 * 1024)),
            Some(512),
        );
        let root = isolation
            .cgroup_root
            .clone()
            .unwrap_or_else(crate::cgroup::CgroupV2Manager::default_cgroup_root);
        let leaf = format!("{}-{pid}", pod.name);
        let report = crate::cgroup::CgroupV2Manager::ensure_pod_cgroup(
            &root,
            &pod.namespace,
            &leaf,
            &limits,
        );
        if report.enforced {
            if pid > 0 {
                let _ = crate::cgroup::CgroupV2Manager::attach_pid(&report.cgroup_dir, pid);
            }
            Some(report.cgroup_dir)
        } else {
            None
        }
    } else {
        None
    };

    Ok(SpawnedPodProcess {
        child,
        pid,
        pgid,
        workdir: workdir.to_path_buf(),
        stdout_log,
        stderr_log,
        backend_name: backend.as_str(),
        oci_cleanup,
        overlay_merged,
        cgroup_dir,
        seccomp_enforced,
        landlock_enforced,
    })
}

/// A bind or tmpfs mount prepared for a linux-ns workload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxNsMount {
    /// Host source path (empty for tmpfs).
    pub source: PathBuf,
    /// Absolute destination path inside the workload mount namespace.
    pub destination: PathBuf,
    pub read_only: bool,
    pub tmpfs: bool,
}

fn path_has_parent_component(p: &str) -> bool {
    Path::new(p)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

/// Computes the volume mounts for a linux-ns workload from `TACHYK_MOUNTS_JSON`,
/// mirroring the bind mounts that the OCI runtime writes into `config.json`.
/// Destination mount points are created on the host beforehand.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn plan_linux_ns_mounts(workdir: &Path, pod: &Pod) -> io::Result<Vec<LinuxNsMount>> {
    let env = &pod.runtime_spec.env;
    let Some(mounts_raw) = env.get("TACHYK_MOUNTS_JSON") else {
        return Ok(Vec::new());
    };
    let vol_mounts: Vec<ContainerVolumeMount> = serde_json::from_str(mounts_raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let volumes_dir = env
        .get("TACHYK_POD_VOLUMES_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| workdir.join("volumes"));
    let vol_specs: Vec<PodVolumeSpec> = env
        .get("TACHYK_VOLUMES_JSON")
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();

    let mut plan = Vec::new();
    for vm in vol_mounts {
        let dest = vm.mount_path.trim_end_matches('/');
        if !dest.starts_with('/') || dest.is_empty() || path_has_parent_component(dest) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid volume mount path {:?}", vm.mount_path),
            ));
        }
        let destination = PathBuf::from(dest);
        let sub_path = vm.sub_path.as_deref().filter(|s| !s.is_empty());
        if let Some(sp) = sub_path
            && (sp.starts_with('/') || path_has_parent_component(sp))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid volume subPath {sp:?}"),
            ));
        }
        let is_memory_empty_dir = sub_path.is_none()
            && vol_specs.iter().any(|v| {
                v.name == vm.name
                    && v.kind == "emptyDir"
                    && v.medium
                        .as_deref()
                        .is_some_and(|m| m.eq_ignore_ascii_case("Memory"))
            });
        if is_memory_empty_dir {
            fs::create_dir_all(&destination)?;
            plan.push(LinuxNsMount {
                source: PathBuf::new(),
                destination,
                read_only: vm.read_only,
                tmpfs: true,
            });
            continue;
        }
        let vol_root = userns_volume_mount_source(
            &volumes_dir,
            &vm.name,
            volumes_dir.join(sanitize_path_component(&vm.name)),
        );
        let is_image_vol = vol_specs
            .iter()
            .any(|v| v.name == vm.name && v.kind == "image");
        // PVC and hostPath volumes are symlinks to their backing directory.
        let is_file_vol = fs::metadata(&vol_root).is_ok_and(|m| m.is_file());
        if !is_image_vol && !is_file_vol {
            ensure_world_writable_dir(&vol_root, None);
        }
        let source = match sub_path {
            Some(sp) if is_image_vol => vol_root.join(sp.trim_start_matches('/')),
            Some(sp) => ensure_world_writable_dir(&vol_root, Some(sp)),
            None => vol_root,
        };
        let source_is_dir = fs::metadata(&source).map(|m| m.is_dir()).unwrap_or(true);
        if source_is_dir {
            fs::create_dir_all(&destination)?;
        } else {
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            if !destination.exists() {
                File::create(&destination)?;
            }
        }
        plan.push(LinuxNsMount {
            source,
            destination,
            read_only: vm.read_only || is_image_vol,
            tmpfs: false,
        });
    }
    Ok(plan)
}

#[cfg(target_os = "linux")]
struct PreparedLinuxNsMount {
    source: std::ffi::CString,
    destination: std::ffi::CString,
    read_only: bool,
    tmpfs: bool,
}

#[cfg(target_os = "linux")]
fn cstring_path(p: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(p.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

/// Enters the linux-ns namespaces and applies volume mounts, leaving the
/// calling process ready to exec the workload.
///
/// Mirrors `unshare -r -p -f --mount-proc [-u -i]`: a new user namespace that
/// maps the caller to root, a new mount namespace with a fresh `/proc`, a new
/// PID namespace (this forks; the intermediate process waits for the workload
/// and exits with its status), and optional UTS and IPC namespaces. When the
/// pod has a prepared network namespace, it is joined first, as `nsenter --net`
/// did before.
///
/// The mount namespace is made recursively private before volume mounts, so
/// nothing propagates back to the host. Only async-signal-safe operations run
/// here; all paths are converted to `CString` before fork.
#[cfg(target_os = "linux")]
fn linux_ns_setup_pre_exec(
    netns: Option<std::ffi::CString>,
    uts_ipc: bool,
    mounts: Vec<PreparedLinuxNsMount>,
) -> impl FnMut() -> io::Result<()> {
    move || {
        let last_errno = io::Error::last_os_error;
        if let Some(ref path) = netns {
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                return Err(last_errno());
            }
            let rc = unsafe { libc::setns(fd, libc::CLONE_NEWNET) };
            unsafe { libc::close(fd) };
            if rc != 0 {
                return Err(last_errno());
            }
        }

        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let mut flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNS;
        if uts_ipc {
            flags |= libc::CLONE_NEWUTS | libc::CLONE_NEWIPC;
        }
        if unsafe { libc::unshare(flags) } != 0 {
            return Err(last_errno());
        }

        let write_file = |path: &std::ffi::CStr, data: &[u8]| -> bool {
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                return false;
            }
            let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
            unsafe { libc::close(fd) };
            n == data.len() as isize
        };
        let _ = write_file(c"/proc/self/setgroups", b"deny");
        let mut buf = [0u8; 48];
        let format_map = |buf: &mut [u8; 48], id: u32| -> usize {
            buf[0] = b'0';
            buf[1] = b' ';
            let mut digits = [0u8; 10];
            let mut n = 0;
            let mut v = id;
            loop {
                digits[n] = b'0' + (v % 10) as u8;
                v /= 10;
                n += 1;
                if v == 0 {
                    break;
                }
            }
            for i in 0..n {
                buf[2 + i] = digits[n - 1 - i];
            }
            buf[2 + n] = b' ';
            buf[3 + n] = b'1';
            buf[4 + n] = b'\n';
            5 + n
        };
        let len = format_map(&mut buf, uid);
        if !write_file(c"/proc/self/uid_map", &buf[..len]) {
            return Err(last_errno());
        }
        let len = format_map(&mut buf, gid);
        if !write_file(c"/proc/self/gid_map", &buf[..len]) {
            return Err(last_errno());
        }

        if unsafe { libc::unshare(libc::CLONE_NEWPID) } != 0 {
            return Err(last_errno());
        }
        let child = unsafe { libc::fork() };
        if child < 0 {
            return Err(last_errno());
        }
        if child > 0 {
            // Intermediate process: wait for the workload (PID 1 in the new PID
            // namespace) and exit with its status.
            //
            // This process never execs, so close-on-exec does not drop file
            // descriptors inherited from the agent. Inherited pipe ends keep
            // another process's stdin open after its owner closes it. Close
            // every descriptor except stdio before waiting.
            unsafe {
                let rc = libc::syscall(libc::SYS_close_range, 3, libc::c_uint::MAX, 0);
                if rc != 0 {
                    let mut fd = 3;
                    let max = libc::sysconf(libc::_SC_OPEN_MAX);
                    let limit = if max > 3 { max as i32 } else { 1024 };
                    while fd < limit {
                        libc::close(fd);
                        fd += 1;
                    }
                }
            }
            loop {
                let mut status: libc::c_int = 0;
                let rc = unsafe { libc::waitpid(child, &mut status, 0) };
                if rc < 0 {
                    if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    unsafe { libc::_exit(125) };
                }
                if libc::WIFEXITED(status) {
                    unsafe { libc::_exit(libc::WEXITSTATUS(status)) };
                }
                if libc::WIFSIGNALED(status) {
                    let sig = libc::WTERMSIG(status);
                    unsafe {
                        libc::signal(sig, libc::SIG_DFL);
                        libc::raise(sig);
                        libc::_exit(128 + sig);
                    }
                }
            }
        }

        // Workload process.
        let mount = |src: *const libc::c_char,
                     dst: *const libc::c_char,
                     fstype: *const libc::c_char,
                     flags: libc::c_ulong,
                     data: *const libc::c_char| unsafe {
            libc::mount(src, dst, fstype, flags, data.cast())
        };
        if mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(last_errno());
        }
        if mount(
            c"proc".as_ptr(),
            c"/proc".as_ptr(),
            c"proc".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        ) != 0
        {
            return Err(last_errno());
        }
        // Best-effort OCI-standard masked /proc and /sys paths to prevent host info leaks
        // inside the container mount namespace.
        let masked_files: &[&std::ffi::CStr] = &[
            c"/proc/kcore",
            c"/proc/keys",
            c"/proc/latency_stats",
            c"/proc/timer_list",
            c"/proc/sched_debug",
            c"/proc/scsi",
        ];
        for path in masked_files {
            let _ = mount(
                c"/dev/null".as_ptr(),
                path.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            );
        }
        let readonly_paths: &[&std::ffi::CStr] = &[
            c"/proc/bus",
            c"/proc/fs",
            c"/proc/irq",
            c"/proc/sys",
            c"/proc/sysrq-trigger",
            c"/sys/firmware",
        ];
        for path in readonly_paths {
            if mount(
                path.as_ptr(),
                path.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            ) == 0
            {
                let _ = mount(
                    std::ptr::null(),
                    path.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_REC,
                    std::ptr::null(),
                );
            }
        }
        for m in &mounts {
            if m.tmpfs {
                let mut flags = libc::MS_NOSUID | libc::MS_NODEV;
                if m.read_only {
                    flags |= libc::MS_RDONLY;
                }
                if mount(
                    c"tmpfs".as_ptr(),
                    m.destination.as_ptr(),
                    c"tmpfs".as_ptr(),
                    flags,
                    c"mode=0777".as_ptr(),
                ) != 0
                {
                    return Err(last_errno());
                }
                continue;
            }
            if mount(
                m.source.as_ptr(),
                m.destination.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            ) != 0
            {
                return Err(last_errno());
            }
            if m.read_only
                && mount(
                    std::ptr::null(),
                    m.destination.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_REC,
                    std::ptr::null(),
                ) != 0
            {
                return Err(last_errno());
            }
        }
        Ok(())
    }
}

/// Host directories read-only bind-mounted when executing bare host binaries without a custom rootfs.
const HOST_SYSTEM_DIRS: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"];

#[cfg(unix)]
fn current_euid_egid() -> (u32, u32) {
    unsafe { (libc::geteuid(), libc::getegid()) }
}

#[cfg(not(unix))]
fn current_euid_egid() -> (u32, u32) {
    (0, 0)
}

/// A subordinate UID or GID allocation from `/etc/subuid` or `/etc/subgid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubordinateIdRange {
    pub host_start: u32,
    pub count: u32,
}

/// Looks up the username associated with `uid` in an `/etc/passwd`-formatted table.
pub fn lookup_username_from_passwd(contents: &str, uid: u32) -> Option<String> {
    let uid_str = uid.to_string();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let field_uid = fields.next()?;
        if field_uid == uid_str && !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

/// Parses the first valid subordinate ID range matching `username` or `numeric_id`
/// from an `/etc/subuid` or `/etc/subgid`-formatted table.
pub fn parse_subordinate_id_range(
    contents: &str,
    username: Option<&str>,
    numeric_id: u32,
) -> Option<SubordinateIdRange> {
    let id_str = numeric_id.to_string();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split(':');
        let Some(owner) = parts.next() else { continue };
        let Some(start_s) = parts.next() else {
            continue;
        };
        let Some(count_s) = parts.next() else {
            continue;
        };
        if username != Some(owner) && owner != id_str {
            continue;
        }
        let Ok(host_start) = start_s.parse::<u32>() else {
            continue;
        };
        let Ok(count) = count_s.parse::<u32>() else {
            continue;
        };
        if count > 0 {
            return Some(SubordinateIdRange { host_start, count });
        }
    }
    None
}

/// Detects subordinate UID/GID ranges for rootless OCI containers when `newuidmap` and
/// `newgidmap` are installed and both `/etc/subuid` and `/etc/subgid` grant ranges
/// to the current user.
pub fn detect_rootless_subordinate_ranges(
    euid: u32,
    egid: u32,
) -> (Option<SubordinateIdRange>, Option<SubordinateIdRange>) {
    if euid == 0 {
        return (None, None);
    }
    if find_in_path("newuidmap").is_none() || find_in_path("newgidmap").is_none() {
        return (None, None);
    }
    let username = fs::read_to_string("/etc/passwd")
        .ok()
        .and_then(|c| lookup_username_from_passwd(&c, euid));
    let sub_uid = fs::read_to_string("/etc/subuid")
        .ok()
        .and_then(|c| parse_subordinate_id_range(&c, username.as_deref(), euid));
    let sub_gid = fs::read_to_string("/etc/subgid")
        .ok()
        .and_then(|c| parse_subordinate_id_range(&c, username.as_deref(), egid));
    match (sub_uid, sub_gid) {
        (Some(u), Some(g)) => (Some(u), Some(g)),
        _ => (None, None),
    }
}

/// Probes whether the Linux kernel exposes the `overlay` filesystem driver.
pub fn probe_overlayfs_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/proc/filesystems")
            .map(|s| {
                s.lines()
                    .any(|l| l.ends_with("\toverlay") || l.trim() == "overlay")
            })
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Shared read-only rootfs skeleton prepared once per `work_root` so OCI pod starts
/// avoid repeating directory/symlink creation syscalls on every cold start.
#[derive(Debug, Clone)]
pub struct SharedRootfsTemplate {
    pub rootfs_dir: PathBuf,
    pub host_bind_mounts: Vec<String>,
}

/// Result of preparing a pod rootfs via Linux `overlayfs` (or zero-copy fallback).
#[derive(Debug, Clone)]
pub struct OverlayRootfs {
    pub root_path: PathBuf,
    pub mounted_overlay: bool,
}

/// Probes whether the running Linux kernel's `overlay` driver exposes `metacopy=on`
/// (Linux 4.19+, avoids full file copy-up on metadata-only changes).
pub fn probe_overlayfs_metacopy_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        probe_overlayfs_supported() && Path::new("/sys/module/overlay/parameters/metacopy").exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Formats the Linux `overlayfs` mount data string (`lowerdir=...,upperdir=...,workdir=...`).
pub fn build_overlay_mount_options(lowerdir: &Path, upperdir: &Path, workdir: &Path) -> String {
    build_overlay_mount_options_with_metacopy(lowerdir, upperdir, workdir, false)
}

/// Formats the Linux `overlayfs` mount data string, optionally enabling `metacopy=on`.
pub fn build_overlay_mount_options_with_metacopy(
    lowerdir: &Path,
    upperdir: &Path,
    workdir: &Path,
    metacopy: bool,
) -> String {
    if metacopy {
        format!(
            "lowerdir={},upperdir={},workdir={},metacopy=on",
            lowerdir.display(),
            upperdir.display(),
            workdir.display()
        )
    } else {
        format!(
            "lowerdir={},upperdir={},workdir={}",
            lowerdir.display(),
            upperdir.display(),
            workdir.display()
        )
    }
}

/// Prepares (or reuses) a shared read-only rootfs skeleton in `template_dir` containing
/// virtual filesystem mountpoints and host usrmerge symlinks.
pub fn prepare_shared_rootfs_template(template_dir: &Path) -> io::Result<SharedRootfsTemplate> {
    let marker = template_dir.join(".tachyk_template_ready");
    let mut host_bind_mounts = Vec::new();

    if marker.exists() {
        set_agent_traversable_dir(template_dir)?;
        for sub in ["proc", "dev", "tmp", "work"] {
            let dir = template_dir.join(sub);
            if fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
                set_agent_traversable_dir(&dir)?;
            }
        }
        for host_dir in HOST_SYSTEM_DIRS {
            let host_path = Path::new(host_dir);
            if let Ok(meta) = fs::symlink_metadata(host_path)
                && !meta.file_type().is_symlink()
                && meta.is_dir()
            {
                let mut current = template_dir.to_path_buf();
                for component in Path::new(host_dir).components() {
                    if let std::path::Component::Normal(part) = component {
                        current.push(part);
                        if !fs::symlink_metadata(&current).is_ok_and(|m| m.is_dir()) {
                            break;
                        }
                        set_agent_traversable_dir(&current)?;
                    }
                }
                host_bind_mounts.push((*host_dir).to_string());
            }
        }
        return Ok(SharedRootfsTemplate {
            rootfs_dir: template_dir.to_path_buf(),
            host_bind_mounts,
        });
    }

    fs::create_dir_all(template_dir)?;
    set_agent_traversable_dir(template_dir)?;
    for sub in ["proc", "dev", "tmp", "work"] {
        let dir = template_dir.join(sub);
        fs::create_dir_all(&dir)?;
        set_agent_traversable_dir(&dir)?;
    }
    for host_dir in HOST_SYSTEM_DIRS {
        let host_path = Path::new(host_dir);
        let Ok(meta) = fs::symlink_metadata(host_path) else {
            continue;
        };
        let rel = host_dir.trim_start_matches('/');
        let target = template_dir.join(rel);
        if meta.file_type().is_symlink() {
            if let Ok(link_target) = fs::read_link(host_path) {
                let _ = fs::remove_file(&target);
                #[cfg(unix)]
                let _ = std::os::unix::fs::symlink(&link_target, &target);
            }
        } else if meta.is_dir() {
            fs::create_dir_all(&target)?;
            let mut current = template_dir.to_path_buf();
            for component in Path::new(host_dir).components() {
                if let std::path::Component::Normal(part) = component {
                    current.push(part);
                    set_agent_traversable_dir(&current)?;
                }
            }
            host_bind_mounts.push((*host_dir).to_string());
        }
    }
    let _ = File::create(&marker);
    Ok(SharedRootfsTemplate {
        rootfs_dir: template_dir.to_path_buf(),
        host_bind_mounts,
    })
}

/// Mounts a per-pod Linux `overlayfs` on top of a shared read-only `lowerdir`,
/// giving each pod an isolated copy-on-write rootfs without copying files.
/// Falls back cleanly to `lowerdir` when running unprivileged or on non-Linux hosts.
pub fn prepare_overlay_rootfs(lowerdir: &Path, pod_workdir: &Path) -> io::Result<OverlayRootfs> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;

        let overlay_root = pod_workdir.join("overlay");
        let upper = overlay_root.join("upper");
        let work = overlay_root.join("work");
        let merged = overlay_root.join("merged");
        fs::create_dir_all(&upper)?;
        fs::create_dir_all(&work)?;
        fs::create_dir_all(&merged)?;
        for dir in [&overlay_root, &upper, &work, &merged] {
            set_agent_traversable_dir(dir)?;
        }

        let try_metacopy = probe_overlayfs_metacopy_supported();
        let candidates: Vec<String> = if try_metacopy {
            vec![
                build_overlay_mount_options_with_metacopy(lowerdir, &upper, &work, true),
                build_overlay_mount_options(lowerdir, &upper, &work),
            ]
        } else {
            vec![build_overlay_mount_options(lowerdir, &upper, &work)]
        };
        if let (Ok(c_src), Ok(c_tgt), Ok(c_fs)) = (
            CString::new("overlay"),
            CString::new(merged.to_string_lossy().as_bytes()),
            CString::new("overlay"),
        ) {
            for opts in candidates {
                if let Ok(c_opts) = CString::new(opts.as_bytes()) {
                    let ret = unsafe {
                        libc::mount(
                            c_src.as_ptr(),
                            c_tgt.as_ptr(),
                            c_fs.as_ptr(),
                            0,
                            c_opts.as_ptr().cast(),
                        )
                    };
                    if ret == 0 {
                        crate::composefs::record_overlayfs_mount(true);
                        return Ok(OverlayRootfs {
                            root_path: merged,
                            mounted_overlay: true,
                        });
                    }
                }
            }
        }
        crate::composefs::record_overlayfs_mount(false);
        Ok(OverlayRootfs {
            root_path: lowerdir.to_path_buf(),
            mounted_overlay: false,
        })
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = pod_workdir;
        crate::composefs::record_overlayfs_mount(false);
        Ok(OverlayRootfs {
            root_path: lowerdir.to_path_buf(),
            mounted_overlay: false,
        })
    }
}

/// Prepares a per-pod rootfs using the configured `ImageStoreMode`:
/// tries `composefs`/`EROFS` when `Auto` or `Composefs`, seamlessly falling back to
/// `prepare_overlay_rootfs` (`metacopy=on`) when unavailable or unprivileged.
pub fn prepare_pod_rootfs(
    lowerdir: &Path,
    pod_workdir: &Path,
    mode: crate::composefs::ImageStoreMode,
) -> io::Result<OverlayRootfs> {
    if let Some(mounted) =
        crate::composefs::try_prepare_composefs_rootfs(lowerdir, pod_workdir, mode)?
    {
        return Ok(mounted);
    }
    prepare_overlay_rootfs(lowerdir, pod_workdir)
}

/// Detaches a per-pod `overlayfs` (and any sibling `composefs` EROFS) mount on Linux;
/// no-op on non-Linux platforms.
pub fn unmount_overlay_rootfs(merged: &Path) {
    if merged.file_name().is_some_and(|n| n == "rootfs-userns") {
        detach_mount_path(merged);
        return;
    }
    if merged.file_name().is_some_and(|n| n == "merged")
        && let Some(storage) = merged.parent()
        && storage
            .file_name()
            .is_some_and(|n| n == "overlay" || n == "composefs")
        && let Some(workdir) = storage.parent()
    {
        detach_user_namespace_mounts(workdir);
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        if let Ok(c_tgt) = CString::new(merged.to_string_lossy().as_bytes()) {
            unsafe {
                let _ = libc::umount2(c_tgt.as_ptr(), libc::MNT_DETACH);
            }
        }
    }
    crate::composefs::cleanup_composefs_erofs_mount(merged);
    #[cfg(not(target_os = "linux"))]
    let _ = merged;
}

/// Prepares an OCI bundle using a shared read-only rootfs template and Linux `overlayfs`
/// (falling back cleanly to zero-copy template bind-mounts when unprivileged or on non-Linux).
pub fn write_oci_config_with_template(
    work_root: &Path,
    workdir: &Path,
    program: &str,
    args: &[String],
    node_name: &str,
    pod: &Pod,
) -> io::Result<OverlayRootfs> {
    write_oci_config_with_template_and_store(
        work_root,
        workdir,
        program,
        args,
        node_name,
        pod,
        crate::composefs::ImageStoreMode::Auto,
    )
}

/// Host uid/gid base used for pod user namespaces (hostUsers: false).
const POD_USERNS_HOST_BASE: u32 = 100_000;
const POD_USERNS_SIZE: u32 = 65_536;

/// Creates an idmapped view of `rootfs` so files owned by host root appear owned by
/// container root inside a user namespace mapped at `POD_USERNS_HOST_BASE`.
#[cfg(target_os = "linux")]
pub fn idmap_rootfs_for_userns(rootfs: &Path, dest: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    fs::create_dir_all(dest)?;
    if fs::symlink_metadata(dest)?.file_type().is_symlink() {
        return Err(io::Error::other(
            "idmapped root filesystem destination is a symlink",
        ));
    }
    if let Some(parent) = dest.parent().filter(|p| {
        p.file_name()
            .is_some_and(|n| n == "volumes-userns" || n == "userns-layers")
    }) {
        set_agent_traversable_dir(parent)?;
    }
    // On a restarted container this may still be an existing mounted view.
    // Only set permissions on the underlying directory before mounting.
    if !path_is_mountpoint(dest) {
        set_agent_traversable_dir(dest)?;
    }
    let root_c = CString::new(rootfs.as_os_str().as_bytes())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    fn cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe2 returned two new descriptors owned by the caller.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }
    fn read_byte(fd: i32) -> bool {
        let mut b = 0u8;
        loop {
            let n = unsafe { libc::read(fd, (&raw mut b).cast(), 1) };
            if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return n == 1 && b == 1;
        }
    }
    struct Helper(libc::pid_t);
    impl Drop for Helper {
        fn drop(&mut self) {
            unsafe {
                libc::kill(self.0, libc::SIGKILL);
                let mut status = 0;
                while libc::waitpid(self.0, &mut status, 0) < 0
                    && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
                {
                }
            }
        }
    }

    let (child_read, _child_write) = cloexec_pipe()?;
    let (parent_read, parent_write) = cloexec_pipe()?;
    let cr = child_read.as_raw_fd();
    let pw = parent_write.as_raw_fd();
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // Keep only the namespace alive. The privileged parent performs the mounts.
        unsafe {
            if libc::unshare(libc::CLONE_NEWUSER) == 0 {
                let ready = 1u8;
                libc::write(pw, (&raw const ready).cast(), 1);
                let mut b = 0u8;
                while libc::read(cr, (&raw mut b).cast(), 1) < 0
                    && *libc::__errno_location() == libc::EINTR
                {}
            }
            libc::_exit(0);
        }
    }

    let _helper = Helper(pid);
    drop(child_read);
    drop(parent_write);
    if !read_byte(parent_read.as_raw_fd()) {
        return Err(io::Error::other("user namespace helper did not start"));
    }
    let map = format!("0 {POD_USERNS_HOST_BASE} {POD_USERNS_SIZE}\n");
    fs::write(format!("/proc/{pid}/setgroups"), "deny\n")?;
    fs::write(format!("/proc/{pid}/uid_map"), &map)?;
    fs::write(format!("/proc/{pid}/gid_map"), &map)?;
    let userns = File::open(format!("/proc/{pid}/ns/user"))?;

    const OPEN_TREE_CLONE: libc::c_uint = 1;
    const AT_EMPTY_PATH: libc::c_int = 0x1000;
    const AT_RECURSIVE: libc::c_int = 0x8000;
    const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;
    const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x0000_0004;
    const MOVE_MOUNT_T_EMPTY_PATH: libc::c_uint = 0x0000_0040;
    #[repr(C)]
    struct MountAttr {
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
    }
    let tree = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            libc::AT_FDCWD,
            root_c.as_ptr(),
            OPEN_TREE_CLONE | libc::O_CLOEXEC as libc::c_uint,
        )
    };
    if tree < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: open_tree returned a new descriptor.
    let tree = unsafe { OwnedFd::from_raw_fd(tree as i32) };
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_IDMAP,
        attr_clr: 0,
        propagation: 0,
        userns_fd: userns.as_raw_fd() as u64,
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            AT_EMPTY_PATH | AT_RECURSIVE,
            (&raw const attr).cast::<libc::c_void>(),
            std::mem::size_of::<MountAttr>(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    use std::os::unix::fs::OpenOptionsExt;
    // A restarted container reuses its bundle directory.
    // Detach before opening dest. Opening first pins the existing idmapped
    // mount, and move_mount onto that detached mount fails with ENOENT.
    // The caller then treats idmap as failed and shifts volume ownership,
    // which makes the next successful idmap show overflow uid 65534.
    detach_mount_path(dest);
    let target = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dest)?;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c"".as_ptr(),
            target.as_raw_fd(),
            c"".as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn detach_mount_path(path: &Path) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
            unsafe {
                let _ = libc::umount2(c.as_ptr(), libc::MNT_DETACH);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = path;
}

/// Creates missing bind-mount targets in a user-namespace root filesystem.
///
/// The rebuilt overlay root directory is owned by host root. Inside the pod user
/// namespace that owner is unmapped, so crun cannot create `/etc` and fails with
/// `mkdir /etc: Permission denied`. The host agent creates those targets first.
#[cfg(target_os = "linux")]
fn ensure_userns_bind_mount_targets(root: &Path, config_json: &str) -> io::Result<()> {
    let cfg: serde_json::Value = serde_json::from_str(config_json)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let Some(mounts) = cfg.get("mounts").and_then(|m| m.as_array()) else {
        return Ok(());
    };
    // Host mkdir on an idmapped root fails with EOVERFLOW. When the root is an
    // idmapped copy, create missing bind-mount targets on the underlying copy.
    let create_root = root
        .parent()
        .map(|parent| parent.join("rootfs-userns-copy"))
        .filter(|copy| {
            root.file_name().and_then(|n| n.to_str()) == Some("rootfs-userns") && copy.is_dir()
        })
        .unwrap_or_else(|| root.to_path_buf());
    for mount in mounts {
        let Some(dest) = mount.get("destination").and_then(|v| v.as_str()) else {
            continue;
        };
        if !dest.starts_with('/') || dest.contains("..") {
            continue;
        }
        // /dev, /proc, and /tmp already exist in the image and are replaced by
        // runtime mounts. Other destinations, including /sys/fs/cgroup, may need
        // missing parent directories created by the host.
        if dest == "/dev"
            || dest == "/proc"
            || dest == "/tmp"
            || dest.starts_with("/dev/")
            || dest.starts_with("/proc/")
            || dest.starts_with("/tmp/")
        {
            continue;
        }
        let kind = mount.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let source = mount.get("source").and_then(|v| v.as_str()).unwrap_or("");
        let source_is_dir =
            kind != "bind" || fs::metadata(source).map(|m| m.is_dir()).unwrap_or(true);
        let mut current = create_root.clone();
        let parts: Vec<&str> = dest.split('/').filter(|p| !p.is_empty()).collect();
        for (idx, part) in parts.iter().enumerate() {
            current.push(part);
            let last = idx + 1 == parts.len();
            match fs::symlink_metadata(&current) {
                Ok(meta) if meta.file_type().is_symlink() => break,
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if last && !source_is_dir {
                        fs::File::create(&current)?;
                    } else {
                        fs::create_dir(&current)?;
                        set_agent_traversable_dir(&current)?;
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

/// The rebuilt overlay presents idmapped lower-layer owners already shifted into
/// the pod host uid range. Copying that view and idmapping the copy would shift
/// those owners again, so they appear as overflow uid 65534. Undo the shift on
/// the pod-private copy before idmapping it.
#[cfg(target_os = "linux")]
fn unshift_pod_userns_owners(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path)?;
    let base = POD_USERNS_HOST_BASE;
    let end = base.saturating_add(POD_USERNS_SIZE);
    let uid = meta.uid();
    let gid = meta.gid();
    let new_uid = if uid >= base && uid < end {
        Some(uid - base)
    } else {
        None
    };
    let new_gid = if gid >= base && gid < end {
        Some(gid - base)
    } else {
        None
    };
    if new_uid.is_some() || new_gid.is_some() {
        std::os::unix::fs::lchown(path, new_uid.or(Some(uid)), new_gid.or(Some(gid)))?;
    }
    if meta.file_type().is_dir() {
        for entry in fs::read_dir(path)? {
            unshift_pod_userns_owners(&entry?.path())?;
        }
    }
    Ok(())
}

/// Replace a rebuilt overlay root with an idmapped copy of that tree.
///
/// When the kernel cannot idmap an overlay mount, the rebuilt overlay keeps an
/// unmapped upper directory. The merged root directory then rejects writes from
/// the pod user namespace with EACCES, even when the upper directory is owned by
/// the pod uid range. Subdirectories copied up from idmapped lower layers stay
/// writable. Copy the merged tree into the pod work directory and idmap that
/// copy, which is a normal filesystem mount and accepts the idmap.
#[cfg(target_os = "linux")]
fn materialize_idmapped_overlay_copy(workdir: &Path) -> io::Result<()> {
    let merged = workdir.join("rootfs-userns");
    let copy = workdir.join("rootfs-userns-copy");
    if copy.exists() {
        detach_mount_path(&copy);
        fs::remove_dir_all(&copy)?;
    }
    copy_tree_preserve(&merged, &copy)?;
    unshift_pod_userns_owners(&copy)?;
    detach_mount_path(&merged);
    idmap_rootfs_for_userns(&copy, &merged)
}

#[cfg(target_os = "linux")]
fn copy_tree_preserve(src: &Path, dst: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = fs::symlink_metadata(src)?;
    let ftype = meta.file_type();
    if ftype.is_symlink() {
        let target = fs::read_link(src)?;
        std::os::unix::fs::symlink(&target, dst)?;
        let _ = std::os::unix::fs::lchown(dst, Some(meta.uid()), Some(meta.gid()));
        return Ok(());
    }
    if ftype.is_dir() {
        fs::create_dir(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_tree_preserve(&entry.path(), &dst.join(entry.file_name()))?;
        }
        fs::set_permissions(dst, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        std::os::unix::fs::chown(dst, Some(meta.uid()), Some(meta.gid()))?;
        return Ok(());
    }
    if ftype.is_file() {
        fs::copy(src, dst)?;
        fs::set_permissions(dst, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        std::os::unix::fs::chown(dst, Some(meta.uid()), Some(meta.gid()))?;
        return Ok(());
    }
    // Skip sockets and devices that cannot be recreated safely here.
    Ok(())
}

/// On kernels that cannot idmap an overlay mount itself, rebuild the overlay
/// from idmapped lower, upper, and work layers.
#[cfg(target_os = "linux")]
fn mount_overlay_with_idmapped_layers(overlay: &Path, workdir: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    fn decode(value: &str) -> String {
        value
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\")
    }
    fn cstring(value: &std::ffi::OsStr) -> io::Result<CString> {
        CString::new(value.as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    }

    let real = fs::canonicalize(overlay)?;
    let info = fs::read_to_string("/proc/self/mountinfo")?;
    let mut options = None;
    for line in info.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(mountpoint) = left.split_whitespace().nth(4) else {
            continue;
        };
        if Path::new(&decode(mountpoint)) != real {
            continue;
        }
        let mut fields = right.split_whitespace();
        if fields.next() == Some("overlay") {
            let _source = fields.next();
            options = fields.next().map(decode);
        }
    }
    let options = options.ok_or_else(|| io::Error::other("overlay mount options not found"))?;
    let dest = workdir.join("rootfs-userns");
    let layers = workdir.join("userns-layers");
    detach_user_namespace_mounts(workdir);
    fs::create_dir_all(&layers)?;
    set_agent_traversable_dir(&layers)?;

    let result = (|| {
        let mut mapped_layers = 0usize;
        let mut map_layer = |source: &str| -> io::Result<String> {
            let target = layers.join(mapped_layers.to_string());
            mapped_layers += 1;
            idmap_rootfs_for_userns(Path::new(source), &target).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("cannot idmap overlay layer {source}: {e}"),
                )
            })?;
            Ok(target.to_string_lossy().into_owned())
        };
        let mut new_options = Vec::new();
        for option in options.split(',') {
            // mountinfo includes generic superblock flags that overlayfs does not accept.
            if matches!(option, "rw" | "ro" | "") {
                continue;
            } else if let Some(lower) = option.strip_prefix("lowerdir=") {
                let mut rebuilt = String::from("lowerdir=");
                let mut rest = lower;
                loop {
                    let end = rest.find(':');
                    let part = end.map_or(rest, |i| &rest[..i]);
                    if !part.is_empty() {
                        rebuilt.push_str(&map_layer(part)?);
                    }
                    match end {
                        Some(i) => {
                            rebuilt.push(':');
                            rest = &rest[i + 1..];
                        }
                        None => break,
                    }
                }
                new_options.push(rebuilt);
            } else if option.starts_with("upperdir=") || option.starts_with("workdir=") {
                let (key, path) = option.split_once('=').unwrap();
                let path = Path::new(path);
                // Do not idmap upperdir/workdir. The idmapping shifts host uid 0 to
                // the pod range, so the host agent is unmapped on that mount and
                // overlayfs cannot create work/work (EOVERFLOW). It then mounts the
                // overlay read-only, and crun fails with mkdir /etc: Read-only file system.
                // Lower layers stay idmapped so image files owned by host root appear
                // as container root. Files the host creates in the plain upper layer
                // are owned by host root and appear as overflow inside the pod.
                new_options.push(format!("{key}={}", path.display()));
            } else if let Some(data) = option.strip_prefix("datadir+") {
                let (key, path) = data
                    .split_once('=')
                    .ok_or_else(|| io::Error::other("invalid overlay data layer"))?;
                new_options.push(format!("datadir+{key}={}", map_layer(path)?));
            } else {
                new_options.push(option.to_string());
            }
        }
        fs::create_dir_all(&dest)?;
        if fs::symlink_metadata(&dest)?.file_type().is_symlink() {
            return Err(io::Error::other(
                "user namespace root filesystem destination is a symlink",
            ));
        }
        if !path_is_mountpoint(&dest) {
            set_agent_traversable_dir(&dest)?;
        }
        // OverlayFS does not allow two mounts to share one writable upper directory.
        detach_mount_path(overlay);
        let src = c"overlay";
        let target = cstring(dest.as_os_str())?;
        let mut rc = -1;
        let mut last_error = None;
        // The kernel reports effective defaults in mountinfo; some combinations
        // (for example redirect_dir=on with metacopy=on) are rejected on input.
        let normalized: Vec<String> = new_options
            .iter()
            .filter(|o| !o.starts_with("redirect_dir=") && !o.starts_with("uuid="))
            .cloned()
            .collect();
        for candidate in [&new_options, &normalized] {
            let opts = cstring(std::ffi::OsStr::new(&candidate.join(",")))?;
            rc = unsafe {
                libc::mount(
                    src.as_ptr(),
                    target.as_ptr(),
                    src.as_ptr(),
                    0,
                    opts.as_ptr().cast(),
                )
            };
            if rc == 0 {
                break;
            }
            last_error = Some(io::Error::last_os_error());
        }
        if rc != 0 {
            let e = last_error.unwrap_or_else(io::Error::last_os_error);
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "cannot mount overlay with idmapped layers ({}): {e}",
                    new_options.join(",")
                ),
            ));
        }
        Ok(())
    })();
    if result.is_err() {
        detach_user_namespace_mounts(workdir);
    }
    result
}

fn detach_user_namespace_mounts(workdir: &Path) {
    detach_mount_path(&workdir.join("rootfs-userns"));
    if let Ok(entries) = fs::read_dir(workdir.join("userns-layers")) {
        if !fs::symlink_metadata(workdir.join("userns-layers"))
            .is_ok_and(|m| m.file_type().is_dir())
        {
            return;
        }
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                detach_mount_path(&entry.path());
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn idmap_rootfs_for_userns(_rootfs: &Path, _dest: &Path) -> io::Result<()> {
    Err(io::Error::other("user namespaces require Linux"))
}

/// The pod network namespace is created by the host, so it is owned by the
/// initial user namespace. Container root inside hostUsers=false therefore
/// lacks CAP_NET_BIND_SERVICE over that network namespace and cannot bind
/// ports below 1024. Lower the privileged-port threshold inside this pod
/// network namespace only.
fn allow_privileged_port_bind_in_pod_netns(netns_path: &str) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let path = Path::new(netns_path);
        let parent_ok = path
            .parent()
            .is_some_and(|p| p == Path::new("/var/run/netns") || p == Path::new("/run/netns"));
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| io::Error::other("pod netns path has no name"))?;
        if !parent_ok || !name.starts_with("tachyk-") {
            return Err(io::Error::other(
                "refusing to change privileged-port sysctl outside a pod network namespace",
            ));
        }
        crate::pod_netlink::in_netns(name, |_nl| {
            fs::write("/proc/sys/net/ipv4/ip_unprivileged_port_start", b"0\n")
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = netns_path;
    }
    Ok(())
}

fn pod_requests_host_users_false(pod: &Pod) -> bool {
    pod.runtime_spec
        .env
        .get("TACHYK_SECURITY_CONTEXT_JSON")
        .and_then(|raw| serde_json::from_str::<ContainerSecurityContext>(raw).ok())
        .is_some_and(|sc| sc.host_users == Some(false))
}

/// Prepares an OCI bundle using the configured `ImageStoreMode` (`composefs`/`EROFS`
/// with automatic fallback to `overlayfs`).
pub fn write_oci_config_with_template_and_store(
    work_root: &Path,
    workdir: &Path,
    program: &str,
    args: &[String],
    node_name: &str,
    pod: &Pod,
    image_store: crate::composefs::ImageStoreMode,
) -> io::Result<OverlayRootfs> {
    let custom_rootfs = pod
        .runtime_spec
        .env
        .get("TACHYK_ROOTFS")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let work_mount_src = workdir.join("work");
    fs::create_dir_all(&work_mount_src)?;

    let (overlay, host_bind_mounts) = if let Some(ref custom) = custom_rootfs {
        let ov = prepare_pod_rootfs(custom, workdir, image_store)?;
        (ov, Vec::new())
    } else {
        let template_dir = work_root.join(".rootfs-template");
        let tpl = prepare_shared_rootfs_template(&template_dir)?;
        let ov = prepare_overlay_rootfs(&tpl.rootfs_dir, workdir)?;
        (ov, tpl.host_bind_mounts)
    };

    let (euid, egid) = current_euid_egid();
    let mut pod_owned = pod.clone();
    let mut root_path = overlay.root_path.clone();
    pod_owned.runtime_spec.env.remove("TACHYK_USERNS_IDMAPPED");
    if euid == 0 && pod_requests_host_users_false(&pod_owned) {
        let host_network = pod_owned
            .runtime_spec
            .env
            .get("TACHYK_HOST_NETWORK")
            .is_some_and(|v| v == "true");
        if !host_network
            && let Some(netns) = pod_owned
                .runtime_spec
                .env
                .get(crate::pod_netns::POD_NETNS_ENV)
        {
            let _ = allow_privileged_port_bind_in_pod_netns(netns);
        }
        let mapped = workdir.join("rootfs-userns");
        let result = idmap_rootfs_for_userns(&overlay.root_path, &mapped);
        #[cfg(target_os = "linux")]
        let result = match result {
            Err(err)
                if overlay.mounted_overlay
                    && matches!(
                        err.raw_os_error(),
                        Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
                    ) =>
            {
                mount_overlay_with_idmapped_layers(&overlay.root_path, workdir)
                    .and_then(|()| materialize_idmapped_overlay_copy(workdir))
            }
            other => other,
        };
        if let Err(err) = result {
            if overlay.mounted_overlay {
                unmount_overlay_rootfs(&overlay.root_path);
            }
            return Err(io::Error::new(
                err.kind(),
                format!("cannot start container with hostUsers=false: {err}"),
            ));
        }
        root_path = mapped;
        pod_owned
            .runtime_spec
            .env
            .insert("TACHYK_USERNS_IDMAPPED".to_string(), "1".to_string());
    } else {
        detach_user_namespace_mounts(workdir);
    }
    let pod = &pod_owned;
    let root_path_str = root_path.to_string_lossy().into_owned();
    let config_json = build_oci_config_json(
        &root_path_str,
        &work_mount_src,
        &host_bind_mounts,
        program,
        args,
        node_name,
        pod,
        euid,
        egid,
    );
    if pod
        .runtime_spec
        .env
        .get("TACHYK_USERNS_IDMAPPED")
        .map(String::as_str)
        == Some("1")
        && let Err(err) = ensure_userns_bind_mount_targets(&root_path, &config_json)
    {
        detach_user_namespace_mounts(workdir);
        if overlay.mounted_overlay {
            unmount_overlay_rootfs(&overlay.root_path);
        }
        return Err(err);
    }
    if let Err(err) = fs::write(workdir.join("config.json"), config_json) {
        detach_user_namespace_mounts(workdir);
        if overlay.mounted_overlay {
            unmount_overlay_rootfs(&overlay.root_path);
        }
        return Err(err);
    }
    Ok(overlay)
}

/// Prepares the OCI bundle directory (`rootfs/`, `work/`, mountpoints/usrmerge symlinks)
/// and writes a valid OCI Runtime Specification 1.0.2 `config.json` compatible with `crun` and `runc`
/// in both root and rootless environments.
pub fn write_oci_config(
    workdir: &Path,
    program: &str,
    args: &[String],
    node_name: &str,
    pod: &Pod,
) -> io::Result<()> {
    let custom_rootfs = pod
        .runtime_spec
        .env
        .get("TACHYK_ROOTFS")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let work_mount_src = workdir.join("work");
    fs::create_dir_all(&work_mount_src)?;

    let mut host_bind_mounts: Vec<String> = Vec::new();
    let root_path_str = if let Some(ref custom) = custom_rootfs {
        custom.to_string_lossy().into_owned()
    } else {
        let rootfs = workdir.join("rootfs");
        fs::create_dir_all(&rootfs)?;
        // Standard virtual filesystem mountpoints
        for sub in ["proc", "dev", "tmp", "work"] {
            fs::create_dir_all(rootfs.join(sub))?;
        }
        // Populate host system directories cleanly, handling both usrmerge symlinks
        // (e.g. Ubuntu 24.04 where /bin -> usr/bin, /lib -> usr/lib) and real directories.
        for host_dir in HOST_SYSTEM_DIRS {
            let host_path = Path::new(host_dir);
            let Ok(meta) = fs::symlink_metadata(host_path) else {
                continue;
            };
            let rel = host_dir.trim_start_matches('/');
            let target_in_rootfs = rootfs.join(rel);
            if meta.file_type().is_symlink() {
                if let Ok(link_target) = fs::read_link(host_path) {
                    let _ = fs::remove_file(&target_in_rootfs);
                    #[cfg(unix)]
                    let _ = std::os::unix::fs::symlink(&link_target, &target_in_rootfs);
                }
            } else if meta.is_dir() {
                fs::create_dir_all(&target_in_rootfs)?;
                host_bind_mounts.push((*host_dir).to_string());
            }
        }
        "rootfs".to_string()
    };

    let (euid, egid) = current_euid_egid();
    let cfg = build_oci_config_json(
        &root_path_str,
        &work_mount_src,
        &host_bind_mounts,
        program,
        args,
        node_name,
        pod,
        euid,
        egid,
    );
    fs::write(workdir.join("config.json"), cfg)
}

/// Returns the `(soft, hard)` `RLIMIT_NOFILE` values written into OCI container configs.
///
/// The desired hard limit is 1048576, but an unprivileged runtime cannot raise the hard
/// limit above the hard limit of the calling process, and crun aborts container creation
/// when `setrlimit` fails with `EPERM`. Cap both values at the current hard limit so
/// containers start on hosts with a lower limit, and never request a soft limit above
/// the hard limit.
fn container_nofile_limits() -> (u64, u64) {
    const DESIRED_SOFT: u64 = 4096;
    const DESIRED_HARD: u64 = 1_048_576;
    #[cfg(unix)]
    let host_hard = {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `getrlimit` writes into a valid, fully initialized `rlimit`.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
            rl.rlim_max
        } else {
            DESIRED_HARD
        }
    };
    #[cfg(not(unix))]
    let host_hard = DESIRED_HARD;
    clamp_nofile_limits(DESIRED_SOFT, DESIRED_HARD, host_hard)
}

fn clamp_nofile_limits(desired_soft: u64, desired_hard: u64, host_hard: u64) -> (u64, u64) {
    let hard = desired_hard.min(host_hard);
    (desired_soft.min(hard), hard)
}

#[allow(clippy::too_many_arguments)]
pub fn build_oci_config_json(
    root_path: &str,
    work_mount_src: &Path,
    host_bind_mounts: &[String],
    program: &str,
    args: &[String],
    node_name: &str,
    pod: &Pod,
    euid: u32,
    egid: u32,
) -> String {
    let (sub_uid, sub_gid) = detect_rootless_subordinate_ranges(euid, egid);
    build_oci_config_json_with_subid(
        root_path,
        work_mount_src,
        host_bind_mounts,
        program,
        args,
        node_name,
        pod,
        euid,
        egid,
        sub_uid,
        sub_gid,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_oci_config_json_with_subid(
    root_path: &str,
    work_mount_src: &Path,
    host_bind_mounts: &[String],
    program: &str,
    args: &[String],
    node_name: &str,
    pod: &Pod,
    euid: u32,
    egid: u32,
    sub_uid: Option<SubordinateIdRange>,
    sub_gid: Option<SubordinateIdRange>,
) -> String {
    let mut argv = Vec::with_capacity(1 + args.len());
    argv.push(json_escape(program));
    for a in args {
        argv.push(json_escape(a));
    }

    let img_cfg = pod
        .runtime_spec
        .env
        .get("TACHYK_ROOTFS")
        .filter(|s| !s.is_empty())
        .and_then(|p| crate::oci_image::read_image_config(Path::new(p)));

    let mut envs = vec![
        json_escape("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        json_escape("HOME=/work"),
        json_escape(&format!("TACHYK_POD_NAME={}", pod.name)),
        json_escape(&format!("TACHYK_POD_NAMESPACE={}", pod.namespace)),
        json_escape(&format!("TACHYK_NODE_NAME={node_name}")),
    ];
    if let Some(ref cfg) = img_cfg {
        for kv in &cfg.env {
            let key = kv.split_once('=').map_or(kv.as_str(), |(k, _)| k);
            if !pod.runtime_spec.env.contains_key(key) {
                envs.push(json_escape(kv));
            }
        }
    }
    let cdi_injection: Option<crate::gpu::ResolvedCdiInjection> = pod
        .runtime_spec
        .env
        .get(crate::gpu::TACHYK_CDI_INJECTION_ENV)
        .and_then(|raw| serde_json::from_str(raw).ok());
    if let Some(ref cdi) = cdi_injection {
        for kv in &cdi.env {
            let key = kv.split_once('=').map_or(kv.as_str(), |(k, _)| k);
            if !pod.runtime_spec.env.contains_key(key) {
                envs.push(json_escape(kv));
            }
        }
    }
    for (k, v) in &pod.runtime_spec.env {
        if !is_internal_control_env(k) {
            envs.push(json_escape(&format!("{k}={v}")));
        }
    }
    let cwd = pod
        .runtime_spec
        .env
        .get("TACHYK_WORKDIR")
        .map(String::as_str)
        .filter(|d| !d.is_empty())
        .or_else(|| {
            img_cfg
                .as_ref()
                .map(|c| c.working_dir.as_str())
                .filter(|d| !d.is_empty())
        })
        .unwrap_or("/");
    let sec_ctx: ContainerSecurityContext = pod
        .runtime_spec
        .env
        .get("TACHYK_SECURITY_CONTEXT_JSON")
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_default();
    let root_readonly = !pod.runtime_spec.env.contains_key("TACHYK_ROOTFS")
        || sec_ctx.read_only_root_filesystem.unwrap_or(false);

    let mut mounts = vec![
        r#"    {
      "destination": "/proc",
      "type": "proc",
      "source": "proc"
    }"#
        .to_string(),
        r#"    {
      "destination": "/dev",
      "type": "tmpfs",
      "source": "tmpfs",
      "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]
    }"#
        .to_string(),
        r#"    {
      "destination": "/tmp",
      "type": "tmpfs",
      "source": "tmpfs",
      "options": ["nosuid", "nodev", "mode=1777"]
    }"#
        .to_string(),
        format!(
            r#"    {{
      "destination": "/work",
      "type": "bind",
      "source": {},
      "options": ["rbind", "rw"]
    }}"#,
            json_escape(&work_mount_src.to_string_lossy())
        ),
    ];

    let raw_pod_hostname = pod
        .runtime_spec
        .env
        .get("TACHYK_POD_HOSTNAME")
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .unwrap_or(&pod.name);
    let pod_subdomain = pod
        .runtime_spec
        .env
        .get("TACHYK_POD_SUBDOMAIN")
        .filter(|s| !s.is_empty())
        .map(String::as_str);
    let pod_namespace = pod
        .runtime_spec
        .env
        .get("TACHYK_POD_NAMESPACE")
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .unwrap_or(&pod.namespace);
    let set_hostname_as_fqdn = pod
        .runtime_spec
        .env
        .get("TACHYK_SET_HOSTNAME_AS_FQDN")
        .is_some_and(|v| v == "true");
    let short_hostname = sanitize_oci_hostname(raw_pod_hostname);
    let pod_fqdn = pod_subdomain
        .map(|sub| format!("{short_hostname}.{sub}.{pod_namespace}.svc.cluster.local"));
    let oci_hostname = if set_hostname_as_fqdn
        && let Some(ref fqdn) = pod_fqdn
        && fqdn.len() <= 64
    {
        fqdn.clone()
    } else {
        short_hostname.clone()
    };
    let is_host_network = pod
        .runtime_spec
        .env
        .get("TACHYK_HOST_NETWORK")
        .is_some_and(|v| v == "true");
    let pod_shared_dir = pod
        .runtime_spec
        .env
        .get("TACHYK_POD_VOLUMES_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .filter(|p| p.is_dir())
        .unwrap_or_else(|| work_mount_src.to_path_buf());
    let has_explicit_etc_hosts_mount = pod
        .runtime_spec
        .env
        .get("TACHYK_MOUNTS_JSON")
        .and_then(|raw| serde_json::from_str::<Vec<ContainerVolumeMount>>(raw).ok())
        .is_some_and(|vms| {
            vms.iter()
                .any(|vm| vm.mount_path.trim_end_matches('/') == "/etc/hosts")
        });
    if pod_shared_dir.is_dir() && !is_host_network && !has_explicit_etc_hosts_mount {
        let hosts_path = pod_shared_dir.join("hosts");
        let hosts_ready = if hosts_path.exists() {
            true
        } else {
            let pod_ip = pod.pod_ip.as_deref().unwrap_or("127.0.0.1");
            let pod_host_entry = match pod_fqdn.as_deref() {
                Some(fqdn) => format!("{pod_ip}\t{fqdn}\t{short_hostname}\n"),
                None => format!("{pod_ip}\t{short_hostname}\n"),
            };
            let mut hosts_content = format!(
                "# Kubernetes-managed hosts file.\n127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\nfe00::0\tip6-localnet\nfe00::0\tip6-mcastprefix\nfe00::1\tip6-allnodes\nfe00::2\tip6-allrouters\n{pod_host_entry}"
            );
            if let Some(raw_ha) = pod.runtime_spec.env.get("TACHYK_HOST_ALIASES_JSON")
                && let Ok(aliases) = serde_json::from_str::<Vec<PodHostAlias>>(raw_ha)
                && !aliases.is_empty()
            {
                hosts_content.push_str("# Entries added by HostAliases.\n");
                for alias in aliases {
                    if !alias.ip.is_empty() && !alias.hostnames.is_empty() {
                        hosts_content.push_str(&format!(
                            "{}\t{}\n",
                            alias.ip,
                            alias.hostnames.join("\t")
                        ));
                    }
                }
            }
            if fs::write(&hosts_path, hosts_content.as_bytes()).is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&hosts_path, fs::Permissions::from_mode(0o666));
                }
                true
            } else {
                false
            }
        };
        if hosts_ready {
            mounts.push(format!(
                r#"    {{
      "destination": "/etc/hosts",
      "type": "bind",
      "source": {},
      "options": ["rbind", "rw"]
    }}"#,
                json_escape(&hosts_path.to_string_lossy()),
            ));
        }
    }
    if work_mount_src.is_dir()
        && let Some(raw_dns) = pod.runtime_spec.env.get("TACHYK_DNS_CONFIG_JSON")
        && let Ok(dns_val) = serde_json::from_str::<serde_json::Value>(raw_dns)
    {
        let policy = dns_val
            .get("dnsPolicy")
            .and_then(|v| v.as_str())
            .unwrap_or("ClusterFirst");
        let has_dns_cfg = dns_val
            .get("dnsConfig")
            .and_then(|v| v.as_object())
            .is_some();
        if !is_host_network || policy == "ClusterFirstWithHostNet" || has_dns_cfg {
            let host_resolv = fs::read_to_string("/etc/resolv.conf").ok();
            let resolv_content =
                render_pod_resolv_conf(&dns_val, is_host_network, host_resolv.as_deref());
            let resolv_path = work_mount_src.join("resolv.conf");
            if fs::write(&resolv_path, resolv_content.as_bytes()).is_ok() {
                mounts.push(format!(
                    r#"    {{
      "destination": "/etc/resolv.conf",
      "type": "bind",
      "source": {},
      "options": ["rbind", "rw"]
    }}"#,
                    json_escape(&resolv_path.to_string_lossy()),
                ));
            }
        }
    }

    if work_mount_src.is_dir() {
        let term_msg_dest = pod
            .runtime_spec
            .env
            .get("TACHYK_TERM_MSG_PATH")
            .map(String::as_str)
            .filter(|s| !s.is_empty() && s.starts_with('/'))
            .unwrap_or("/dev/termination-log");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(work_mount_src, fs::Permissions::from_mode(0o777));
        }
        let term_log_path = work_mount_src.join("termination-log");
        if fs::write(&term_log_path, b"").is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&term_log_path, fs::Permissions::from_mode(0o666));
            }
            mounts.push(format!(
                r#"    {{
      "destination": {},
      "type": "bind",
      "source": {},
      "options": ["rbind", "rw"]
    }}"#,
                json_escape(term_msg_dest),
                json_escape(&term_log_path.to_string_lossy()),
            ));
        }
    }

    for dir in host_bind_mounts {
        let esc = json_escape(dir);
        mounts.push(format!(
            r#"    {{
      "destination": {esc},
      "type": "bind",
      "source": {esc},
      "options": ["rbind", "ro"]
    }}"#
        ));
    }

    if let Some(mounts_raw) = pod.runtime_spec.env.get("TACHYK_MOUNTS_JSON")
        && let Ok(vol_mounts) = serde_json::from_str::<Vec<ContainerVolumeMount>>(mounts_raw)
    {
        let volumes_dir = pod
            .runtime_spec
            .env
            .get("TACHYK_POD_VOLUMES_DIR")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                work_mount_src
                    .parent()
                    .unwrap_or(work_mount_src)
                    .join("volumes")
            });
        let vol_specs: Vec<PodVolumeSpec> = pod
            .runtime_spec
            .env
            .get("TACHYK_VOLUMES_JSON")
            .and_then(|raw| serde_json::from_str(raw).ok())
            .unwrap_or_default();
        for vm in vol_mounts {
            let is_memory_empty_dir = vm.sub_path.as_deref().is_none_or(str::is_empty)
                && vol_specs.iter().any(|v| {
                    v.name == vm.name
                        && v.kind == "emptyDir"
                        && v.medium
                            .as_deref()
                            .is_some_and(|m| m.eq_ignore_ascii_case("Memory"))
                });
            if is_memory_empty_dir {
                let access = if vm.read_only { "ro" } else { "rw" };
                let is_multi_container =
                    pod.runtime_spec.env.contains_key("TACHYK_POD_VOLUMES_DIR");
                let shm_root = Path::new("/dev/shm");
                if is_multi_container && shm_root.is_dir() {
                    let shared_mem_dir = shm_root
                        .join("tachyk-volumes")
                        .join(format!(
                            "{}_{}",
                            sanitize_path_component(&pod.namespace),
                            sanitize_path_component(&pod.name)
                        ))
                        .join(sanitize_path_component(&vm.name));
                    let _ = fs::create_dir_all(&shared_mem_dir);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ =
                            fs::set_permissions(&shared_mem_dir, fs::Permissions::from_mode(0o777));
                    }
                    apply_fs_group(
                        &shared_mem_dir,
                        extract_fs_group_from_env(&pod.runtime_spec.env),
                        true,
                    );
                    mounts.push(format!(
                        r#"    {{
      "destination": {},
      "type": "bind",
      "source": {},
      "options": ["rbind", "{access}"]
    }}"#,
                        json_escape(&vm.mount_path),
                        json_escape(&shared_mem_dir.to_string_lossy()),
                    ));
                } else {
                    mounts.push(format!(
                        r#"    {{
      "destination": {},
      "type": "tmpfs",
      "source": "tmpfs",
      "options": ["nosuid", "nodev", "mode=0777", "{access}"]
    }}"#,
                        json_escape(&vm.mount_path),
                    ));
                }
                continue;
            }
            let vol_root = userns_volume_mount_source(
                &volumes_dir,
                &vm.name,
                volumes_dir.join(sanitize_path_component(&vm.name)),
            );
            let is_image_vol = vol_specs
                .iter()
                .any(|v| v.name == vm.name && v.kind == "image");
            let is_file_vol = fs::metadata(&vol_root).is_ok_and(|m| m.is_file());
            if !is_image_vol && !is_file_vol {
                ensure_world_writable_dir(&vol_root, None);
            }
            let src = match vm.sub_path.as_deref().filter(|s| !s.is_empty()) {
                Some(sp) if is_image_vol => vol_root.join(sp.trim_start_matches('/')),
                Some(sp) => ensure_world_writable_dir(&vol_root, Some(sp)),
                None => vol_root,
            };
            let access = if vm.read_only || is_image_vol {
                "ro"
            } else {
                "rw"
            };
            mounts.push(format!(
                r#"    {{
      "destination": {},
      "type": "bind",
      "source": {},
      "options": ["rbind", "{access}"]
    }}"#,
                json_escape(&vm.mount_path),
                json_escape(&src.to_string_lossy()),
            ));
        }
    }

    let mut namespaces = vec![
        r#"      { "type": "pid" }"#.to_string(),
        r#"      { "type": "ipc" }"#.to_string(),
        r#"      { "type": "uts" }"#.to_string(),
        r#"      { "type": "mount" }"#.to_string(),
    ];
    if !is_host_network
        && let Some(netns_path) = pod
            .runtime_spec
            .env
            .get(crate::pod_netns::POD_NETNS_ENV)
            .filter(|p| !p.is_empty() && Path::new(p.as_str()).exists())
    {
        namespaces.push(format!(
            r#"      {{ "type": "network", "path": {} }}"#,
            json_escape(netns_path)
        ));
    }
    if euid == 0 {
        namespaces.push(r#"      { "type": "cgroup" }"#.to_string());
        mounts.push(
            r#"    {
      "destination": "/sys/fs/cgroup",
      "type": "cgroup",
      "source": "cgroup",
      "options": ["nosuid", "noexec", "nodev", "relatime", "ro"]
    }"#
            .to_string(),
        );
    }
    if let Some(ref cdi) = cdi_injection {
        for m in &cdi.mounts {
            let mtype = m.mount_type.as_deref().unwrap_or("bind");
            let opts: Vec<String> = if m.options.is_empty() {
                vec![json_escape("rbind"), json_escape("ro")]
            } else {
                m.options.iter().map(|o| json_escape(o)).collect()
            };
            mounts.push(format!(
                r#"    {{
      "destination": {},
      "type": {},
      "source": {},
      "options": [{}]
    }}"#,
                json_escape(&m.container_path),
                json_escape(mtype),
                json_escape(&m.host_path),
                opts.join(", "),
            ));
        }
    }

    let cdi_devices_block = if let Some(ref cdi) = cdi_injection
        && !cdi.device_nodes.is_empty()
    {
        let dev_entries: Vec<String> = cdi
            .device_nodes
            .iter()
            .map(|d| {
                let mut fields = vec![
                    format!(r#""path": {}"#, json_escape(&d.path)),
                    format!(
                        r#""type": {}"#,
                        json_escape(d.device_type.as_deref().unwrap_or("c"))
                    ),
                ];
                if let Some(maj) = d.major {
                    fields.push(format!(r#""major": {maj}"#));
                }
                if let Some(min) = d.minor {
                    fields.push(format!(r#""minor": {min}"#));
                }
                if let Some(mode) = d.file_mode {
                    fields.push(format!(r#""fileMode": {mode}"#));
                }
                if let Some(uid) = d.uid {
                    fields.push(format!(r#""uid": {uid}"#));
                }
                if let Some(gid) = d.gid {
                    fields.push(format!(r#""gid": {gid}"#));
                }
                format!("      {{ {} }}", fields.join(", "))
            })
            .collect();
        format!(",\n    \"devices\": [\n{}\n    ]", dev_entries.join(",\n"))
    } else {
        String::new()
    };

    let cdi_hooks_block = if let Some(ref cdi) = cdi_injection
        && !cdi.hooks.is_empty()
    {
        let mut by_stage: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for h in &cdi.hooks {
            let mut fields = vec![format!(r#""path": {}"#, json_escape(&h.path))];
            if !h.args.is_empty() {
                let args_json: Vec<String> = h.args.iter().map(|a| json_escape(a)).collect();
                fields.push(format!(r#""args": [{}]"#, args_json.join(", ")));
            }
            if !h.env.is_empty() {
                let env_json: Vec<String> = h.env.iter().map(|e| json_escape(e)).collect();
                fields.push(format!(r#""env": [{}]"#, env_json.join(", ")));
            }
            if let Some(timeout) = h.timeout {
                fields.push(format!(r#""timeout": {timeout}"#));
            }
            by_stage
                .entry(h.hook_name.clone())
                .or_default()
                .push(format!("      {{ {} }}", fields.join(", ")));
        }
        let stages: Vec<String> = by_stage
            .into_iter()
            .map(|(stage, list)| {
                format!(
                    "    {}: [\n{}\n    ]",
                    json_escape(&stage),
                    list.join(",\n")
                )
            })
            .collect();
        format!(",\n  \"hooks\": {{\n{}\n  }}", stages.join(",\n"))
    } else {
        String::new()
    };

    let cdi_device_cgroup_rules: Vec<serde_json::Value> = cdi_injection
        .as_ref()
        .map(|cdi| {
            cdi.device_nodes
                .iter()
                .map(|d| {
                    let mut rule = serde_json::Map::new();
                    rule.insert("allow".to_string(), serde_json::Value::Bool(true));
                    rule.insert(
                        "type".to_string(),
                        serde_json::Value::String(
                            d.device_type.clone().unwrap_or_else(|| "c".to_string()),
                        ),
                    );
                    if let Some(maj) = d.major {
                        rule.insert("major".to_string(), serde_json::Value::Number(maj.into()));
                    }
                    if let Some(min) = d.minor {
                        rule.insert("minor".to_string(), serde_json::Value::Number(min.into()));
                    }
                    rule.insert(
                        "access".to_string(),
                        serde_json::Value::String(
                            d.permissions.clone().unwrap_or_else(|| "rwm".to_string()),
                        ),
                    );
                    serde_json::Value::Object(rule)
                })
                .collect()
        })
        .unwrap_or_default();

    let resources_block = {
        let base_res = if euid == 0
            && let Some(raw_res) = pod.runtime_spec.env.get("TACHYK_CONTAINER_RESOURCES_JSON")
            && let Ok(parsed_res) = serde_json::from_str::<ContainerCgroupResources>(raw_res)
            && let Some(res_json) = build_oci_linux_resources_json(&parsed_res)
        {
            serde_json::from_str::<serde_json::Value>(&res_json).ok()
        } else {
            None
        };
        match (base_res, cdi_device_cgroup_rules.is_empty()) {
            (Some(mut val), false) => {
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "devices".to_string(),
                        serde_json::Value::Array(cdi_device_cgroup_rules),
                    );
                }
                format!(",\n    \"resources\": {val}")
            }
            (Some(val), true) => format!(",\n    \"resources\": {val}"),
            (None, false) => {
                let mut obj = serde_json::Map::new();
                obj.insert(
                    "devices".to_string(),
                    serde_json::Value::Array(cdi_device_cgroup_rules),
                );
                format!(",\n    \"resources\": {}", serde_json::Value::Object(obj))
            }
            (None, true) => String::new(),
        }
    };
    let sysctl_block = if euid == 0 && !sec_ctx.sysctls.is_empty() {
        let entries: Vec<String> = sec_ctx
            .sysctls
            .iter()
            .map(|(k, v)| format!("      {}: {}", json_escape(k), json_escape(v)))
            .collect();
        format!(",\n    \"sysctl\": {{\n{}\n    }}", entries.join(",\n"))
    } else {
        String::new()
    };
    let subid_ranges = if euid != 0 {
        sub_uid.zip(sub_gid)
    } else {
        None
    };
    let host_users_isolated = euid == 0
        && sec_ctx.host_users == Some(false)
        && pod
            .runtime_spec
            .env
            .get("TACHYK_USERNS_IDMAPPED")
            .is_some_and(|v| v == "1");
    let mappings_block = if host_users_isolated {
        namespaces.push(r#"      { "type": "user" }"#.to_string());
        r#",
    "uidMappings": [
      { "containerID": 0, "hostID": 100000, "size": 65536 }
    ],
    "gidMappings": [
      { "containerID": 0, "hostID": 100000, "size": 65536 }
    ]"#
        .to_string()
    } else if euid != 0 {
        namespaces.push(r#"      { "type": "user" }"#.to_string());
        if let Some((su, sg)) = subid_ranges {
            format!(
                r#",
    "uidMappings": [
      {{ "containerID": 0, "hostID": {euid}, "size": 1 }},
      {{ "containerID": 1, "hostID": {}, "size": {} }}
    ],
    "gidMappings": [
      {{ "containerID": 0, "hostID": {egid}, "size": 1 }},
      {{ "containerID": 1, "hostID": {}, "size": {} }}
    ]"#,
                su.host_start, su.count, sg.host_start, sg.count
            )
        } else {
            format!(
                r#",
    "uidMappings": [
      {{ "containerID": 0, "hostID": {euid}, "size": 1 }}
    ],
    "gidMappings": [
      {{ "containerID": 0, "hostID": {egid}, "size": 1 }}
    ]"#
            )
        }
    } else {
        String::new()
    };

    let oci_user_json = if euid == 0 {
        let uid = sec_ctx
            .run_as_user
            .and_then(|u| u32::try_from(u).ok())
            .unwrap_or(0);
        let gid = sec_ctx
            .run_as_group
            .and_then(|g| u32::try_from(g).ok())
            .or_else(|| sec_ctx.fs_group.and_then(|g| u32::try_from(g).ok()))
            .unwrap_or(0);
        if let Some(fsg) = sec_ctx.fs_group.and_then(|g| u32::try_from(g).ok()) {
            format!(r#"{{ "uid": {uid}, "gid": {gid}, "additionalGids": [{fsg}] }}"#)
        } else {
            format!(r#"{{ "uid": {uid}, "gid": {gid} }}"#)
        }
    } else if let Some((su, sg)) = subid_ranges {
        let uid = sec_ctx
            .run_as_user
            .and_then(|u| u32::try_from(u).ok())
            .filter(|&u| u <= su.count)
            .unwrap_or(0);
        let gid = sec_ctx
            .run_as_group
            .and_then(|g| u32::try_from(g).ok())
            .or_else(|| sec_ctx.fs_group.and_then(|g| u32::try_from(g).ok()))
            .filter(|&g| g <= sg.count)
            .unwrap_or(0);
        if let Some(fsg) = sec_ctx
            .fs_group
            .and_then(|g| u32::try_from(g).ok())
            .filter(|&g| g <= sg.count)
        {
            format!(r#"{{ "uid": {uid}, "gid": {gid}, "additionalGids": [{fsg}] }}"#)
        } else {
            format!(r#"{{ "uid": {uid}, "gid": {gid} }}"#)
        }
    } else {
        r#"{ "uid": 0, "gid": 0 }"#.to_string()
    };

    let (nofile_soft, nofile_hard) = container_nofile_limits();
    let cfg = format!(
        r#"{{
  "ociVersion": "1.0.2",
  "process": {{
    "terminal": false,
    "user": {},
    "args": [{}],
    "env": [{}],
    "cwd": {},
    "noNewPrivileges": {},{}
    "rlimits": [
      {{ "type": "RLIMIT_NOFILE", "hard": {nofile_hard}, "soft": {nofile_soft} }}
    ]
  }},
  "root": {{ "path": {}, "readonly": {} }},
  "hostname": {},
  "mounts": [
{}
  ],
  "linux": {{
    "namespaces": [
{}
    ]{}{}{}{}
  }}{}
}}
"#,
        oci_user_json,
        argv.join(", "),
        envs.join(", "),
        json_escape(cwd),
        sec_ctx.allow_privilege_escalation == Some(false),
        if sec_ctx.privileged == Some(true) {
            ""
        } else {
            r#"
    "capabilities": {
      "bounding": ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE"],
      "effective": ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE"],
      "permitted": ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW", "CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE"]
    },"#
        },
        json_escape(root_path),
        root_readonly,
        json_escape(&oci_hostname),
        mounts.join(
            ",
"
        ),
        namespaces.join(
            ",
"
        ),
        cdi_devices_block,
        resources_block,
        sysctl_block,
        mappings_block,
        cdi_hooks_block
    );
    let mut cfg = cfg;
    apply_runtime_default_seccomp(&mut cfg, &sec_ctx);
    cfg
}

/// Syscall names denied by the RuntimeDefault profile. Default action is allow.
const RUNTIME_DEFAULT_DENIED_SYSCALLS: &[&str] = &[
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
    "reboot",
    "ptrace",
    "bpf",
    "userfaultfd",
    "mount",
    "umount2",
    "swapon",
    "swapoff",
    "settimeofday",
    "clock_settime",
    "acct",
    "syslog",
    "pivot_root",
    "chroot",
    "unshare",
    "setns",
    "keyctl",
    "add_key",
    "request_key",
    "perf_event_open",
    "open_by_handle_at",
    "process_vm_readv",
    "process_vm_writev",
];

fn wants_runtime_default_seccomp(sec_ctx: &ContainerSecurityContext) -> bool {
    if sec_ctx.privileged == Some(true) {
        return false;
    }
    matches!(
        sec_ctx.seccomp_profile.as_deref(),
        Some("RuntimeDefault") | Some("Localhost")
    )
}

fn apply_runtime_default_seccomp(cfg: &mut String, sec_ctx: &ContainerSecurityContext) {
    if !wants_runtime_default_seccomp(sec_ctx) {
        return;
    }
    let names = RUNTIME_DEFAULT_DENIED_SYSCALLS
        .iter()
        .map(|n| format!("\"{n}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let block = format!(
        "\n    \"seccomp\": {{\n      \"defaultAction\": \"SCMP_ACT_ALLOW\",\n      \"syscalls\": [\n        {{ \"names\": [{names}], \"action\": \"SCMP_ACT_ERRNO\" }}\n      ]\n    }},"
    );
    let marker = "\"linux\": {";
    let Some(pos) = cfg.find(marker) else {
        return;
    };
    let insert_at = pos + marker.len();
    cfg.insert_str(insert_at, &block);
}

/// Directory whose inodes can be created by the host agent.
///
/// An idmapped user-namespace view lives at `volumes-userns/<name>`. Creating a
/// child there from the host user namespace fails with EOVERFLOW because host
/// root is not mapped by that mount. The underlying `volumes/<name>` directory
/// is the same inode tree and accepts the mkdir. The bind source stays on the
/// idmapped view so the container sees the mapped ownership.
fn subpath_creation_root(root: &Path) -> PathBuf {
    let Some(parent) = root.parent() else {
        return root.to_path_buf();
    };
    if parent.file_name().and_then(|n| n.to_str()) != Some("volumes-userns") {
        return root.to_path_buf();
    }
    let Some(name) = root.file_name() else {
        return root.to_path_buf();
    };
    let Some(pod_dir) = parent.parent() else {
        return root.to_path_buf();
    };
    let underlying = pod_dir.join("volumes").join(name);
    if underlying.exists() {
        underlying
    } else {
        root.to_path_buf()
    }
}

pub(crate) fn ensure_world_writable_dir(root: &Path, sub_path: Option<&str>) -> PathBuf {
    let _ = fs::create_dir_all(root);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o777));
    }
    let Some(sp) = sub_path.filter(|s| !s.is_empty()) else {
        return root.to_path_buf();
    };
    let create_root = subpath_creation_root(root);
    let mut created = create_root.clone();
    let mut view = root.to_path_buf();
    for comp in Path::new(sp).components() {
        match comp {
            std::path::Component::Normal(part) => {
                created.push(part);
                view.push(part);
                let meta = fs::symlink_metadata(&created);
                if let Ok(meta) = meta {
                    if meta.file_type().is_symlink() {
                        // Do not create or descend through a symlink inside the volume.
                        break;
                    }
                    continue;
                }
                let _ = fs::create_dir(&created);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&created, fs::Permissions::from_mode(0o777));
                }
            }
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                break;
            }
            std::path::Component::CurDir => {}
        }
    }
    view
}

/// Sanitizes a pod name into a valid Linux/RFC 1123 hostname (`<= 63` ASCII bytes,
/// lowercase alphanumeric plus `-` and `.`, trimmed of leading/trailing `-` and `.`,
/// falling back to `"pod"` if empty) so `crun` `sethostname(2)` never fails with `EINVAL`.
pub(crate) fn sanitize_oci_hostname(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(63));
    let mut prev_dot = false;
    for ch in raw.chars() {
        let lc = ch.to_ascii_lowercase();
        if lc.is_ascii_lowercase() || lc.is_ascii_digit() || lc == '-' {
            cleaned.push(lc);
            prev_dot = false;
        } else if lc == '.' {
            if !prev_dot {
                cleaned.push('.');
                prev_dot = true;
            }
        } else {
            cleaned.push('-');
            prev_dot = false;
        }
    }
    let trimmed = cleaned.trim_matches(|c| c == '-' || c == '.');
    let truncated = if trimmed.len() > 63 {
        &trimmed[..63]
    } else {
        trimmed
    };
    let final_name = truncated.trim_matches(|c| c == '-' || c == '.');
    if final_name.is_empty() {
        "pod".to_string()
    } else {
        final_name.to_string()
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Gracefully stops an entire process group: SIGTERM -> grace_period -> SIGKILL, and reaps
/// the child process so zero zombies or orphan subprocesses remain.
pub async fn terminate_process_group(
    child: &mut Child,
    pgid: i32,
    grace_period: Duration,
    oci_cleanup: Option<&(PathBuf, String, PathBuf)>,
) {
    if let Some((bin, cid, root)) = oci_cleanup {
        let _ = StdCommand::new(bin)
            .arg("--root")
            .arg(root)
            .args(["kill", cid, "SIGTERM"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    #[cfg(unix)]
    if pgid > 0 {
        unsafe {
            let _ = libc::kill(-pgid, libc::SIGTERM);
        }
    }

    if tokio::time::timeout(grace_period, child.wait())
        .await
        .is_err()
    {
        if let Some((bin, cid, root)) = oci_cleanup {
            let _ = StdCommand::new(bin)
                .arg("--root")
                .arg(root)
                .args(["kill", cid, "SIGKILL"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(unix)]
        if pgid > 0 {
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    if let Some((bin, cid, root)) = oci_cleanup {
        let _ = StdCommand::new(bin)
            .arg("--root")
            .arg(root)
            .args(["kill", cid, "SIGKILL"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = StdCommand::new(bin)
            .arg("--root")
            .arg(root)
            .args(["delete", "-f", cid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Collects all recorded OCI container IDs (`.oci-cid`) and optional state roots (`.oci-root`)
/// under a pod's workdir (root and `c-*` subdirs).
fn collect_pod_oci_cids(pod_dir: &Path) -> Vec<(String, Option<PathBuf>)> {
    let mut cids = Vec::new();
    let mut dirs = vec![pod_dir.to_path_buf()];
    if let Ok(entries) = fs::read_dir(pod_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                dirs.push(p);
            }
        }
    }
    for d in dirs {
        if let Ok(raw) = fs::read_to_string(d.join(".oci-cid")) {
            let cid = raw.trim();
            if !cid.is_empty() {
                let root = fs::read_to_string(d.join(".oci-root"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from);
                cids.push((cid.to_string(), root));
            }
        }
    }
    cids
}

/// Force-kills and deletes any recorded OCI containers (e.g. `crun`) and unmounts any
/// overlayfs rootfs mounts inside `pod_dir`.
pub fn cleanup_pod_dir_oci_containers(backend: &RuntimeBackendKind, pod_dir: &Path) {
    if !pod_dir.exists() {
        return;
    }
    if let RuntimeBackendKind::Oci { binary, .. } = backend {
        for (cid, root) in collect_pod_oci_cids(pod_dir) {
            let mut kill_cmd = StdCommand::new(binary);
            if let Some(ref r) = root {
                kill_cmd.arg("--root").arg(r);
            }
            let _ = kill_cmd
                .args(["kill", &cid, "SIGKILL"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let mut del_cmd = StdCommand::new(binary);
            if let Some(ref r) = root {
                del_cmd.arg("--root").arg(r);
            }
            let _ = del_cmd
                .args(["delete", "-f", &cid])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    // Unmount any overlay-merged rootfs directories in the pod workdir or container subdirs.
    let mut overlay_dirs = vec![pod_dir.join("overlay-merged")];
    if let Ok(entries) = fs::read_dir(pod_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                overlay_dirs.push(p.join("overlay-merged"));
            }
        }
    }
    let containers_dir = pod_dir.join("containers");
    if let Ok(entries) = fs::read_dir(&containers_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                overlay_dirs.push(p.join("overlay-merged"));
            }
        }
    }
    // Remove idmapped mounts before their backing filesystems.
    let mut bundles = vec![pod_dir.to_path_buf()];
    for parent in [pod_dir.to_path_buf(), pod_dir.join("containers")] {
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    bundles.push(entry.path());
                }
            }
        }
    }
    for bundle in bundles {
        if bundle.join("rootfs-userns").exists() || bundle.join("userns-layers").exists() {
            detach_user_namespace_mounts(&bundle);
        }
        overlay_dirs.push(bundle.join("overlay").join("merged"));
        overlay_dirs.push(bundle.join("composefs").join("merged"));
    }
    for ov in overlay_dirs {
        if ov.exists() {
            unmount_overlay_rootfs(&ov);
        }
    }
}

/// Force-kills and deletes any recorded OCI containers (e.g. `crun`) and unmounts any
/// overlayfs rootfs mounts belonging to a deleted pod before its bundle directory is removed.
pub fn cleanup_pod_oci_containers(
    backend: &RuntimeBackendKind,
    work_root: &Path,
    namespace: &str,
    name: &str,
) {
    let pod_dir = pod_workdir_path(work_root, namespace, name);
    cleanup_pod_dir_oci_containers(backend, &pod_dir);
}

/// Removes a stopped workload's cgroup v2 directory best-effort.
pub fn cleanup_pod_cgroup(cgroup_dir: Option<&Path>) {
    if let Some(dir) = cgroup_dir {
        crate::cgroup::CgroupV2Manager::remove_pod_cgroup(dir);
    }
}

/// Removes a deleted Pod's temporary bundle and volume workdir best-effort.
pub fn cleanup_pod_workdir(work_root: &Path, namespace: &str, name: &str) {
    let dir = pod_workdir_path(work_root, namespace, name);
    let mut bundles = vec![dir.clone()];
    for parent in [dir.clone(), dir.join("containers")] {
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    bundles.push(entry.path());
                }
            }
        }
    }
    for bundle in bundles {
        if bundle.join("rootfs-userns").exists() || bundle.join("userns-layers").exists() {
            detach_user_namespace_mounts(&bundle);
        }
    }
    let _ = fs::remove_dir_all(dir);
}

fn render_pod_resolv_conf(
    dns_val: &serde_json::Value,
    is_host_network: bool,
    host_resolv: Option<&str>,
) -> String {
    let raw_policy = dns_val
        .get("dnsPolicy")
        .and_then(|v| v.as_str())
        .unwrap_or("ClusterFirst");
    let effective_policy = if is_host_network && raw_policy == "ClusterFirst" {
        "Default"
    } else {
        raw_policy
    };
    let ns = dns_val
        .get("namespace")
        .and_then(|v| v.as_str())
        .unwrap_or("default");
    let cluster_dns = dns_val
        .get("clusterDns")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("10.96.0.10");
    let cfg = dns_val.get("dnsConfig").and_then(|v| v.as_object());

    let mut nameservers: Vec<String> = Vec::new();
    let mut searches: Vec<String> = Vec::new();
    let mut options: Vec<String> = Vec::new();

    match effective_policy {
        "ClusterFirst" | "ClusterFirstWithHostNet" => {
            nameservers.push(cluster_dns.to_string());
            searches.push(format!("{ns}.svc.cluster.local"));
            searches.push("svc.cluster.local".to_string());
            searches.push("cluster.local".to_string());
            options.push("ndots:5".to_string());
        }
        "Default" => {
            if let Some(host_text) = host_resolv {
                for line in host_text.lines() {
                    let trimmed = line.trim();
                    if let Some(ns_ip) = trimmed.strip_prefix("nameserver ") {
                        let ip = ns_ip.trim();
                        if !ip.is_empty()
                            && (is_host_network || !ip.starts_with("127."))
                            && !nameservers.iter().any(|x| x == ip)
                        {
                            nameservers.push(ip.to_string());
                        }
                    } else if let Some(rest) = trimmed.strip_prefix("search ") {
                        for dom in rest.split_whitespace() {
                            if !searches.iter().any(|x| x == dom) {
                                searches.push(dom.to_string());
                            }
                        }
                    }
                }
            }
            if nameservers.is_empty() && !is_host_network {
                nameservers.push(cluster_dns.to_string());
            }
        }
        _ => {}
    }

    if let Some(c) = cfg {
        if let Some(arr) = c.get("nameservers").and_then(|v| v.as_array()) {
            for n in arr.iter().filter_map(|v| v.as_str()) {
                if !nameservers.iter().any(|x| x == n) {
                    nameservers.push(n.to_string());
                }
            }
        }
        if let Some(arr) = c.get("searches").and_then(|v| v.as_array()) {
            for s in arr.iter().filter_map(|v| v.as_str()) {
                if !searches.iter().any(|x| x == s) {
                    searches.push(s.to_string());
                }
            }
        }
        if let Some(arr) = c.get("options").and_then(|v| v.as_array()) {
            for o in arr.iter().filter_map(|v| v.as_object()) {
                if let Some(oname) = o.get("name").and_then(|v| v.as_str()) {
                    let entry = match o.get("value").and_then(|v| v.as_str()) {
                        Some(val) if !val.is_empty() => format!("{oname}:{val}"),
                        _ => oname.to_string(),
                    };
                    options.retain(|x| !x.starts_with(&format!("{oname}:")) && x != oname);
                    options.push(entry);
                }
            }
        }
    }

    let mut resolv_content = String::new();
    if !searches.is_empty() {
        resolv_content.push_str(&format!("search {}\n", searches.join(" ")));
    }
    for n in &nameservers {
        resolv_content.push_str(&format!("nameserver {n}\n"));
    }
    if !options.is_empty() {
        resolv_content.push_str(&format!("options {}\n", options.join(" ")));
    }
    resolv_content
}
#[cfg(test)]
mod oci_tests {
    use super::*;
    use std::collections::BTreeMap;
    use tachyk_scheduler::PodRuntimeSpec;

    fn sample_pod(extra_env: BTreeMap<String, String>) -> Pod {
        Pod {
            namespace: "prod".to_string(),
            name: "web-0".to_string(),
            runtime_spec: PodRuntimeSpec {
                command: vec!["/bin/true".to_string()],
                args: Vec::new(),
                env: extra_env,
                ..PodRuntimeSpec::default()
            },
            ..Pod::default()
        }
    }

    #[test]
    fn linux_ns_joins_prepared_pod_netns_unless_host_network() {
        let mut env = BTreeMap::new();
        env.insert(
            crate::pod_netns::POD_NETNS_ENV.to_string(),
            "/var/run/netns/tachyk-abcd1234".to_string(),
        );
        let pod = sample_pod(env.clone());
        assert_eq!(
            linux_ns_join_netns(&pod).as_deref(),
            Some("/var/run/netns/tachyk-abcd1234")
        );

        env.insert("TACHYK_HOST_NETWORK".to_string(), "true".to_string());
        let host = sample_pod(env);
        assert_eq!(linux_ns_join_netns(&host), None);

        let plain = sample_pod(BTreeMap::new());
        assert_eq!(linux_ns_join_netns(&plain), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn root_agent_creates_and_removes_idmapped_user_namespace() {
        if current_euid_egid().0 != 0 {
            return;
        }
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let source = tmp.path().join("source");
        let workdir = tmp.path().join("bundle");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("file"), b"data").unwrap();
        let mapped = workdir.join("rootfs-userns");
        idmap_rootfs_for_userns(&source, &mapped).expect("create idmapped rootfs");
        let owner = fs::metadata(mapped.join("file")).unwrap().uid();
        unmount_overlay_rootfs(&mapped);
        assert_eq!(owner, POD_USERNS_HOST_BASE);
        assert_ne!(
            fs::metadata(mapped).unwrap().ino(),
            fs::metadata(&source).unwrap().ino()
        );

        let mut env = BTreeMap::new();
        env.insert(
            "TACHYK_ROOTFS".to_string(),
            source.to_string_lossy().into_owned(),
        );
        env.insert(
            "TACHYK_SECURITY_CONTEXT_JSON".to_string(),
            r#"{"host_users":false,"seccomp_profile":"RuntimeDefault"}"#.to_string(),
        );
        let bundle = tmp.path().join("oci");
        let prepared = write_oci_config_with_template_and_store(
            tmp.path(),
            &bundle,
            "/bin/true",
            &[],
            "node-1",
            &sample_pod(env),
            crate::composefs::ImageStoreMode::Overlayfs,
        )
        .expect("prepare isolated bundle");
        let cfg: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(bundle.join("config.json")).unwrap()).unwrap();
        if prepared.mounted_overlay {
            unmount_overlay_rootfs(&prepared.root_path);
        } else {
            unmount_overlay_rootfs(&bundle.join("rootfs-userns"));
        }
        assert_eq!(
            cfg["linux"]["uidMappings"][0]["hostID"],
            POD_USERNS_HOST_BASE
        );
        assert!(
            cfg["linux"]["namespaces"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["type"] == "user")
        );
        let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
        let prefix = tmp.path().to_string_lossy().into_owned();
        assert!(!mounts.lines().any(|l| {
            l.split_whitespace()
                .nth(4)
                .is_some_and(|m| m.starts_with(&prefix))
        }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn userns_rootfs_gets_bind_mount_targets_created_by_host() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("root");
        fs::create_dir_all(&root).unwrap();
        let hosts = tmp.path().join("hosts");
        fs::write(&hosts, b"127.0.0.1 localhost\n").unwrap();
        let sa = tmp.path().join("sa");
        fs::create_dir_all(&sa).unwrap();
        let cfg = format!(
            r#"{{"mounts":[{{"destination":"/etc/hosts","type":"bind","source":"{}"}},{{"destination":"/var/run/secrets/kubernetes.io/serviceaccount","type":"bind","source":"{}"}},{{"destination":"/sys/fs/cgroup","type":"cgroup","source":"cgroup"}}]}}"#,
            hosts.display(),
            sa.display()
        );
        ensure_userns_bind_mount_targets(&root, &cfg).expect("create mount targets");
        assert!(root.join("etc").is_dir());
        assert!(root.join("etc/hosts").is_file());
        assert!(
            root.join("var/run/secrets/kubernetes.io/serviceaccount")
                .is_dir()
        );
        assert!(root.join("sys/fs/cgroup").is_dir());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn idmapped_overlay_layers_keep_user_namespace_rootfs_writable() {
        if current_euid_egid().0 != 0 {
            return;
        }
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().expect("tempdir");
        let lower = tmp.path().join("lower");
        let overlay = tmp.path().join("overlay");
        let upper = overlay.join("upper");
        let work = overlay.join("work");
        let merged = overlay.join("merged");
        for dir in [&lower, &upper, &work, &merged] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(lower.join("image-file"), b"image").unwrap();
        let mounted = std::process::Command::new("mount")
            .args([
                "-t",
                "overlay",
                "overlay",
                "-o",
                &format!(
                    "lowerdir={},upperdir={},workdir={}",
                    lower.display(),
                    upper.display(),
                    work.display()
                ),
            ])
            .arg(&merged)
            .status()
            .is_ok_and(|s| s.success());
        if !mounted {
            return;
        }
        let bundle = tmp.path().join("bundle");
        fs::create_dir_all(&bundle).unwrap();
        let result = mount_overlay_with_idmapped_layers(&merged, &bundle)
            .and_then(|()| materialize_idmapped_overlay_copy(&bundle));
        let mapped = bundle.join("rootfs-userns");
        let write_etc = result.as_ref().ok().map(|()| {
            std::process::Command::new("setpriv")
                .args([
                    "--reuid=100000",
                    "--regid=100000",
                    "--clear-groups",
                    "mkdir",
                ])
                .arg(mapped.join("etc-from-pod"))
                .status()
                .map_err(|e| std::io::Error::other(e.to_string()))
                .and_then(|status| {
                    if status.success() {
                        Ok(())
                    } else {
                        Err(std::io::Error::other(
                            "pod uid could not create a directory",
                        ))
                    }
                })
        });
        let image_owner = fs::metadata(mapped.join("image-file"))
            .ok()
            .map(|m| m.uid());
        let mountinfo = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let mapped_line = mountinfo
            .lines()
            .find(|line| line.split_whitespace().nth(4) == Some(mapped.to_string_lossy().as_ref()));
        let readonly = mapped_line.is_some_and(|line| {
            line.split(" - ")
                .nth(1)
                .is_some_and(|super_opts| super_opts.split_whitespace().nth(1) == Some("ro"))
        });
        let mapped_is_overlay = mapped_line.is_some_and(|line| line.contains(" - overlay "));
        let pod_uid_write = std::process::Command::new("setpriv")
            .args([
                "--reuid=100000",
                "--regid=100000",
                "--clear-groups",
                "touch",
            ])
            .arg(mapped.join("pod-root-write"))
            .status()
            .is_ok_and(|s| s.success());
        detach_user_namespace_mounts(&bundle);
        unmount_overlay_rootfs(&merged);
        result.expect("rebuild overlay from idmapped layers");
        assert!(
            !mapped_is_overlay,
            "fallback rootfs must be an idmapped copy, not the rebuilt overlay whose root rejects pod writes"
        );
        assert!(
            pod_uid_write,
            "pod user namespace uid must be able to create a file in the root filesystem"
        );
        write_etc
            .expect("mapped rootfs exists")
            .expect("hostUsers=false rootfs must stay writable so /etc can be created");
        assert!(
            !readonly,
            "idmapped overlay rootfs must not be mounted read-only"
        );
        assert_eq!(
            image_owner,
            Some(POD_USERNS_HOST_BASE),
            "image files must still be shifted into the pod user namespace"
        );
    }

    #[test]
    fn oci_config_applies_runtime_default_seccomp() {
        let mut env = BTreeMap::new();
        env.insert(
            "TACHYK_SECURITY_CONTEXT_JSON".to_string(),
            r#"{"seccomp_profile":"RuntimeDefault"}"#.to_string(),
        );
        let pod = sample_pod(env);
        let json = build_oci_config_json(
            "rootfs",
            Path::new("/tmp/pod/work"),
            &[],
            "/bin/true",
            &[],
            "node-1",
            &pod,
            0,
            0,
        );
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid OCI JSON");
        assert_eq!(
            parsed["linux"]["seccomp"]["defaultAction"],
            "SCMP_ACT_ALLOW"
        );
        let names = parsed["linux"]["seccomp"]["syscalls"][0]["names"]
            .as_array()
            .expect("denied syscall names");
        assert!(names.iter().any(|n| n == "ptrace"));
        assert!(names.iter().any(|n| n == "mount"));
    }

    #[test]
    fn oci_config_root_has_mounts_and_no_userns() {
        let pod = sample_pod(BTreeMap::new());
        let binds = vec!["/usr".to_string(), "/etc".to_string()];
        let json = build_oci_config_json(
            "rootfs",
            Path::new("/tmp/pod/work"),
            &binds,
            "/bin/true",
            &[],
            "node-1",
            &pod,
            0,
            0,
        );
        assert!(json.contains(r#""ociVersion": "1.0.2""#));
        assert!(json.contains(r#""destination": "/proc""#));
        assert!(json.contains(r#""destination": "/dev""#));
        assert!(json.contains(r#""destination": "/tmp""#));
        assert!(json.contains(r#""destination": "/usr""#));
        assert!(json.contains(r#""options": ["rbind", "ro"]"#));
        assert!(json.contains(r#""type": "RLIMIT_NOFILE""#));
        assert!(
            !json.contains(r#""type": "user""#),
            "root OCI spec must not force userns"
        );
        assert!(
            !json.contains("uidMappings"),
            "root OCI spec must not emit uidMappings"
        );
    }

    #[test]
    fn oci_config_rootless_emits_userns_and_id_mappings() {
        let pod = sample_pod(BTreeMap::new());
        let json = build_oci_config_json(
            "rootfs",
            Path::new("/tmp/pod/work"),
            &[],
            "/bin/sh",
            &["-c".to_string(), "echo ok".to_string()],
            "node-2",
            &pod,
            1000,
            1000,
        );
        assert!(json.contains(r#""type": "user""#));
        assert!(json.contains(r#""containerID": 0, "hostID": 1000, "size": 1"#));
        assert!(json.contains(r#""uidMappings""#));
        assert!(json.contains(r#""gidMappings""#));
        assert!(json.contains(r#""args": ["/bin/sh", "-c", "echo ok"]"#));
    }

    #[test]
    fn parse_subordinate_id_range_matches_username_and_numeric_uid() {
        let table = "# comment\nalice:100000:65536\n1001:165536:65536\n";
        assert_eq!(
            parse_subordinate_id_range(table, Some("alice"), 1000),
            Some(SubordinateIdRange {
                host_start: 100000,
                count: 65536,
            })
        );
        assert_eq!(
            parse_subordinate_id_range(table, Some("bob"), 1001),
            Some(SubordinateIdRange {
                host_start: 165536,
                count: 65536,
            })
        );
        assert_eq!(
            parse_subordinate_id_range(table, Some("nobody"), 9999),
            None
        );
    }

    #[test]
    fn lookup_username_from_passwd_finds_matching_uid() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\ndemo:x:1000:1000::/home/demo:/bin/bash\n";
        assert_eq!(
            lookup_username_from_passwd(passwd, 1000).as_deref(),
            Some("demo")
        );
        assert_eq!(lookup_username_from_passwd(passwd, 4242), None);
    }

    #[test]
    fn oci_config_rootless_with_subordinate_ranges_emits_multi_uid_mappings_and_honors_run_as_user()
    {
        let mut env = BTreeMap::new();
        env.insert(
            "TACHYK_SECURITY_CONTEXT_JSON".to_string(),
            r#"{"run_as_user":101,"run_as_group":101,"fs_group":101}"#.to_string(),
        );
        let pod = sample_pod(env);
        let su = Some(SubordinateIdRange {
            host_start: 100000,
            count: 65536,
        });
        let sg = Some(SubordinateIdRange {
            host_start: 100000,
            count: 65536,
        });
        let json = build_oci_config_json_with_subid(
            "rootfs",
            Path::new("/tmp/pod/work"),
            &[],
            "/usr/sbin/nginx",
            &["-g".to_string(), "daemon off;".to_string()],
            "node-rootless",
            &pod,
            1000,
            1000,
            su,
            sg,
        );
        assert!(json.contains(r#""type": "user""#));
        assert!(json.contains(r#"{ "containerID": 0, "hostID": 1000, "size": 1 }"#));
        assert!(json.contains(r#"{ "containerID": 1, "hostID": 100000, "size": 65536 }"#));
        assert!(json.contains(r#""uid": 101, "gid": 101, "additionalGids": [101]"#));
    }

    #[test]
    fn oci_config_rootless_without_subordinate_ranges_falls_back_to_single_uid() {
        let mut env = BTreeMap::new();
        env.insert(
            "TACHYK_SECURITY_CONTEXT_JSON".to_string(),
            r#"{"run_as_user":101,"run_as_group":101}"#.to_string(),
        );
        let pod = sample_pod(env);
        let json = build_oci_config_json_with_subid(
            "rootfs",
            Path::new("/tmp/pod/work"),
            &[],
            "/bin/sh",
            &[],
            "node-rootless",
            &pod,
            1000,
            1000,
            None,
            None,
        );
        assert!(json.contains(r#"{ "containerID": 0, "hostID": 1000, "size": 1 }"#));
        assert!(!json.contains(r#""containerID": 1"#));
        assert!(json.contains(r#""user": { "uid": 0, "gid": 0 }"#));
    }

    #[test]
    fn write_oci_config_creates_host_rootfs_layout_and_supports_custom_rootfs() {
        let tmp = std::env::temp_dir().join(format!("tachyk-oci-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // 1. Default host-binary bundle
        let pod = sample_pod(BTreeMap::new());
        write_oci_config(&tmp, "/bin/true", &[], "node-local", &pod).unwrap();
        let cfg = fs::read_to_string(tmp.join("config.json")).unwrap();
        assert!(tmp.join("rootfs/proc").is_dir());
        assert!(tmp.join("rootfs/dev").is_dir());
        assert!(tmp.join("rootfs/tmp").is_dir());
        assert!(tmp.join("rootfs/work").is_dir());
        assert!(cfg.contains(r#""path": "rootfs""#));
        assert!(cfg.contains(r#""destination": "/usr""#));

        // 2. Custom rootfs via TACHYK_ROOTFS
        let custom_dir = tmp.join("custom-img");
        fs::create_dir_all(&custom_dir).unwrap();
        let mut env = BTreeMap::new();
        env.insert(
            "TACHYK_ROOTFS".to_string(),
            custom_dir.to_string_lossy().into_owned(),
        );
        let pod_custom = sample_pod(env);
        let custom_work = tmp.join("bundle-custom");
        fs::create_dir_all(&custom_work).unwrap();
        write_oci_config(&custom_work, "/bin/true", &[], "node-local", &pod_custom).unwrap();
        let cfg_custom = fs::read_to_string(custom_work.join("config.json")).unwrap();
        assert!(cfg_custom.contains(&custom_dir.to_string_lossy().into_owned()));
        assert!(!cfg_custom.contains(r#""destination": "/usr""#));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn shared_rootfs_template_and_overlayfs_builder_fallback_cleanly() {
        let tmp = std::env::temp_dir().join(format!("tachyk-overlay-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let tpl_dir = tmp.join(".rootfs-template");
        let tpl1 = prepare_shared_rootfs_template(&tpl_dir).unwrap();
        assert!(tpl1.rootfs_dir.join("proc").is_dir());
        assert!(tpl1.rootfs_dir.join(".tachyk_template_ready").exists());

        // Second call reuses the cached template without recreating it.
        let tpl2 = prepare_shared_rootfs_template(&tpl_dir).unwrap();
        assert_eq!(tpl1.rootfs_dir, tpl2.rootfs_dir);

        let opts = build_overlay_mount_options(
            Path::new("/lower"),
            Path::new("/upper"),
            Path::new("/work"),
        );
        assert_eq!(opts, "lowerdir=/lower,upperdir=/upper,workdir=/work");

        // Prepare per-pod overlay (mounts if privileged on Linux, otherwise falls back cleanly).
        let pod_work = tmp.join("pod-a");
        fs::create_dir_all(&pod_work).unwrap();
        let pod = sample_pod(BTreeMap::new());
        let ov =
            write_oci_config_with_template(&tmp, &pod_work, "/bin/true", &[], "node-overlay", &pod)
                .unwrap();
        assert!(pod_work.join("config.json").exists());
        if ov.mounted_overlay {
            assert!(ov.root_path.ends_with("overlay/merged"));
            unmount_overlay_rootfs(&ov.root_path);
        } else {
            assert_eq!(ov.root_path, tpl_dir);
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn materializes_pod_volumes_and_emits_oci_bind_mounts() {
        let tmp = std::env::temp_dir().join(format!("tachyk-vol-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let volumes_dir = tmp.join("volumes");

        let vols = vec![
            PodVolumeSpec {
                name: "results".to_string(),
                kind: "emptyDir".to_string(),
                medium: None,
                host_path: None,
                host_path_type: None,
                image_reference: None,
                image_pull_policy: None,
                files: Vec::new(),
            },
            PodVolumeSpec {
                name: "podinfo".to_string(),
                kind: "files".to_string(),
                medium: None,
                host_path: None,
                host_path_type: None,
                image_reference: None,
                image_pull_policy: None,
                files: vec![
                    PodVolumeFile {
                        path: "labels".to_string(),
                        content_b64: BASE64_STD.encode(b"tier=\"frontend\""),
                        mode: Some(0o644),
                    },
                    PodVolumeFile {
                        path: "token".to_string(),
                        content_b64: BASE64_STD.encode(b"jwt.payload.sig"),
                        mode: Some(0o600),
                    },
                ],
            },
        ];
        materialize_pod_volumes(&volumes_dir, &vols).unwrap();
        assert!(volumes_dir.join("results").is_dir());
        assert_eq!(
            fs::read_to_string(volumes_dir.join("podinfo/labels")).unwrap(),
            "tier=\"frontend\""
        );

        // Live downwardAPI update atomically updates file and cleans up removed file
        let vols_updated = vec![PodVolumeSpec {
            name: "podinfo".to_string(),
            kind: "files".to_string(),
            medium: None,
            host_path: None,
            host_path_type: None,
            image_reference: None,
            image_pull_policy: None,
            files: vec![PodVolumeFile {
                path: "labels".to_string(),
                content_b64: BASE64_STD.encode(b"tier=\"backend\""),
                mode: Some(0o644),
            }],
        }];
        materialize_pod_volumes(&volumes_dir, &vols_updated).unwrap();
        assert_eq!(
            fs::read_to_string(volumes_dir.join("podinfo/labels")).unwrap(),
            "tier=\"backend\""
        );
        assert!(!volumes_dir.join("podinfo/token").exists());

        // OCI config.json emits bind mounts and strips internal TACHYK_*_JSON control env vars
        let mounts = vec![
            ContainerVolumeMount {
                name: "results".to_string(),
                mount_path: "/tmp/results".to_string(),
                sub_path: None,
                read_only: false,
            },
            ContainerVolumeMount {
                name: "podinfo".to_string(),
                mount_path: "/etc/podinfo".to_string(),
                sub_path: Some("labels".to_string()),
                read_only: true,
            },
        ];
        let mut env = BTreeMap::new();
        env.insert(
            "KUBERNETES_SERVICE_HOST".to_string(),
            "127.0.0.1".to_string(),
        );
        env.insert("KUBERNETES_SERVICE_PORT".to_string(), "6443".to_string());
        env.insert(
            "TACHYK_MOUNTS_JSON".to_string(),
            serde_json::to_string(&mounts).unwrap(),
        );
        env.insert(
            "TACHYK_POD_VOLUMES_DIR".to_string(),
            volumes_dir.to_string_lossy().into_owned(),
        );
        let pod = sample_pod(env);
        let cfg = build_oci_config_json(
            "rootfs",
            &tmp.join("work"),
            &[],
            "/bin/true",
            &[],
            "node-1",
            &pod,
            0,
            0,
        );
        assert!(cfg.contains(r#""destination": "/tmp/results""#));
        assert!(cfg.contains(r#""destination": "/etc/podinfo""#));
        assert!(cfg.contains(r#""KUBERNETES_SERVICE_HOST=127.0.0.1""#));
        assert!(!cfg.contains("TACHYK_MOUNTS_JSON"));
        assert!(!cfg.contains("TACHYK_POD_VOLUMES_DIR"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn oci_cgroup_resources_json_formats_cpu_and_memory_bounds() {
        let res = ContainerCgroupResources {
            cpu_request_millis: Some(100),
            cpu_limit_millis: Some(250),
            memory_request_bytes: Some(64 * 1024 * 1024),
            memory_limit_bytes: Some(128 * 1024 * 1024),
        };
        let launch_json = build_oci_linux_resources_json(&res).unwrap();
        let v: serde_json::Value = serde_json::from_str(&launch_json).unwrap();
        assert_eq!(v["cpu"]["shares"], 102);
        assert_eq!(v["cpu"]["quota"], 25000);
        assert_eq!(v["cpu"]["period"], 100000);
        assert_eq!(v["memory"]["limit"], 128 * 1024 * 1024);
        assert_eq!(v["memory"]["reservation"], 64 * 1024 * 1024);

        let cleared = ContainerCgroupResources {
            cpu_request_millis: Some(50),
            cpu_limit_millis: None,
            memory_request_bytes: None,
            memory_limit_bytes: None,
        };
        let upd: serde_json::Value =
            serde_json::from_str(&build_oci_update_resources_json(&cleared)).unwrap();
        assert_eq!(upd["cpu"]["shares"], 51);
        assert_eq!(upd["cpu"]["quota"], -1);
        assert_eq!(upd["memory"]["limit"], -1);
    }

    #[test]
    fn materialize_pod_volumes_concurrent_calls_do_not_race_on_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let volumes_dir = dir.path().join("volumes");
        let vols = vec![PodVolumeSpec {
            name: "kube-api-access".to_string(),
            kind: "projected".to_string(),
            medium: None,
            host_path: None,
            host_path_type: None,
            image_reference: None,
            image_pull_policy: None,
            files: vec![
                PodVolumeFile {
                    path: "token".to_string(),
                    content_b64: BASE64_STD.encode(b"jwt-token-v1"),
                    mode: Some(0o644),
                },
                PodVolumeFile {
                    path: "ca.crt".to_string(),
                    content_b64: BASE64_STD.encode(b"ca-cert-pem"),
                    mode: Some(0o644),
                },
                PodVolumeFile {
                    path: "namespace".to_string(),
                    content_b64: BASE64_STD.encode(b"default"),
                    mode: Some(0o644),
                },
            ],
        }];
        let mut handles = Vec::new();
        for i in 0..8 {
            let vdir = volumes_dir.clone();
            let mut v = vols.clone();
            v[0].files[0].content_b64 = BASE64_STD.encode(format!("jwt-token-{i}"));
            handles.push(std::thread::spawn(move || {
                for _ in 0..10 {
                    materialize_pod_volumes(&vdir, &v).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(volumes_dir.join("kube-api-access/token").exists());
        assert!(volumes_dir.join("kube-api-access/ca.crt").exists());
        assert!(volumes_dir.join("kube-api-access/namespace").exists());
    }

    #[test]
    fn materialize_pod_volumes_live_refresh_create_update_delete_and_downward_api() {
        let dir = tempfile::tempdir().unwrap();
        let volumes_dir = dir.path().join("volumes");

        // Initial state: optional secret missing (0 files), downwardAPI has label v1.
        let initial = vec![
            PodVolumeSpec {
                name: "opt-secret".to_string(),
                kind: "files".to_string(),
                medium: None,
                host_path: None,
                host_path_type: None,
                image_reference: None,
                image_pull_policy: None,
                files: vec![],
            },
            PodVolumeSpec {
                name: "podinfo".to_string(),
                kind: "files".to_string(),
                medium: None,
                host_path: None,
                host_path_type: None,
                image_reference: None,
                image_pull_policy: None,
                files: vec![PodVolumeFile {
                    path: "labels".to_string(),
                    content_b64: BASE64_STD.encode(b"app=\"v1\""),
                    mode: Some(0o644),
                }],
            },
        ];
        materialize_pod_volumes(&volumes_dir, &initial).unwrap();
        assert!(!volumes_dir.join("opt-secret/data-1").exists());
        assert_eq!(
            fs::read_to_string(volumes_dir.join("podinfo/labels")).unwrap(),
            "app=\"v1\""
        );

        // Refresh 1: optional secret created with top-level and nested key, downwardAPI label updated.
        let created = vec![
            PodVolumeSpec {
                name: "opt-secret".to_string(),
                kind: "files".to_string(),
                medium: None,
                host_path: None,
                host_path_type: None,
                image_reference: None,
                image_pull_policy: None,
                files: vec![
                    PodVolumeFile {
                        path: "data-1".to_string(),
                        content_b64: BASE64_STD.encode(b"secret-value-1"),
                        mode: Some(0o644),
                    },
                    PodVolumeFile {
                        path: "nested/data-2".to_string(),
                        content_b64: BASE64_STD.encode(b"secret-value-2"),
                        mode: Some(0o644),
                    },
                ],
            },
            PodVolumeSpec {
                name: "podinfo".to_string(),
                kind: "files".to_string(),
                medium: None,
                host_path: None,
                host_path_type: None,
                image_reference: None,
                image_pull_policy: None,
                files: vec![PodVolumeFile {
                    path: "labels".to_string(),
                    content_b64: BASE64_STD.encode(b"app=\"v2\""),
                    mode: Some(0o644),
                }],
            },
        ];
        materialize_pod_volumes(&volumes_dir, &created).unwrap();
        assert_eq!(
            fs::read_to_string(volumes_dir.join("opt-secret/data-1")).unwrap(),
            "secret-value-1"
        );
        assert_eq!(
            fs::read_to_string(volumes_dir.join("opt-secret/nested/data-2")).unwrap(),
            "secret-value-2"
        );
        assert_eq!(
            fs::read_to_string(volumes_dir.join("podinfo/labels")).unwrap(),
            "app=\"v2\""
        );

        // Refresh 2: data-1 updated, nested/data-2 deleted.
        let updated = vec![
            PodVolumeSpec {
                name: "opt-secret".to_string(),
                kind: "files".to_string(),
                medium: None,
                host_path: None,
                host_path_type: None,
                image_reference: None,
                image_pull_policy: None,
                files: vec![PodVolumeFile {
                    path: "data-1".to_string(),
                    content_b64: BASE64_STD.encode(b"secret-value-updated"),
                    mode: Some(0o644),
                }],
            },
            PodVolumeSpec {
                name: "podinfo".to_string(),
                kind: "files".to_string(),
                medium: None,
                host_path: None,
                host_path_type: None,
                image_reference: None,
                image_pull_policy: None,
                files: vec![PodVolumeFile {
                    path: "labels".to_string(),
                    content_b64: BASE64_STD.encode(b"app=\"v2\""),
                    mode: Some(0o644),
                }],
            },
        ];
        materialize_pod_volumes(&volumes_dir, &updated).unwrap();
        assert_eq!(
            fs::read_to_string(volumes_dir.join("opt-secret/data-1")).unwrap(),
            "secret-value-updated"
        );
        assert!(!volumes_dir.join("opt-secret/nested/data-2").exists());
        assert!(!volumes_dir.join("opt-secret/nested").exists());
    }
    #[test]
    fn cleanup_pod_oci_containers_collects_root_and_subdir_cids_and_cleans_workdir() {
        let tmp = std::env::temp_dir().join(format!("tachyk-cid-clean-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let pod_dir = pod_workdir_path(&tmp, "dep-ns", "web-0");
        let c1_dir = pod_dir.join("c-app");
        let c2_dir = pod_dir.join("c-sidecar");
        fs::create_dir_all(&c1_dir).unwrap();
        fs::create_dir_all(&c2_dir).unwrap();
        let state_root = oci_state_root(&tmp);
        fs::write(pod_dir.join(".oci-cid"), "tachyk-root-1").unwrap();
        fs::write(
            pod_dir.join(".oci-root"),
            state_root.to_string_lossy().as_bytes(),
        )
        .unwrap();
        fs::write(c1_dir.join(".oci-cid"), "tachyk-app-2").unwrap();
        fs::write(
            c1_dir.join(".oci-root"),
            state_root.to_string_lossy().as_bytes(),
        )
        .unwrap();
        fs::write(c2_dir.join(".oci-cid"), "tachyk-sidecar-3").unwrap();

        let mut cids = collect_pod_oci_cids(&pod_dir);
        cids.sort();
        assert_eq!(
            cids,
            vec![
                ("tachyk-app-2".to_string(), Some(state_root.clone())),
                ("tachyk-root-1".to_string(), Some(state_root)),
                ("tachyk-sidecar-3".to_string(), None),
            ]
        );

        cleanup_pod_oci_containers(&RuntimeBackendKind::Sandbox, &tmp, "dep-ns", "web-0");
        cleanup_pod_workdir(&tmp, "dep-ns", "web-0");
        assert!(!pod_dir.exists());
        let _ = fs::remove_dir_all(&tmp);
    }
    #[test]
    fn sanitize_oci_hostname_enforces_linux_rfc1123_limits_and_fallback() {
        assert_eq!(sanitize_oci_hostname("web-0"), "web-0");
        assert_eq!(sanitize_oci_hostname("My_Pod.Name!"), "my-pod.name");
        assert_eq!(sanitize_oci_hostname("---...---"), "pod");
        assert_eq!(sanitize_oci_hostname(""), "pod");
        let long_name = format!("{}-end", "a".repeat(70));
        let sanitized = sanitize_oci_hostname(&long_name);
        assert!(sanitized.len() <= 63);
        assert!(!sanitized.starts_with('-'));
        assert!(!sanitized.ends_with('-'));
        assert!(!sanitized.starts_with('.'));
        assert!(!sanitized.ends_with('.'));

        let mut pod = sample_pod(BTreeMap::new());
        pod.name = format!("UPPER_{}_trailing-", "x".repeat(65));
        let cfg = build_oci_config_json(
            "rootfs",
            Path::new("/tmp"),
            &[],
            "/bin/true",
            &[],
            "node-1",
            &pod,
            0,
            0,
        );
        let parsed: serde_json::Value = serde_json::from_str(&cfg).unwrap();
        let h = parsed["hostname"].as_str().unwrap();
        assert!(h.len() <= 63);
        assert!(h.starts_with("upper-"));
        assert!(!h.ends_with('-'));
    }

    #[test]
    fn oci_config_applies_security_context_and_memory_emptydir() {
        let mut pod = sample_pod(BTreeMap::new());
        pod.runtime_spec
            .env
            .insert("TACHYK_ROOTFS".to_string(), "/tmp/fake-rootfs".to_string());
        pod.runtime_spec.env.insert(
            "TACHYK_SECURITY_CONTEXT_JSON".to_string(),
            r#"{"run_as_user":1000,"run_as_group":2000,"fs_group":3000,"read_only_root_filesystem":true}"#.to_string(),
        );
        pod.runtime_spec.env.insert(
            "TACHYK_VOLUMES_JSON".to_string(),
            serde_json::to_string(&vec![PodVolumeSpec {
                name: "memvol".to_string(),
                kind: "emptyDir".to_string(),
                medium: Some("Memory".to_string()),
                host_path: None,
                host_path_type: None,
                image_reference: None,
                image_pull_policy: None,
                files: vec![],
            }])
            .unwrap(),
        );
        pod.runtime_spec.env.insert(
            "TACHYK_MOUNTS_JSON".to_string(),
            serde_json::to_string(&vec![ContainerVolumeMount {
                name: "memvol".to_string(),
                mount_path: "/cache".to_string(),
                sub_path: None,
                read_only: false,
            }])
            .unwrap(),
        );

        let cfg_str = build_oci_config_json(
            "/tmp/fake-rootfs",
            Path::new("/tmp/work"),
            &[],
            "/bin/sh",
            &["-c".to_string(), "id".to_string()],
            "node-1",
            &pod,
            0,
            0,
        );
        let cfg: serde_json::Value = serde_json::from_str(&cfg_str).expect("valid OCI JSON");
        assert_eq!(cfg["process"]["user"]["uid"], 1000);
        assert_eq!(cfg["process"]["user"]["gid"], 2000);
        assert_eq!(cfg["process"]["user"]["additionalGids"][0], 3000);
        assert_eq!(cfg["root"]["readonly"], true);
        assert!(!cfg_str.contains("TACHYK_SECURITY_CONTEXT_JSON"));
        let mounts = cfg["mounts"].as_array().unwrap();
        assert!(
            mounts
                .iter()
                .any(|m| m["destination"] == "/cache" && m["type"] == "tmpfs"),
            "expected tmpfs mount for Memory emptyDir"
        );
    }

    #[test]
    fn multi_container_memory_emptydir_uses_shared_bind_mount() {
        let mut pod = sample_pod(BTreeMap::new());
        pod.runtime_spec
            .env
            .insert("TACHYK_ROOTFS".to_string(), "/tmp/fake-rootfs".to_string());
        pod.runtime_spec.env.insert(
            "TACHYK_POD_VOLUMES_DIR".to_string(),
            "/tmp/work/volumes".to_string(),
        );
        pod.runtime_spec.env.insert(
            "TACHYK_VOLUMES_JSON".to_string(),
            serde_json::to_string(&vec![PodVolumeSpec {
                name: "shared-mem".to_string(),
                kind: "emptyDir".to_string(),
                medium: Some("Memory".to_string()),
                host_path: None,
                host_path_type: None,
                image_reference: None,
                image_pull_policy: None,
                files: vec![],
            }])
            .unwrap(),
        );
        pod.runtime_spec.env.insert(
            "TACHYK_MOUNTS_JSON".to_string(),
            serde_json::to_string(&vec![ContainerVolumeMount {
                name: "shared-mem".to_string(),
                mount_path: "/usr/share/volumeshare".to_string(),
                sub_path: None,
                read_only: false,
            }])
            .unwrap(),
        );

        let cfg_str = build_oci_config_json(
            "/tmp/fake-rootfs",
            Path::new("/tmp/work/containers/c1"),
            &[],
            "/bin/sh",
            &["-c".to_string(), "sleep 10".to_string()],
            "node-1",
            &pod,
            0,
            0,
        );
        let cfg: serde_json::Value = serde_json::from_str(&cfg_str).expect("valid OCI JSON");
        let mounts = cfg["mounts"].as_array().unwrap();
        let m = mounts
            .iter()
            .find(|m| m["destination"] == "/usr/share/volumeshare")
            .expect("shared emptyDir mount present");
        if Path::new("/dev/shm").is_dir() {
            assert_eq!(m["type"], "bind");
            assert!(
                m["source"]
                    .as_str()
                    .unwrap_or("")
                    .starts_with("/dev/shm/tachyk-volumes/")
            );
            let _ = fs::remove_dir_all(Path::new("/dev/shm/tachyk-volumes/default_p1"));
        } else {
            assert_eq!(m["type"], "tmpfs");
        }
    }

    #[test]
    fn extract_fs_group_and_materialize_volumes_preserves_mode() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = BTreeMap::new();
        env.insert(
            "TACHYK_SECURITY_CONTEXT_JSON".to_string(),
            r#"{"run_as_user":1000,"fs_group":2000}"#.to_string(),
        );
        assert_eq!(extract_fs_group_from_env(&env), Some(2000));
        let vols = vec![PodVolumeSpec {
            name: "secret-vol".to_string(),
            kind: "files".to_string(),
            medium: None,
            host_path: None,
            host_path_type: None,
            image_reference: None,
            image_pull_policy: None,
            files: vec![PodVolumeFile {
                path: "data-1".to_string(),
                content_b64: BASE64_STD.encode(b"secret-val"),
                mode: Some(0o440),
            }],
        }];
        env.insert(
            "TACHYK_VOLUMES_JSON".to_string(),
            serde_json::to_string(&vols).unwrap(),
        );
        materialize_volumes_from_env(dir.path(), &env).unwrap();
        let p = dir.path().join("secret-vol").join("data-1");
        assert_eq!(fs::read(&p).unwrap(), b"secret-val");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o440);
        }
    }

    #[test]
    fn oci_config_renders_managed_hosts_with_aliases_and_unprivileged_capabilities() {
        let dir = tempfile::tempdir().unwrap();
        let mut pod = Pod {
            namespace: "default".to_string(),
            name: "alias-pod".to_string(),
            ..Pod::default()
        };
        pod.runtime_spec
            .env
            .insert("TACHYK_ROOTFS".to_string(), "/tmp/fake-rootfs".to_string());
        pod.runtime_spec.env.insert(
            "TACHYK_HOST_ALIASES_JSON".to_string(),
            r#"[{"ip":"123.45.67.89","hostnames":["foo","bar"]}]"#.to_string(),
        );
        pod.runtime_spec.env.insert(
            "TACHYK_SECURITY_CONTEXT_JSON".to_string(),
            r#"{"privileged":false,"allow_privilege_escalation":false}"#.to_string(),
        );
        let cfg = build_oci_config_json(
            "rootfs",
            dir.path(),
            &[],
            "/bin/true",
            &[],
            "node-1",
            &pod,
            0,
            0,
        );
        assert!(cfg.contains(r#""destination": "/etc/hosts""#));
        assert!(cfg.contains(r#""noNewPrivileges": true"#));
        assert!(cfg.contains(r#""CAP_NET_BIND_SERVICE""#));
        assert!(!cfg.contains("CAP_NET_ADMIN"));
        assert!(!cfg.contains("TACHYK_HOST_ALIASES_JSON"));
        let hosts = fs::read_to_string(dir.path().join("hosts")).unwrap();
        assert!(hosts.contains("127.0.0.1\tlocalhost"));
        assert!(hosts.contains("123.45.67.89\tfoo\tbar"));
    }

    #[test]
    fn shared_pod_hosts_file_and_world_writable_subpath_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let pod_dir = dir.path().join("pod-1");
        let vol_dir = pod_dir.join("volumes");
        let c1_dir = pod_dir.join("containers").join("c1");
        let c2_dir = pod_dir.join("containers").join("c2");
        fs::create_dir_all(&vol_dir).unwrap();
        fs::create_dir_all(&c1_dir).unwrap();
        fs::create_dir_all(&c2_dir).unwrap();

        let mut env = BTreeMap::new();
        env.insert(
            "TACHYK_POD_VOLUMES_DIR".to_string(),
            vol_dir.to_string_lossy().into_owned(),
        );
        let pod = Pod {
            name: "test-pod".to_string(),
            namespace: "default".to_string(),
            pod_ip: Some("10.244.0.55".to_string()),
            runtime_spec: tachyk_scheduler::PodRuntimeSpec {
                command: vec!["/bin/true".to_string()],
                env,
                ..Default::default()
            },
            ..Pod::default()
        };

        let cfg1 = build_oci_config_json(
            "rootfs",
            &c1_dir,
            &[],
            "/bin/true",
            &[],
            "node-1",
            &pod,
            0,
            0,
        );
        let cfg2 = build_oci_config_json(
            "rootfs",
            &c2_dir,
            &[],
            "/bin/true",
            &[],
            "node-1",
            &pod,
            0,
            0,
        );
        let expected_hosts = pod_dir.join("hosts").to_string_lossy().into_owned();
        assert!(
            cfg1.contains(&expected_hosts),
            "c1 should mount pod-level hosts"
        );
        assert!(
            cfg2.contains(&expected_hosts),
            "c2 should mount same pod-level hosts"
        );

        let nested = ensure_world_writable_dir(&vol_dir.join("data"), Some("sub/dir/leaf"));
        assert!(nested.is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o777);
        }
    }

    #[tokio::test]
    async fn wait_for_oci_state_ready_detects_status_and_short_circuits_on_exit() {
        let dir = tempfile::tempdir().unwrap();
        let state_root = oci_state_root(dir.path());
        let cid = "tachyk-test-ready-1".to_string();
        let cid_dir = state_root.join(&cid);
        fs::create_dir_all(&cid_dir).unwrap();

        let mut sleeper = Command::new("sleep").arg("5").spawn().unwrap();
        let status_path = cid_dir.join("status");
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let _ = fs::write(&status_path, b"{}");
        });
        let cleanup = (
            PathBuf::from("/usr/bin/crun"),
            cid.clone(),
            state_root.clone(),
        );
        let ready =
            wait_for_oci_state_ready(&mut sleeper, Some(&cleanup), Duration::from_secs(1)).await;
        let _ = writer.await;
        let _ = sleeper.kill().await;
        let _ = sleeper.wait().await;
        assert!(ready, "expected ready once crun status file appears");

        let mut fast_exit = Command::new("true").spawn().unwrap();
        let missing_cleanup = (
            PathBuf::from("/usr/bin/crun"),
            "tachyk-fast-exit".to_string(),
            state_root,
        );
        let t0 = std::time::Instant::now();
        let exited = wait_for_oci_state_ready(
            &mut fast_exit,
            Some(&missing_cleanup),
            Duration::from_secs(2),
        )
        .await;
        assert!(!exited, "fast-exiting process must return false");
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "must short-circuit on child exit instead of waiting full timeout"
        );
    }

    #[test]
    fn render_pod_resolv_conf_injects_cluster_dns_for_cluster_first_and_respects_none() {
        let cf = serde_json::json!({
            "dnsPolicy": "ClusterFirst",
            "namespace": "services-123",
            "clusterDns": "10.96.0.10",
            "dnsConfig": null
        });
        let out = render_pod_resolv_conf(&cf, false, Some("nameserver 127.0.0.53\n"));
        assert!(
            out.contains("search services-123.svc.cluster.local svc.cluster.local cluster.local\n")
        );
        assert!(out.contains("nameserver 10.96.0.10\n"));
        assert!(!out.contains("127.0.0.53"));
        assert!(out.contains("options ndots:5\n"));

        let none = serde_json::json!({
            "dnsPolicy": "None",
            "namespace": "dns-9",
            "clusterDns": "10.96.0.10",
            "dnsConfig": {
                "nameservers": ["1.2.3.4"],
                "searches": ["custom.local"],
                "options": [{"name": "ndots", "value": "2"}]
            }
        });
        let out_none = render_pod_resolv_conf(&none, false, Some("nameserver 8.8.8.8\n"));
        assert_eq!(
            out_none,
            "search custom.local\nnameserver 1.2.3.4\noptions ndots:2\n"
        );
    }

    #[tokio::test]
    async fn stdin_true_keeps_pipe_open_so_cat_stays_running() {
        let dir = tempfile::tempdir().unwrap();
        let mut pod = sample_pod(BTreeMap::from([(
            "TACHYK_CONTAINER_STDIN".to_string(),
            "1".to_string(),
        )]));
        pod.name = "stdin-pod".to_string();
        pod.runtime_spec.command = vec!["cat".to_string()];
        pod.runtime_spec.args.clear();
        let mut spawned =
            spawn_pod_process(&RuntimeBackendKind::Sandbox, dir.path(), "n1", &pod).unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(
            spawned.child.try_wait().unwrap().is_none(),
            "cat with stdin=true should remain running while stdin pipe is open"
        );
        drop(spawned.child.stdin.take());
        let st = tokio::time::timeout(Duration::from_secs(2), spawned.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(st.success(), "cat should exit cleanly after stdin closes");
    }
}

static PIDFD_EXITS_TOTAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Returns the total number of process exits observed via Linux `pidfd_open(2)`.
pub fn pidfd_exits_total() -> u64 {
    PIDFD_EXITS_TOTAL.load(std::sync::atomic::Ordering::Relaxed)
}

/// Probes whether the running kernel supports `pidfd_open(2)` (Linux 5.3+, no capabilities required).
pub fn probe_pidfd_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        PidFd::open(std::process::id()).is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Race-free Linux process descriptor backed by `pidfd_open(2)` and `pidfd_send_signal(2)`.
#[cfg(target_os = "linux")]
pub struct PidFd {
    fd: std::os::fd::RawFd,
    counted_exit: std::sync::atomic::AtomicBool,
}

#[cfg(target_os = "linux")]
impl PidFd {
    /// Opens a process file descriptor for `pid`.
    pub fn open(pid: u32) -> io::Result<Self> {
        // SAFETY: `SYS_pidfd_open` takes a pid_t and flags (0).
        let fd =
            unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0 as libc::c_uint) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self {
                fd: fd as std::os::fd::RawFd,
                counted_exit: std::sync::atomic::AtomicBool::new(false),
            })
        }
    }

    /// Sends `signal` race-freely to the exact process referenced by this pidfd.
    pub fn send_signal(&self, signal: i32) -> io::Result<()> {
        // SAFETY: `self.fd` is a valid pidfd, siginfo is null, flags is 0.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.fd,
                signal as libc::c_int,
                std::ptr::null::<libc::c_void>(),
                0 as libc::c_uint,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Non-blocking check for whether the process has exited (`POLLIN` on pidfd).
    pub fn try_wait_exited(&self) -> io::Result<bool> {
        self.wait_exit(0)
    }

    /// Waits up to `timeout_ms` milliseconds (`-1` for indefinite) for process exit.
    pub fn wait_exit(&self, timeout_ms: i32) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid 1-element pollfd struct with an open pidfd.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(err);
        }
        let exited = rc > 0 && (pfd.revents & libc::POLLIN) != 0;
        if exited
            && !self
                .counted_exit
                .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            PIDFD_EXITS_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(exited)
    }
}

#[cfg(target_os = "linux")]
impl Drop for PidFd {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is owned by this `PidFd`.
        unsafe {
            libc::close(self.fd);
        }
    }
}

/// Sends a signal to `pid` via `pidfd_open` + `pidfd_send_signal` on Linux, falling back
/// cleanly to `kill(2)` when `pidfd` is unavailable.
pub fn signal_pid_race_free(pid: u32, signal: i32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(pfd) = PidFd::open(pid) {
            return pfd.send_signal(signal);
        }
        // SAFETY: Fallback to standard kill(2) when pidfd is unsupported.
        let rc = unsafe { libc::kill(pid as libc::pid_t, signal as libc::c_int) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (pid, signal);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "pidfd signalling requires Linux",
        ))
    }
}

/// Network namespace the linux-ns backend must join for an isolated pod.
///
/// Returns `None` for host-network pods and when no pod netns was prepared,
/// so those workloads keep the host network namespace.
fn linux_ns_join_netns(pod: &Pod) -> Option<String> {
    let host_network = pod
        .runtime_spec
        .env
        .get("TACHYK_HOST_NETWORK")
        .is_some_and(|v| v == "true");
    if host_network {
        return None;
    }
    pod.runtime_spec
        .env
        .get(crate::pod_netns::POD_NETNS_ENV)
        .filter(|path| !path.is_empty())
        .cloned()
}

#[cfg(test)]
mod kernel_phase1_runtime_tests {
    use super::*;

    #[test]
    fn overlay_metacopy_options_and_probe_are_non_fatal() {
        let lower = Path::new("/var/lib/tachyk/lower");
        let upper = Path::new("/var/lib/tachyk/upper");
        let work = Path::new("/var/lib/tachyk/work");
        let plain = build_overlay_mount_options(lower, upper, work);
        assert_eq!(
            plain,
            "lowerdir=/var/lib/tachyk/lower,upperdir=/var/lib/tachyk/upper,workdir=/var/lib/tachyk/work"
        );
        let with_meta = build_overlay_mount_options_with_metacopy(lower, upper, work, true);
        assert!(with_meta.ends_with(",metacopy=on"));
        let _ = probe_overlayfs_metacopy_supported();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pidfd_monitors_child_exit_and_signals_sleeping_child() {
        assert!(probe_pidfd_supported());
        let before_exits = pidfd_exits_total();

        // 1. Short-lived child exits on its own; wait_exit observes POLLIN.
        let mut short_child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .unwrap();
        let pfd_short = PidFd::open(short_child.id()).unwrap();
        assert!(pfd_short.wait_exit(5_000).unwrap());
        let _ = short_child.wait();

        // 2. Sleeping child is terminated race-freely via pidfd_send_signal(SIGKILL).
        let mut sleep_child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .spawn()
            .unwrap();
        let pfd_sleep = PidFd::open(sleep_child.id()).unwrap();
        pfd_sleep.send_signal(libc::SIGKILL).unwrap();
        assert!(pfd_sleep.wait_exit(5_000).unwrap());
        let _ = sleep_child.wait();

        assert!(pidfd_exits_total() >= before_exits + 2);
    }

    #[test]
    fn hostpath_file_or_create_existing_file_and_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let existing_file = dir.path().join("etc-hosts");
        fs::write(&existing_file, b"127.0.0.1 localhost\n").unwrap();
        let new_file = dir.path().join("sub").join("created-file");
        let vols_root = dir.path().join("volumes");

        let vols = vec![
            PodVolumeSpec {
                name: "host-etc-hosts".to_string(),
                kind: "hostPath".to_string(),
                host_path: Some(existing_file.to_string_lossy().to_string()),
                host_path_type: Some("FileOrCreate".to_string()),
                ..Default::default()
            },
            PodVolumeSpec {
                name: "new-host-file".to_string(),
                kind: "hostPath".to_string(),
                host_path: Some(new_file.to_string_lossy().to_string()),
                host_path_type: Some("FileOrCreate".to_string()),
                ..Default::default()
            },
        ];
        materialize_pod_volumes(&vols_root, &vols).unwrap();
        assert_eq!(
            fs::read_to_string(vols_root.join("host-etc-hosts")).unwrap(),
            "127.0.0.1 localhost\n"
        );
        assert!(new_file.is_file());
        assert!(vols_root.join("new-host-file").exists());
    }

    #[test]
    fn explicit_etc_hosts_mount_suppresses_auto_hosts_and_image_vol_is_ro() {
        let dir = tempfile::tempdir().unwrap();
        let work_dir = dir.path().join("work");
        let vols_dir = dir.path().join("volumes");
        fs::create_dir_all(&work_dir).unwrap();
        fs::create_dir_all(&vols_dir).unwrap();

        let host_hosts = dir.path().join("host-hosts");
        fs::write(&host_hosts, b"127.0.0.1 host\n").unwrap();
        let img_rootfs = dir.path().join("img-rootfs");
        fs::create_dir_all(&img_rootfs).unwrap();
        fs::write(img_rootfs.join("data.json"), b"{\"img\":\"kitten.jpg\"}").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&host_hosts, vols_dir.join("host-etc-hosts")).unwrap();
            std::os::unix::fs::symlink(&img_rootfs, vols_dir.join("img-vol")).unwrap();
        }

        let mut env = BTreeMap::new();
        env.insert(
            "TACHYK_POD_VOLUMES_DIR".to_string(),
            vols_dir.to_string_lossy().to_string(),
        );
        env.insert(
            "TACHYK_VOLUMES_JSON".to_string(),
            serde_json::to_string(&vec![
                PodVolumeSpec {
                    name: "host-etc-hosts".to_string(),
                    kind: "hostPath".to_string(),
                    host_path: Some(host_hosts.to_string_lossy().to_string()),
                    host_path_type: Some("FileOrCreate".to_string()),
                    ..Default::default()
                },
                PodVolumeSpec {
                    name: "img-vol".to_string(),
                    kind: "image".to_string(),
                    image_reference: Some(
                        "registry.k8s.io/e2e-test-images/agnhost:2.68.0".to_string(),
                    ),
                    image_pull_policy: Some("Always".to_string()),
                    ..Default::default()
                },
            ])
            .unwrap(),
        );
        env.insert(
            "TACHYK_MOUNTS_JSON".to_string(),
            serde_json::json!([
                { "name": "host-etc-hosts", "mount_path": "/etc/hosts", "read_only": false },
                { "name": "img-vol", "mount_path": "/volume", "read_only": false }
            ])
            .to_string(),
        );

        let pod = Pod {
            namespace: "default".to_string(),
            name: "etc-hosts-pod".to_string(),
            pod_ip: Some("10.244.0.9".to_string()),
            runtime_spec: tachyk_scheduler::PodRuntimeSpec {
                command: vec!["/bin/sh".to_string()],
                args: vec![],
                env,
                ..Default::default()
            },
            ..Default::default()
        };
        let cfg = build_oci_config_json(
            &dir.path().to_string_lossy(),
            &work_dir,
            &[],
            "/bin/sh",
            &[],
            "node-1",
            &pod,
            0,
            0,
        );
        let parsed: serde_json::Value = serde_json::from_str(&cfg).unwrap();
        let mounts = parsed["mounts"].as_array().unwrap();
        let hosts_mounts: Vec<_> = mounts
            .iter()
            .filter(|m| m["destination"] == "/etc/hosts")
            .collect();
        assert_eq!(hosts_mounts.len(), 1, "must not duplicate /etc/hosts mount");
        let img_mount = mounts
            .iter()
            .find(|m| m["destination"] == "/volume")
            .expect("image volume mount present");
        let opts = img_mount["options"].as_array().unwrap();
        assert!(opts.iter().any(|o| o == "ro"), "image volume must be ro");
    }
}

#[cfg(test)]
mod linux_ns_mount_plan_tests {
    use super::*;

    fn pod_with_env(mounts: serde_json::Value, volumes: &Path) -> Pod {
        let mut pod = Pod::default();
        pod.runtime_spec
            .env
            .insert("TACHYK_MOUNTS_JSON".into(), mounts.to_string());
        pod.runtime_spec.env.insert(
            "TACHYK_POD_VOLUMES_DIR".into(),
            volumes.to_string_lossy().into_owned(),
        );
        pod
    }

    #[test]
    fn plans_pvc_subpath_readonly_and_memory_mounts() {
        let tmp = tempfile::tempdir().unwrap();
        let pv = tmp.path().join("pv");
        let volumes = tmp.path().join("volumes");
        let mounts = tmp.path().join("mounts");
        fs::create_dir_all(&pv).unwrap();
        fs::create_dir_all(&volumes).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&pv, volumes.join("data")).unwrap();
        #[cfg(not(unix))]
        fs::create_dir_all(volumes.join("data")).unwrap();

        let mut p = pod_with_env(
            serde_json::json!([
                {"name": "data", "mount_path": mounts.join("data")},
                {"name": "data", "mount_path": mounts.join("sub"), "sub_path": "child", "read_only": true},
                {"name": "memory", "mount_path": mounts.join("memory")}
            ]),
            &volumes,
        );
        p.runtime_spec.env.insert(
            "TACHYK_VOLUMES_JSON".into(),
            serde_json::json!([{"name": "memory", "kind": "emptyDir", "medium": "Memory"}])
                .to_string(),
        );
        let plan = plan_linux_ns_mounts(tmp.path(), &p).unwrap();
        assert_eq!(plan.len(), 3);
        assert_eq!(plan[0].source, volumes.join("data"));
        assert_eq!(plan[0].destination, mounts.join("data"));
        assert!(!plan[0].read_only && !plan[0].tmpfs);
        assert_eq!(plan[1].source, volumes.join("data").join("child"));
        assert!(plan[1].read_only);
        assert!(plan[2].tmpfs);
        assert!(mounts.join("data").is_dir());
    }

    #[test]
    fn rejects_invalid_mount_paths_and_subpaths() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(
            plan_linux_ns_mounts(tmp.path(), &Pod::default())
                .unwrap()
                .is_empty()
        );
        for (mount_path, sub_path) in [
            ("relative", ""),
            ("/", ""),
            ("/tmp/../escape", ""),
            ("/tmp/data", "../escape"),
            ("/tmp/data", "/absolute"),
        ] {
            let p = pod_with_env(
                serde_json::json!([{"name": "data", "mount_path": mount_path, "sub_path": sub_path}]),
                tmp.path(),
            );
            let err = plan_linux_ns_mounts(tmp.path(), &p).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        let mut p = Pod::default();
        p.runtime_spec
            .env
            .insert("TACHYK_MOUNTS_JSON".into(), "not json".into());
        assert_eq!(
            plan_linux_ns_mounts(tmp.path(), &p).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[cfg(all(test, unix))]
mod traversable_dir_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn adds_group_and_other_traversal_to_restrictive_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pod");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        ensure_container_traversable_dir(&dir);
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    #[test]
    fn keeps_existing_owner_bits() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("pod");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
        ensure_container_traversable_dir(&dir);
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
        ensure_container_traversable_dir(&dir);
        let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o555);
    }

    #[test]
    fn userns_volume_prep_never_chowns_hostpath_and_keeps_default_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let volumes = tmp.path().join("volumes");
        fs::create_dir(&volumes).unwrap();

        let host_file = tmp.path().join("host-secret");
        fs::write(&host_file, b"host").unwrap();
        fs::set_permissions(&host_file, fs::Permissions::from_mode(0o440)).unwrap();
        let host_before = fs::metadata(&host_file).unwrap();

        let secret = volumes.join("sec");
        fs::create_dir(&secret).unwrap();
        let secret_file = secret.join("data-1");
        fs::write(&secret_file, b"s").unwrap();
        fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o440)).unwrap();

        std::os::unix::fs::symlink(&host_file, volumes.join("hp")).unwrap();

        let vols = vec![
            PodVolumeSpec {
                name: "sec".into(),
                kind: "files".into(),
                ..Default::default()
            },
            PodVolumeSpec {
                name: "hp".into(),
                kind: "hostPath".into(),
                host_path: Some(host_file.to_string_lossy().into_owned()),
                ..Default::default()
            },
        ];
        prepare_userns_volume_views(&volumes, &vols).unwrap();

        let host_after = fs::metadata(&host_file).unwrap();
        assert_eq!(host_before.uid(), host_after.uid());
        assert_eq!(host_before.gid(), host_after.gid());
        assert_eq!(host_after.permissions().mode() & 0o777, 0o440);

        let secret_mode = fs::metadata(&secret_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(secret_mode, 0o440);

        let view = userns_volume_view_dir(&volumes, "sec");
        if path_is_mountpoint(&view) {
            let on_disk = fs::metadata(&secret_file).unwrap();
            assert_eq!(on_disk.uid(), host_before.uid());
            assert_eq!(on_disk.gid(), host_before.gid());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn userns_volume_idmap_refresh_does_not_shift_private_owners() {
        use std::os::unix::fs::MetadataExt;
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let volumes = tmp.path().join("volumes");
        fs::create_dir(&volumes).unwrap();
        let secret = volumes.join("sec");
        fs::create_dir(&secret).unwrap();
        let secret_file = secret.join("data-1");
        fs::write(&secret_file, b"s").unwrap();
        let before = fs::metadata(&secret).unwrap();

        let vols = vec![PodVolumeSpec {
            name: "sec".into(),
            kind: "files".into(),
            ..Default::default()
        }];
        prepare_userns_volume_views(&volumes, &vols).unwrap();
        let view = userns_volume_view_dir(&volumes, "sec");
        if !path_is_mountpoint(&view) {
            return;
        }
        // Live projected-volume refresh prepares the same view again.
        prepare_userns_volume_views(&volumes, &vols).unwrap();
        prepare_userns_volume_views(&volumes, &vols).unwrap();
        let mounted = path_is_mountpoint(&view);
        let dir_uid = fs::metadata(&secret).unwrap().uid();
        let file_uid = fs::metadata(&secret_file).unwrap().uid();
        detach_mount_path(&view);
        assert!(mounted, "refreshed idmapped volume view was detached");
        assert_eq!(
            dir_uid,
            before.uid(),
            "refresh shifted the volume directory owner"
        );
        assert_eq!(
            file_uid,
            before.uid(),
            "refresh shifted the volume file owner"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn userns_subpath_is_created_on_underlying_volume_not_idmapped_view() {
        use std::os::unix::fs::MetadataExt;
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let volumes = tmp.path().join("volumes");
        fs::create_dir(&volumes).unwrap();
        let work = volumes.join("workdir1");
        fs::create_dir(&work).unwrap();
        let vols = vec![PodVolumeSpec {
            name: "workdir1".into(),
            kind: "emptyDir".into(),
            ..Default::default()
        }];
        prepare_userns_volume_views(&volumes, &vols).unwrap();
        let view = userns_volume_view_dir(&volumes, "workdir1");
        if !path_is_mountpoint(&view) {
            return;
        }

        let mounted = ensure_world_writable_dir(&view, Some("mypath/foo"));
        let underlying = work.join("mypath").join("foo");
        let created = underlying.is_dir();
        let view_visible = mounted.is_dir();
        let owner = fs::metadata(&underlying)
            .map(|m| m.uid())
            .unwrap_or(u32::MAX);

        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, work.join("escape")).unwrap();
        let _ = ensure_world_writable_dir(&view, Some("escape/pwn"));
        let escaped = outside.join("pwn").exists();
        let traversal = ensure_world_writable_dir(&view, Some("../outside/pwn2"));
        let escaped_parent = outside.join("pwn2").exists();
        detach_mount_path(&view);

        assert_eq!(mounted, view.join("mypath").join("foo"));
        assert!(
            created,
            "subpath directory was not created on the underlying volume"
        );
        assert!(
            view_visible,
            "subpath directory is not visible through the idmapped view"
        );
        assert_eq!(owner, 0, "subpath directory owner changed");
        assert!(
            !escaped,
            "subpath creation followed a symlink out of the volume"
        );
        assert!(
            !escaped_parent,
            "subpath creation traversed parent directory"
        );
        assert!(!traversal.starts_with(&outside));
    }

    #[test]
    fn fallback_owner_shift_skips_symlinks_and_preserves_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let private = tmp.path().join("private");
        fs::create_dir(&private).unwrap();
        let file = private.join("data-1");
        fs::write(&file, b"s").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o440)).unwrap();
        let outside = tmp.path().join("outside");
        fs::write(&outside, b"o").unwrap();
        let outside_before = fs::metadata(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, private.join("link")).unwrap();

        let before_uid = fs::metadata(&file).unwrap().uid();
        let _ = shift_private_volume_owners(&private);
        let outside_after = fs::metadata(&outside).unwrap();
        assert_eq!(outside_before.uid(), outside_after.uid());
        assert_eq!(outside_before.gid(), outside_after.gid());
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o440
        );
        if unsafe { libc::geteuid() } == 0 && before_uid < POD_USERNS_SIZE {
            assert_eq!(
                fs::metadata(&file).unwrap().uid(),
                POD_USERNS_HOST_BASE + before_uid
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn privileged_port_sysctl_does_not_change_host_netns() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let host_before =
            fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start").unwrap();
        let name = format!("tachyk-porttest-{}", std::process::id());
        let path = format!("/var/run/netns/{name}");
        let status = std::process::Command::new("ip")
            .args(["netns", "add", &name])
            .status();
        let Ok(status) = status else { return };
        if !status.success() {
            return;
        }
        let result = allow_privileged_port_bind_in_pod_netns(&path);
        let host_after =
            fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start").unwrap();
        let pod_value = std::process::Command::new("ip")
            .args([
                "netns",
                "exec",
                &name,
                "cat",
                "/proc/sys/net/ipv4/ip_unprivileged_port_start",
            ])
            .output();
        let _ = std::process::Command::new("ip")
            .args(["netns", "del", &name])
            .status();
        assert_eq!(
            host_before, host_after,
            "host network namespace sysctl changed"
        );
        result.expect("pod netns sysctl update");
        let pod_value = String::from_utf8_lossy(&pod_value.unwrap().stdout)
            .trim()
            .to_string();
        assert_eq!(pod_value, "0");

        let refused = allow_privileged_port_bind_in_pod_netns("/proc/self/ns/net");
        assert!(refused.is_err());
        let host_final =
            fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start").unwrap();
        assert_eq!(host_before, host_final);
    }
}
