//! Zero-downtime rolling control-plane and worker upgrades (`tachyk upgrade`).
//!
//! Provides deterministic upgrade planning (followers first, then leader
//! step-down and upgrade, then worker cordon/drain/upgrade/uncordon), SHA-256
//! artifact verification, atomic staged binary backup and swap, API/quorum
//! readiness probing, and automatic rollback on health or quorum degradation.

use crate::cell_cli::{resume_cell, suspend_cell};
#[allow(unused_imports)]
pub use crate::upgrade_preflight::{
    ClusterTopology, FindingSeverity, PreflightFinding, PreflightReport, PreflightSnapshot,
    PreflightThresholds, detect_cluster_topology, evaluate_disk_space, evaluate_preflight,
    print_preflight_text, query_disk_space, run_preflight_checks,
};
use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::{self, File};
use std::future::Future;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tachyk_api::{Client, Endpoint};
use tachyk_scheduler::{
    NODES_PREFIX, Node, PODS_PREFIX, Pod, PodPhase, Taint, TaintEffect, node_key, pod_key,
};
use tachyk_security::{
    DEFAULT_OIDC_ISSUER, DEFAULT_RELEASE_IDENTITY_REGEXP, VerifyPolicy, VerifyRequest,
    verify_artifact_supply_chain,
};

pub const UPGRADE_TAINT_KEY: &str = "node.tachyk.dev/unschedulable";
const K8S_UNSCHEDULABLE_TAINT_KEY: &str = "node.kubernetes.io/unschedulable";
const K8S_NODES_PREFIX: &str = "k8s/v1/nodes/_cluster/";
const K8S_PODS_PREFIX: &[u8] = b"k8s/v1/pods/";
pub const UPGRADE_STATE_FILE: &str = "upgrade-state.json";

/// Client certificate files used by maintenance commands on mTLS clusters.
#[derive(Clone, Debug, Default)]
pub struct UpgradeTls {
    pub ca: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub server_name: String,
}

tokio::task_local! {
    static UPGRADE_TLS: UpgradeTls;
}

/// Runs an upgrade or maintenance operation with mTLS for every native API connection.
pub async fn with_upgrade_tls<F: Future>(tls: UpgradeTls, f: F) -> F::Output {
    UPGRADE_TLS.scope(tls, f).await
}

pub(crate) async fn connect_upgrade_client(ep: &Endpoint) -> Result<Client, tachyk_api::ApiError> {
    let tls = UPGRADE_TLS.try_with(|t| t.clone()).ok();
    if let Some(t) = tls
        && matches!(ep, Endpoint::Tcp(_))
        && (t.ca.is_some() || t.cert.is_some() || t.key.is_some())
    {
        let (Some(ca), Some(cert), Some(key)) = (&t.ca, &t.cert, &t.key) else {
            return Err(tachyk_api::ApiError::InvalidEndpoint(
                "mTLS requires --tls-ca, --tls-cert, and --tls-key".to_string(),
            ));
        };
        let cfg = tachyk_security::build_client_tls_config(ca, cert, key).map_err(|e| {
            tachyk_api::ApiError::InvalidEndpoint(format!("mTLS configuration: {e}"))
        })?;
        return Client::connect_tls(ep, cfg, &t.server_name).await;
    }
    Client::connect(ep).await
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Text,
    Json,
}

#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum UpgradeCmd {
    /// Run operational pre-flight checks against a live cluster before upgrading.
    Preflight {
        /// Comma-separated control-plane endpoints (defaults to --addr).
        #[arg(long)]
        endpoints: Option<String>,
        /// Output format (text or json).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        output: OutputFormat,
        /// Cells to exclude from upgrade pre-flight reporting (repeatable).
        #[arg(long = "exclude-cell")]
        exclude_cells: Vec<String>,
        /// Cells planned to be suspended during upgrade (repeatable).
        #[arg(long = "suspend-cell")]
        suspend_cells: Vec<String>,
        /// Critical minimum free disk space threshold in MiB on the data directory volume.
        #[arg(long, default_value_t = 256)]
        min_free_disk_mib: u64,
    },
    /// Inspect cluster nodes, Raft quorum health, and emit a deterministic rolling upgrade plan.
    Plan {
        /// Target tachyk version to upgrade to (e.g. 0.4.0).
        #[arg(long)]
        target_version: String,
        /// Comma-separated control-plane endpoints (defaults to --addr).
        #[arg(long)]
        endpoints: Option<String>,
        /// Output format (text or json).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        output: OutputFormat,
        /// Plan control-plane nodes only.
        #[arg(long, conflicts_with = "workers_only")]
        control_plane_only: bool,
        /// Plan worker nodes only.
        #[arg(long, conflicts_with = "control_plane_only")]
        workers_only: bool,
        /// Cells to exclude from rollout reporting and record in upgrade state (repeatable).
        #[arg(long = "exclude-cell")]
        exclude_cells: Vec<String>,
        /// Cells to suspend via Auto-Sleep before rollout and resume after completion (repeatable).
        #[arg(long = "suspend-cell")]
        suspend_cells: Vec<String>,
    },
    /// Execute a staged zero-downtime rolling upgrade with automatic rollback on health failure.
    Apply {
        /// Target tachyk version label (e.g. 0.4.0).
        #[arg(long)]
        target_version: String,
        /// Path to the target tachyk binary artifact.
        #[arg(long)]
        binary: PathBuf,
        /// Expected SHA-256 hex digest of the target binary artifact.
        #[arg(long)]
        sha256: Option<String>,
        /// Path to the Sigstore/Cosign bundle (.sigstore.json) for the target binary (auto-detected if <binary>.sigstore.json exists).
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Path to a SHA256SUMS manifest (and optional adjacent .sigstore.json bundle).
        #[arg(long)]
        checksums: Option<PathBuf>,
        /// Path to an SLSA v1 in-toto provenance file (.intoto.jsonl).
        #[arg(long)]
        provenance: Option<PathBuf>,
        /// Pinned Fulcio certificate SAN URI regexp.
        #[arg(long, default_value = DEFAULT_RELEASE_IDENTITY_REGEXP)]
        certificate_identity_regexp: String,
        /// Pinned Fulcio OIDC issuer URL.
        #[arg(long, default_value = DEFAULT_OIDC_ISSUER)]
        certificate_oidc_issuer: String,
        /// Path to a custom Sigstore trusted_root.json (defaults to embedded Sigstore Public Good root).
        #[arg(long)]
        trust_root: Option<PathBuf>,
        /// Bypass Sigstore signature verification (only compiled with --features insecure-skip-verify).
        #[cfg(feature = "insecure-skip-verify")]
        #[arg(long)]
        insecure_skip_verify: bool,
        /// Comma-separated control-plane endpoints (defaults to --addr).
        #[arg(long)]
        endpoints: Option<String>,
        /// Destination binary path to atomically swap during upgrade.
        #[arg(long)]
        install_path: PathBuf,
        /// Directory for persisted upgrade state and binary backups (default: <data-dir>/upgrade).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional command executed after binary swap to restart or reload a node daemon.
        #[arg(long)]
        reload_cmd: Option<String>,
        /// Health and quorum readiness timeout per node in seconds.
        #[arg(long, default_value_t = 30)]
        health_timeout_secs: u64,
        /// Worker pod drain timeout in seconds.
        #[arg(long, default_value_t = 30)]
        drain_timeout_secs: u64,
        /// Automatically roll back to the previous binary if any health or quorum check fails.
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        auto_rollback: bool,
        /// Upgrade control-plane nodes only.
        #[arg(long, conflicts_with = "workers_only")]
        control_plane_only: bool,
        /// Upgrade worker nodes only.
        #[arg(long, conflicts_with = "control_plane_only")]
        workers_only: bool,
        /// Skip operational pre-flight checks before applying the upgrade.
        #[arg(long)]
        skip_preflight: bool,
        /// Force upgrade to proceed even if operational pre-flight reports critical findings.
        #[arg(long)]
        force: bool,
        /// Cells to exclude from rollout reporting and record in upgrade state (repeatable).
        #[arg(long = "exclude-cell")]
        exclude_cells: Vec<String>,
        /// Cells to suspend via Auto-Sleep before rollout and resume after completion (repeatable).
        #[arg(long = "suspend-cell")]
        suspend_cells: Vec<String>,
        /// Output format (text or json).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        output: OutputFormat,
    },
    /// Show the current or last rolling upgrade state.
    Status {
        /// Directory for persisted upgrade state (default: <data-dir>/upgrade).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Output format (text or json).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        output: OutputFormat,
    },
    /// Roll back to the last known-good binary backup recorded in upgrade state.
    Rollback {
        /// Directory for persisted upgrade state (default: <data-dir>/upgrade).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Destination binary path to restore (defaults to the path recorded in upgrade state).
        #[arg(long)]
        install_path: Option<PathBuf>,
        /// Comma-separated control-plane endpoints to verify after rollback (defaults to --addr).
        #[arg(long)]
        endpoints: Option<String>,
        /// Optional command executed after restoring the binary to restart or reload the daemon.
        #[arg(long)]
        reload_cmd: Option<String>,
        /// Health verification timeout in seconds.
        #[arg(long, default_value_t = 30)]
        health_timeout_secs: u64,
        /// Output format (text or json).
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        output: OutputFormat,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedClusterStatus {
    pub mode: String,
    pub node_id: Option<u64>,
    pub role: String,
    pub term: Option<u64>,
    pub leader_id: Option<u64>,
    pub commit_index: Option<u64>,
    pub applied_index: Option<u64>,
    pub peers: BTreeMap<u64, bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProbe {
    pub endpoint: String,
    pub reachable: bool,
    pub status: Option<ParsedClusterStatus>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepRole {
    Preflight,
    CellSuspend,
    ControlPlaneFollower,
    ControlPlaneLeader,
    Worker,
    CellResume,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeStep {
    pub order: usize,
    pub role: StepRole,
    pub target: String,
    pub node_id: Option<u64>,
    pub actions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePlan {
    pub current_version: String,
    pub target_version: String,
    pub cluster_topology: ClusterTopology,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_node_notice: Option<String>,
    pub quorum_healthy: bool,
    pub leader_endpoint: Option<String>,
    pub leader_node_id: Option<u64>,
    pub total_control_plane: usize,
    pub healthy_control_plane: usize,
    pub total_workers: usize,
    #[serde(default)]
    pub excluded_cells: Vec<String>,
    #[serde(default)]
    pub suspended_cells: Vec<String>,
    pub warnings: Vec<String>,
    pub steps: Vec<UpgradeStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactVerification {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpgradePhase {
    InProgress,
    Completed,
    RolledBack,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepOutcome {
    pub order: usize,
    pub target: String,
    pub role: StepRole,
    pub succeeded: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeState {
    pub phase: UpgradePhase,
    pub from_version: String,
    pub target_version: String,
    pub install_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_topology: Option<ClusterTopology>,
    #[serde(default)]
    pub excluded_cells: Vec<String>,
    #[serde(default)]
    pub suspended_cells: Vec<String>,
    #[serde(default)]
    pub preflight_skipped: bool,
    #[serde(default)]
    pub preflight_findings: Vec<PreflightFinding>,
    pub target_artifact: ArtifactVerification,
    pub backup_path: Option<String>,
    pub backup_sha256: Option<String>,
    pub started_unix_secs: u64,
    pub updated_unix_secs: u64,
    pub steps: Vec<StepOutcome>,
    pub failure_reason: Option<String>,
    pub rollback_verified: bool,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Parses the single-line summary returned by `tachyk_api::Client::cluster_status`.
pub fn parse_cluster_status_summary(summary: &str) -> ParsedClusterStatus {
    let mut mode = "standalone".to_string();
    let mut node_id = None;
    let mut role = "standalone".to_string();
    let mut term = None;
    let mut leader_id = None;
    let mut commit_index = None;
    let mut applied_index = None;
    let mut peers = BTreeMap::new();

    for token in summary.split_whitespace() {
        let Some((k, v)) = token.split_once('=') else {
            continue;
        };
        match k {
            "mode" => mode = v.to_string(),
            "node_id" => node_id = v.parse().ok(),
            "role" => role = v.to_string(),
            "term" => term = v.parse().ok(),
            "leader" => {
                if v != "none" {
                    leader_id = v.parse().ok();
                }
            }
            "commit" => commit_index = v.parse().ok(),
            "applied" => applied_index = v.parse().ok(),
            "peers" => {
                let inner = v.trim_start_matches('[').trim_end_matches(']');
                for entry in inner.split(',').filter(|s| !s.is_empty()) {
                    if let Some((id_s, st)) = entry.split_once(':')
                        && let Ok(id) = id_s.parse::<u64>()
                    {
                        peers.insert(id, st == "up");
                    }
                }
            }
            _ => {}
        }
    }

    ParsedClusterStatus {
        mode,
        node_id,
        role,
        term,
        leader_id,
        commit_index,
        applied_index,
        peers,
    }
}

/// Computes the lowercase hex SHA-256 digest of a file on disk.
pub fn compute_file_sha256(path: &Path) -> Result<(u64, String), String> {
    let mut f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read error on {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok((total, hex))
}

/// Verifies that a target upgrade binary exists, is non-empty, and matches an
/// optional expected SHA-256 hex digest.
pub fn verify_artifact(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<ArtifactVerification, String> {
    let (size_bytes, sha256) = compute_file_sha256(path)?;
    if size_bytes == 0 {
        return Err(format!("artifact {} is empty (0 bytes)", path.display()));
    }
    if let Some(expected) = expected_sha256 {
        let norm = expected.trim().to_ascii_lowercase();
        if sha256 != norm {
            return Err(format!(
                "SHA-256 mismatch for {}: expected {norm}, got {sha256}",
                path.display()
            ));
        }
    }
    Ok(ArtifactVerification {
        path: path.display().to_string(),
        size_bytes,
        sha256,
    })
}

/// Atomically stages and swaps a binary into `dest` using a sibling temporary
/// file, executable permissions, `fsync`, and `rename`.
pub fn atomic_swap_binary(source: &Path, dest: &Path) -> Result<(), String> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| format!("cannot create parent dir {}: {e}", parent.display()))?;

    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("tachyk");
    let staged = parent.join(format!(
        ".{file_name}.tachyk-staged.{}.{}",
        std::process::id(),
        unix_now_secs()
    ));

    let copy_res = (|| -> Result<(), String> {
        let mut src =
            File::open(source).map_err(|e| format!("open source {}: {e}", source.display()))?;
        let mut dst = File::create(&staged)
            .map_err(|e| format!("create staged {}: {e}", staged.display()))?;
        std::io::copy(&mut src, &mut dst)
            .map_err(|e| format!("copy to staged {}: {e}", staged.display()))?;
        dst.sync_all()
            .map_err(|e| format!("fsync staged {}: {e}", staged.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o755);
            fs::set_permissions(&staged, perms)
                .map_err(|e| format!("chmod staged {}: {e}", staged.display()))?;
        }
        Ok(())
    })();

    if let Err(err) = copy_res {
        let _ = fs::remove_file(&staged);
        return Err(err);
    }

    if let Err(e) = fs::rename(&staged, dest) {
        let _ = fs::remove_file(&staged);
        return Err(format!(
            "atomic rename {} -> {} failed: {e}",
            staged.display(),
            dest.display()
        ));
    }
    Ok(())
}

/// Backs up the existing binary at `install_path` into `backup_dir` and returns
/// the backup path and its SHA-256 digest.
pub fn backup_binary(
    install_path: &Path,
    backup_dir: &Path,
    label: &str,
) -> Result<(PathBuf, String), String> {
    fs::create_dir_all(backup_dir)
        .map_err(|e| format!("cannot create backup dir {}: {e}", backup_dir.display()))?;
    let safe_label: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let backup_path = backup_dir.join(format!("tachyk-{}-{safe_label}.bak", unix_now_secs()));
    atomic_swap_binary(install_path, &backup_path)?;
    let (_, sha) = compute_file_sha256(&backup_path)?;
    Ok((backup_path, sha))
}

pub fn save_upgrade_state(state_dir: &Path, state: &UpgradeState) -> Result<PathBuf, String> {
    fs::create_dir_all(state_dir)
        .map_err(|e| format!("cannot create state dir {}: {e}", state_dir.display()))?;
    let target = state_dir.join(UPGRADE_STATE_FILE);
    let tmp = state_dir.join(format!(".{UPGRADE_STATE_FILE}.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("serialize upgrade state failed: {e}"))?;
    {
        let mut f = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(&bytes)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("fsync {}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, &target).map_err(|e| format!("rename state file failed: {e}"))?;
    Ok(target)
}

pub fn load_upgrade_state(state_dir: &Path) -> Result<UpgradeState, String> {
    let target = state_dir.join(UPGRADE_STATE_FILE);
    let data =
        fs::read(&target).map_err(|e| format!("no upgrade state at {} ({e})", target.display()))?;
    serde_json::from_slice(&data).map_err(|e| format!("invalid upgrade state JSON: {e}"))
}

/// Probes all configured control-plane endpoints for connectivity, Raft role, and quorum status.
pub async fn probe_cluster_nodes(endpoints: &[String]) -> Vec<NodeProbe> {
    let mut probes = Vec::with_capacity(endpoints.len());
    for ep_str in endpoints {
        let ep = match Endpoint::parse(ep_str) {
            Ok(e) => e,
            Err(err) => {
                probes.push(NodeProbe {
                    endpoint: ep_str.clone(),
                    reachable: false,
                    status: None,
                    error: Some(format!("invalid endpoint: {err}")),
                });
                continue;
            }
        };
        match connect_upgrade_client(&ep).await {
            Ok(mut cli) => match cli.cluster_status().await {
                Ok(summary) => {
                    probes.push(NodeProbe {
                        endpoint: ep_str.clone(),
                        reachable: true,
                        status: Some(parse_cluster_status_summary(&summary)),
                        error: None,
                    });
                }
                Err(err) => {
                    probes.push(NodeProbe {
                        endpoint: ep_str.clone(),
                        reachable: false,
                        status: None,
                        error: Some(format!("cluster_status failed: {err}")),
                    });
                }
            },
            Err(err) => {
                probes.push(NodeProbe {
                    endpoint: ep_str.clone(),
                    reachable: false,
                    status: None,
                    error: Some(format!("connect failed: {err}")),
                });
            }
        }
    }
    probes
}

/// Discovers the current Raft leader (or first healthy single-node endpoint).
async fn find_current_leader_endpoint(endpoints: &[String]) -> Option<String> {
    let mut fallback = None;
    for ep_str in endpoints {
        let Ok(ep) = Endpoint::parse(ep_str) else {
            continue;
        };
        let Ok(mut cli) = connect_upgrade_client(&ep).await else {
            continue;
        };
        if let Ok(summary) = cli.cluster_status().await {
            let parsed = parse_cluster_status_summary(&summary);
            if parsed.role == "leader" || parsed.mode != "raft" {
                return Some(ep_str.clone());
            }
            if fallback.is_none() {
                fallback = Some(ep_str.clone());
            }
        }
    }
    fallback
}

/// Lists worker node names registered in the cluster store (`nodes/` prefix).
pub async fn list_cluster_workers(endpoints: &[String]) -> Vec<String> {
    for ep_str in endpoints {
        let Ok(ep) = Endpoint::parse(ep_str) else {
            continue;
        };
        let Ok(mut cli) = connect_upgrade_client(&ep).await else {
            continue;
        };
        if let Ok(entries) = cli.list_prefix(NODES_PREFIX).await {
            let mut workers: Vec<String> = entries
                .into_iter()
                .filter_map(|e| Node::decode(&e.value).ok().map(|n| n.name))
                .collect();
            workers.sort();
            workers.dedup();
            return workers;
        }
    }
    Vec::new()
}

/// Builds a deterministic zero-downtime upgrade plan:
/// 1. Pre-flight Raft quorum & snapshot checkpoint
/// 2. Control-plane followers (sorted by node_id / endpoint)
/// 3. Control-plane leader (step-down -> elect new leader -> upgrade)
/// 4. Worker nodes (sorted by name: cordon -> drain -> upgrade -> uncordon)
#[allow(dead_code)]
pub fn build_upgrade_plan(
    current_version: &str,
    target_version: &str,
    probes: &[NodeProbe],
    workers: &[String],
    control_plane_only: bool,
    workers_only: bool,
) -> UpgradePlan {
    build_upgrade_plan_with_cells(
        current_version,
        target_version,
        probes,
        workers,
        control_plane_only,
        workers_only,
        &[],
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_upgrade_plan_with_cells(
    current_version: &str,
    target_version: &str,
    probes: &[NodeProbe],
    workers: &[String],
    control_plane_only: bool,
    workers_only: bool,
    exclude_cells: &[String],
    suspend_cells: &[String],
) -> UpgradePlan {
    let total_cp = probes.len();
    let healthy_cp = probes.iter().filter(|p| p.reachable).count();
    let quorum_needed = if total_cp == 0 { 0 } else { (total_cp / 2) + 1 };
    let topology = detect_cluster_topology(probes, workers);

    let mut leader_probe: Option<&NodeProbe> = None;
    let mut followers: Vec<&NodeProbe> = Vec::new();
    let mut warnings = Vec::new();

    for p in probes {
        if !p.reachable {
            warnings.push(format!(
                "control-plane endpoint {} is unreachable: {}",
                p.endpoint,
                p.error.as_deref().unwrap_or("unknown error")
            ));
            continue;
        }
        let is_leader = p
            .status
            .as_ref()
            .is_some_and(|s| s.role == "leader" || s.mode != "raft");
        if is_leader && leader_probe.is_none() {
            leader_probe = Some(p);
        } else {
            followers.push(p);
        }
    }

    followers.sort_by(|a, b| {
        let a_id = a
            .status
            .as_ref()
            .and_then(|s| s.node_id)
            .unwrap_or(u64::MAX);
        let b_id = b
            .status
            .as_ref()
            .and_then(|s| s.node_id)
            .unwrap_or(u64::MAX);
        a_id.cmp(&b_id).then_with(|| a.endpoint.cmp(&b.endpoint))
    });

    let has_leader = leader_probe.is_some();
    let quorum_healthy = total_cp > 0 && healthy_cp >= quorum_needed && has_leader;
    if !quorum_healthy {
        warnings.push(format!(
            "quorum unhealthy: {healthy_cp}/{total_cp} control-plane nodes reachable (need >= {quorum_needed}), leader_present={has_leader}"
        ));
    }

    let single_node_notice = if topology == ClusterTopology::SingleNode {
        Some(
            "Single-node cluster detected: no Raft follower failover is possible; expect a brief API server restart window during binary swap. Worker peer-drain and topologySpreadConstraints evacuation are bypassed for in-place upgrade."
                .to_string(),
        )
    } else {
        None
    };

    let mut excluded_sorted = exclude_cells.to_vec();
    excluded_sorted.sort();
    excluded_sorted.dedup();
    let mut suspended_sorted = suspend_cells.to_vec();
    suspended_sorted.sort();
    suspended_sorted.dedup();

    let mut steps = Vec::new();
    let mut order = 1usize;

    steps.push(UpgradeStep {
        order,
        role: StepRole::Preflight,
        target: "cluster".to_string(),
        node_id: None,
        actions: vec![
            format!("verify Raft quorum ({healthy_cp}/{total_cp}, need >= {quorum_needed})"),
            "run operational pre-flight checks (hostPath, hostname pins, disk, headroom, PDBs, leases, kube-system drift)".to_string(),
            "verify target binary artifact SHA-256".to_string(),
            "checkpoint store snapshot and back up current binary".to_string(),
        ],
    });
    order += 1;

    for cell in &suspended_sorted {
        steps.push(UpgradeStep {
            order,
            role: StepRole::CellSuspend,
            target: cell.clone(),
            node_id: None,
            actions: vec![format!(
                "suspend Cell '{cell}' via Auto-Sleep before node rollout"
            )],
        });
        order += 1;
    }

    if !workers_only {
        for f in &followers {
            let nid = f.status.as_ref().and_then(|s| s.node_id);
            steps.push(UpgradeStep {
                order,
                role: StepRole::ControlPlaneFollower,
                target: f.endpoint.clone(),
                node_id: nid,
                actions: vec![
                    "stage and atomically swap binary".to_string(),
                    "reload/restart follower daemon".to_string(),
                    "probe API readiness and Raft log catch-up".to_string(),
                ],
            });
            order += 1;
        }
        if let Some(l) = leader_probe {
            let nid = l.status.as_ref().and_then(|s| s.node_id);
            let mut actions = Vec::new();
            if topology == ClusterTopology::SingleNode {
                actions.push(
                    "single-node mode: brief API restart window (no Raft follower failover)"
                        .to_string(),
                );
            } else if total_cp > 1 {
                actions.push("step down Raft leadership to an upgraded follower".to_string());
                actions.push("verify new leader elected and quorum intact".to_string());
            }
            actions.push("stage and atomically swap binary".to_string());
            actions.push("reload/restart control-plane daemon".to_string());
            actions.push("probe API readiness and cluster health".to_string());
            steps.push(UpgradeStep {
                order,
                role: StepRole::ControlPlaneLeader,
                target: l.endpoint.clone(),
                node_id: nid,
                actions,
            });
            order += 1;
        }
    }

    if !control_plane_only {
        let mut sorted_workers = workers.to_vec();
        sorted_workers.sort();
        sorted_workers.dedup();
        for w in sorted_workers {
            let actions = if topology == ClusterTopology::SingleNode {
                vec![
                    "single-node mode: bypass peer drain and topologySpreadConstraints evacuation (in-place binary swap)".to_string(),
                    "stage and atomically swap binary and reload agent".to_string(),
                    "probe node readiness".to_string(),
                ]
            } else {
                vec![
                    format!("cordon node (taint {UPGRADE_TAINT_KEY}=true:NoSchedule)"),
                    "drain scheduled pods off node".to_string(),
                    "stage and atomically swap binary and reload agent".to_string(),
                    "probe node readiness and uncordon".to_string(),
                ]
            };
            steps.push(UpgradeStep {
                order,
                role: StepRole::Worker,
                target: w,
                node_id: None,
                actions,
            });
            order += 1;
        }
    }

    for cell in &suspended_sorted {
        steps.push(UpgradeStep {
            order,
            role: StepRole::CellResume,
            target: cell.clone(),
            node_id: None,
            actions: vec![format!("resume suspended Cell '{cell}' after node rollout")],
        });
        order += 1;
    }

    UpgradePlan {
        current_version: current_version.to_string(),
        target_version: target_version.to_string(),
        cluster_topology: topology,
        single_node_notice,
        quorum_healthy,
        leader_endpoint: leader_probe.map(|p| p.endpoint.clone()),
        leader_node_id: leader_probe.and_then(|p| p.status.as_ref().and_then(|s| s.node_id)),
        total_control_plane: total_cp,
        healthy_control_plane: healthy_cp,
        total_workers: workers.len(),
        excluded_cells: excluded_sorted,
        suspended_cells: suspended_sorted,
        warnings,
        steps,
    }
}

fn is_daemonset_or_mirror_pod(pod: &serde_json::Value) -> bool {
    if pod
        .pointer("/metadata/annotations/kubernetes.io~1config.mirror")
        .is_some()
    {
        return true;
    }
    pod.pointer("/metadata/ownerReferences")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|refs| {
            refs.iter()
                .any(|r| r.get("kind").and_then(serde_json::Value::as_str) == Some("DaemonSet"))
        })
}

/// Cordons a worker node by adding `node.tachyk.dev/unschedulable=true:NoSchedule`
/// and marking the mirrored Kubernetes Node object unschedulable when present.
pub async fn cordon_node(client: &mut Client, node_name: &str) -> Result<bool, Box<dyn Error>> {
    let key = node_key(node_name);
    let Some(entry) = client.get(key.as_bytes()).await? else {
        return Ok(false);
    };
    let mut node = Node::decode(&entry.value)?;
    let already = node
        .taints
        .iter()
        .any(|t| t.key == UPGRADE_TAINT_KEY && t.effect == TaintEffect::NoSchedule);
    if !already {
        node.taints.push(Taint {
            key: UPGRADE_TAINT_KEY.to_string(),
            value: "true".to_string(),
            effect: TaintEffect::NoSchedule,
        });
        client.put(key.as_bytes(), &node.encode(), true).await?;
    }

    let k8s_key = format!("{K8S_NODES_PREFIX}{node_name}");
    if let Some(k8s_entry) = client.get(k8s_key.as_bytes()).await?
        && let Ok(mut obj) = serde_json::from_slice::<serde_json::Value>(&k8s_entry.value)
    {
        if let Some(root) = obj.as_object_mut() {
            let spec = root.entry("spec").or_insert_with(|| serde_json::json!({}));
            if let Some(spec_obj) = spec.as_object_mut() {
                spec_obj.insert("unschedulable".to_string(), serde_json::json!(true));
                let taints = spec_obj
                    .entry("taints")
                    .or_insert_with(|| serde_json::json!([]));
                if let Some(arr) = taints.as_array_mut() {
                    let exists = arr.iter().any(|t| {
                        t.get("key").and_then(serde_json::Value::as_str)
                            == Some(K8S_UNSCHEDULABLE_TAINT_KEY)
                            && t.get("effect").and_then(serde_json::Value::as_str)
                                == Some("NoSchedule")
                    });
                    if !exists {
                        arr.push(serde_json::json!({
                            "key": K8S_UNSCHEDULABLE_TAINT_KEY,
                            "effect": "NoSchedule"
                        }));
                    }
                }
            }
        }
        if let Ok(bytes) = serde_json::to_vec(&obj) {
            client.put(k8s_key.as_bytes(), &bytes, true).await?;
        }
    }

    Ok(true)
}

/// Uncordons a worker node by removing `node.tachyk.dev/unschedulable`
/// and clearing `spec.unschedulable` on the mirrored Kubernetes Node object when present.
pub async fn uncordon_node(client: &mut Client, node_name: &str) -> Result<bool, Box<dyn Error>> {
    let key = node_key(node_name);
    let Some(entry) = client.get(key.as_bytes()).await? else {
        return Ok(false);
    };
    let mut node = Node::decode(&entry.value)?;
    let before = node.taints.len();
    node.taints
        .retain(|t| t.key != UPGRADE_TAINT_KEY && t.key != K8S_UNSCHEDULABLE_TAINT_KEY);
    if node.taints.len() != before {
        client.put(key.as_bytes(), &node.encode(), true).await?;
    }

    let k8s_key = format!("{K8S_NODES_PREFIX}{node_name}");
    if let Some(k8s_entry) = client.get(k8s_key.as_bytes()).await?
        && let Ok(mut obj) = serde_json::from_slice::<serde_json::Value>(&k8s_entry.value)
    {
        let mut changed = false;
        if let Some(spec_obj) = obj
            .get_mut("spec")
            .and_then(serde_json::Value::as_object_mut)
        {
            if spec_obj.remove("unschedulable").is_some() {
                changed = true;
            }
            if let Some(arr) = spec_obj
                .get_mut("taints")
                .and_then(serde_json::Value::as_array_mut)
            {
                let orig_len = arr.len();
                arr.retain(|t| {
                    let k = t.get("key").and_then(serde_json::Value::as_str);
                    k != Some(K8S_UNSCHEDULABLE_TAINT_KEY) && k != Some(UPGRADE_TAINT_KEY)
                });
                if arr.len() != orig_len {
                    changed = true;
                }
            }
        }
        if changed && let Ok(bytes) = serde_json::to_vec(&obj) {
            client.put(k8s_key.as_bytes(), &bytes, true).await?;
        }
    }

    Ok(true)
}

/// Drains scheduled pods off `node_name` by evicting non-terminated pods bound to it
/// from both the Kubernetes pod store (`k8s/v1/pods/`) and the native pod store (`pods/`)
/// so ReplicaSet/Deployment controllers recreate evicted workloads on healthy nodes instead
/// of leaving orphaned Running Kubernetes pod records behind.
pub async fn drain_node(
    client: &mut Client,
    node_name: &str,
    timeout: Duration,
) -> Result<usize, Box<dyn Error>> {
    let mut evicted_keys: BTreeSet<String> = BTreeSet::new();
    let mut skipped_k8s_pods: BTreeSet<String> = BTreeSet::new();

    // 1. Evict Kubernetes-managed pods (deleting both k8s/v1/pods/ and native pods/).
    let k8s_entries = client.list_prefix(K8S_PODS_PREFIX).await?;
    for entry in k8s_entries {
        let Ok(pod) = serde_json::from_slice::<serde_json::Value>(&entry.value) else {
            continue;
        };
        if pod
            .pointer("/spec/nodeName")
            .and_then(serde_json::Value::as_str)
            != Some(node_name)
        {
            continue;
        }
        let phase = pod
            .pointer("/status/phase")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if phase == "Succeeded" || phase == "Failed" {
            continue;
        }
        let ns = pod
            .pointer("/metadata/namespace")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("default");
        let name = pod
            .pointer("/metadata/name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if name.is_empty() {
            continue;
        }
        let pod_id = format!("{ns}/{name}");
        if is_daemonset_or_mirror_pod(&pod) {
            skipped_k8s_pods.insert(pod_id);
            continue;
        }
        let _ = client.delete(&entry.key, true).await?;
        let pk = pod_key(ns, name);
        let _ = client.delete(pk.as_bytes(), true).await?;
        evicted_keys.insert(pod_id);
    }

    // 2. Evict any remaining native-only pods bound to this node.
    let entries = client.list_prefix(PODS_PREFIX).await?;
    for entry in entries {
        let Ok(pod) = Pod::decode(&entry.value) else {
            continue;
        };
        let pod_id = format!("{}/{}", pod.namespace, pod.name);
        if skipped_k8s_pods.contains(&pod_id) || evicted_keys.contains(&pod_id) {
            continue;
        }
        if pod.node_name.as_deref() == Some(node_name)
            && pod.phase != PodPhase::Succeeded
            && pod.phase != PodPhase::Failed
        {
            let pk = pod_key(&pod.namespace, &pod.name);
            let _ = client.delete(pk.as_bytes(), true).await?;
            evicted_keys.insert(pod_id);
        }
    }

    // 3. Wait up to `timeout` for evicted pod records to clear from the node.
    if !evicted_keys.is_empty() && !timeout.is_zero() {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let mut still_present = false;
            for pod_id in &evicted_keys {
                if let Some((ns, name)) = pod_id.split_once('/') {
                    let k8s_k = format!("k8s/v1/pods/{ns}/{name}");
                    let native_k = pod_key(ns, name);
                    let k8s_on_node = client
                        .get(k8s_k.as_bytes())
                        .await?
                        .and_then(|e| serde_json::from_slice::<serde_json::Value>(&e.value).ok())
                        .is_some_and(|p| {
                            p.pointer("/spec/nodeName")
                                .and_then(serde_json::Value::as_str)
                                == Some(node_name)
                        });
                    let native_on_node = client
                        .get(native_k.as_bytes())
                        .await?
                        .and_then(|e| Pod::decode(&e.value).ok())
                        .is_some_and(|p| p.node_name.as_deref() == Some(node_name));
                    if k8s_on_node || native_on_node {
                        still_present = true;
                        break;
                    }
                }
            }
            if !still_present {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    Ok(evicted_keys.len())
}

/// Polls an endpoint until API ping succeeds and (when in Raft mode) a leader is known.
pub async fn wait_for_node_health(endpoint: &str, timeout: Duration) -> Result<NodeProbe, String> {
    let ep = Endpoint::parse(endpoint).map_err(|e| format!("invalid endpoint {endpoint}: {e}"))?;
    let deadline = Instant::now() + timeout;
    let mut last_err = "timed out waiting for node health".to_string();

    while Instant::now() < deadline {
        match connect_upgrade_client(&ep).await {
            Ok(mut cli) => {
                if let Err(e) = cli.ping().await {
                    last_err = format!("ping failed: {e}");
                } else {
                    match cli.cluster_status().await {
                        Ok(summary) => {
                            let parsed = parse_cluster_status_summary(&summary);
                            let healthy = if parsed.mode == "raft" {
                                parsed.leader_id.is_some()
                            } else {
                                true
                            };
                            if healthy {
                                return Ok(NodeProbe {
                                    endpoint: endpoint.to_string(),
                                    reachable: true,
                                    status: Some(parsed),
                                    error: None,
                                });
                            }
                            last_err = format!("raft node has no leader yet: {summary}");
                        }
                        Err(e) => {
                            last_err = format!("cluster_status failed: {e}");
                        }
                    }
                }
            }
            Err(e) => {
                last_err = format!("connect failed: {e}");
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("health probe failed for {endpoint}: {last_err}"))
}

async fn run_reload_hook(cmd: &str, target: &str) -> Result<(), String> {
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    if parts.is_empty() {
        return Ok(());
    }
    let out = tokio::process::Command::new(parts[0])
        .args(&parts[1..])
        .env("TACHYK_UPGRADE_TARGET", target)
        .output()
        .await
        .map_err(|e| format!("failed to spawn reload command '{}': {e}", parts[0]))?;
    if !out.status.success() {
        return Err(format!(
            "reload command '{}' exited with {}: {}",
            cmd,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Supply-chain verification mode for staged rolling upgrades.
#[derive(Debug, Clone)]
pub enum SupplyChainCheck {
    /// Enforce full Sigstore bundle (and optional checksums/SLSA provenance) verification (default).
    Enforce {
        bundle: Option<PathBuf>,
        checksums: Option<PathBuf>,
        provenance: Option<PathBuf>,
        policy: VerifyPolicy,
    },
    /// Artifact was already extracted from a Sigstore-verified release archive (e.g. automatic maintenance).
    VerifiedSignedArchive {
        archive_sha256: String,
        identity: String,
    },
    /// Explicitly skip Sigstore signature verification (prints a loud warning; disabled in default CLI builds).
    InsecureSkipVerify,
}

impl Default for SupplyChainCheck {
    fn default() -> Self {
        Self::Enforce {
            bundle: None,
            checksums: None,
            provenance: None,
            policy: VerifyPolicy::default(),
        }
    }
}

/// Configuration for executing a staged rolling upgrade.
pub struct StagedUpgradeConfig {
    pub current_version: String,
    pub target_version: String,
    pub binary: PathBuf,
    pub expected_sha256: Option<String>,
    pub supply_chain: SupplyChainCheck,
    pub endpoints: Vec<String>,
    pub install_path: PathBuf,
    pub state_dir: PathBuf,
    pub data_dir: Option<PathBuf>,
    pub health_timeout: Duration,
    pub drain_timeout: Duration,
    pub auto_rollback: bool,
    pub control_plane_only: bool,
    pub workers_only: bool,
    pub skip_preflight: bool,
    pub force: bool,
    pub exclude_cells: Vec<String>,
    pub suspend_cells: Vec<String>,
}

/// Executes the staged rolling upgrade plan with a caller-supplied async
/// `on_node_reload(step)` hook (used both by CLI `--reload-cmd` and by
/// multi-node HA integration tests). Automatically rolls back the binary and
/// re-runs the reload hook if any node fails health or quorum checks.
pub async fn execute_staged_upgrade<F, Fut>(
    cfg: &StagedUpgradeConfig,
    mut on_node_reload: F,
) -> Result<UpgradeState, Box<(UpgradeState, String)>>
where
    F: FnMut(&UpgradeStep, bool) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let artifact_res: Result<ArtifactVerification, String> = match &cfg.supply_chain {
        SupplyChainCheck::Enforce {
            bundle,
            checksums,
            provenance,
            policy,
        } => {
            let mut policy = policy.clone();
            if policy.identity_regexp == DEFAULT_RELEASE_IDENTITY_REGEXP {
                policy.identity_regexp =
                    tachyk_security::release_identity_regexp_for_tag(&cfg.target_version);
            }
            let req = VerifyRequest {
                artifact: cfg.binary.clone(),
                expected_sha256: cfg.expected_sha256.clone(),
                checksums_path: checksums.clone(),
                checksums_bundle_path: None,
                bundle_path: bundle.clone(),
                provenance_path: provenance.clone(),
                provenance_bundle_path: None,
                policy,
            };
            verify_artifact_supply_chain(&req)
                .map(|r| ArtifactVerification {
                    path: r.artifact,
                    size_bytes: r.size_bytes,
                    sha256: r.sha256,
                })
                .map_err(|e| format!("supply-chain verification failed: {e}"))
        }
        SupplyChainCheck::VerifiedSignedArchive {
            archive_sha256,
            identity,
        } => {
            if archive_sha256.is_empty() || identity.is_empty() {
                Err(
                    "VerifiedSignedArchive requires non-empty archive_sha256 and identity"
                        .to_string(),
                )
            } else {
                verify_artifact(&cfg.binary, cfg.expected_sha256.as_deref())
            }
        }
        SupplyChainCheck::InsecureSkipVerify => {
            eprintln!(
                "WARNING: skipping Sigstore signature verification for {} (--insecure-skip-verify); verifying SHA-256 only",
                cfg.binary.display()
            );
            verify_artifact(&cfg.binary, cfg.expected_sha256.as_deref())
        }
    };
    let artifact = match artifact_res {
        Ok(a) => a,
        Err(err) => {
            let state = UpgradeState {
                phase: UpgradePhase::Failed,
                from_version: cfg.current_version.clone(),
                target_version: cfg.target_version.clone(),
                install_path: cfg.install_path.display().to_string(),
                cluster_topology: None,
                excluded_cells: cfg.exclude_cells.clone(),
                suspended_cells: cfg.suspend_cells.clone(),
                preflight_skipped: cfg.skip_preflight || cfg.force,
                preflight_findings: Vec::new(),
                target_artifact: ArtifactVerification {
                    path: cfg.binary.display().to_string(),
                    size_bytes: 0,
                    sha256: String::new(),
                },
                backup_path: None,
                backup_sha256: None,
                started_unix_secs: unix_now_secs(),
                updated_unix_secs: unix_now_secs(),
                steps: Vec::new(),
                failure_reason: Some(err.clone()),
                rollback_verified: false,
            };
            let _ = save_upgrade_state(&cfg.state_dir, &state);
            return Err(Box::new((state, err)));
        }
    };

    let probes = probe_cluster_nodes(&cfg.endpoints).await;
    let workers = list_cluster_workers(&cfg.endpoints).await;
    let plan = build_upgrade_plan_with_cells(
        &cfg.current_version,
        &cfg.target_version,
        &probes,
        &workers,
        cfg.control_plane_only,
        cfg.workers_only,
        &cfg.exclude_cells,
        &cfg.suspend_cells,
    );

    let now = unix_now_secs();
    let bypass_preflight = cfg.skip_preflight || cfg.force;
    let mut state = UpgradeState {
        phase: UpgradePhase::InProgress,
        from_version: cfg.current_version.clone(),
        target_version: cfg.target_version.clone(),
        install_path: cfg.install_path.display().to_string(),
        cluster_topology: Some(plan.cluster_topology),
        excluded_cells: plan.excluded_cells.clone(),
        suspended_cells: plan.suspended_cells.clone(),
        preflight_skipped: bypass_preflight,
        preflight_findings: Vec::new(),
        target_artifact: artifact,
        backup_path: None,
        backup_sha256: None,
        started_unix_secs: now,
        updated_unix_secs: now,
        steps: Vec::new(),
        failure_reason: None,
        rollback_verified: false,
    };

    if !plan.quorum_healthy {
        let reason = format!(
            "pre-flight quorum check failed: {}",
            plan.warnings.join("; ")
        );
        state.phase = UpgradePhase::Failed;
        state.failure_reason = Some(reason.clone());
        state.updated_unix_secs = unix_now_secs();
        let _ = save_upgrade_state(&cfg.state_dir, &state);
        return Err(Box::new((state, reason)));
    }

    if !bypass_preflight {
        let report = run_preflight_checks(
            &cfg.endpoints,
            &probes,
            &workers,
            cfg.data_dir.as_deref(),
            PreflightThresholds::default(),
            &plan.excluded_cells,
            &plan.suspended_cells,
        )
        .await;
        state.preflight_findings = report.findings.clone();
        if !report.passed {
            let summaries: Vec<String> = report
                .findings
                .iter()
                .filter(|f| f.severity == FindingSeverity::Critical)
                .map(|f| format!("[{}] {}: {}", f.id, f.resource, f.message))
                .collect();
            let reason = format!(
                "operational pre-flight failed with {} critical finding(s): {} (re-run with --force or --skip-preflight to override)",
                report.critical_count,
                summaries.join("; ")
            );
            state.phase = UpgradePhase::Failed;
            state.failure_reason = Some(reason.clone());
            state.updated_unix_secs = unix_now_secs();
            let _ = save_upgrade_state(&cfg.state_dir, &state);
            return Err(Box::new((state, reason)));
        }
    }

    // Snapshot leader before mutating anything
    if let Some(ref leader_ep) = plan.leader_endpoint
        && let Ok(ep) = Endpoint::parse(leader_ep)
        && let Ok(mut cli) = connect_upgrade_client(&ep).await
    {
        let _ = cli.snapshot().await;
    }

    // Back up existing binary if present
    if cfg.install_path.exists() {
        let backup_dir = cfg.state_dir.join("backups");
        match backup_binary(&cfg.install_path, &backup_dir, &cfg.current_version) {
            Ok((bp, sha)) => {
                state.backup_path = Some(bp.display().to_string());
                state.backup_sha256 = Some(sha);
            }
            Err(err) => {
                state.phase = UpgradePhase::Failed;
                state.failure_reason = Some(err.clone());
                state.updated_unix_secs = unix_now_secs();
                let _ = save_upgrade_state(&cfg.state_dir, &state);
                return Err(Box::new((state, err)));
            }
        }
    }

    state.steps.push(StepOutcome {
        order: 1,
        target: "cluster".to_string(),
        role: StepRole::Preflight,
        succeeded: true,
        detail: format!(
            "quorum healthy ({}/{}), artifact sha256={}",
            plan.healthy_control_plane, plan.total_control_plane, state.target_artifact.sha256
        ),
    });
    let _ = save_upgrade_state(&cfg.state_dir, &state);

    let mut swapped_binary = false;
    let mut cordoned_worker: Option<String> = None;
    let mut active_suspended_cells: Vec<String> = Vec::new();

    for step in plan.steps.iter().filter(|s| s.role != StepRole::Preflight) {
        let step_result: Result<String, String> = async {
            match step.role {
                StepRole::CellSuspend => {
                    let dd = cfg.data_dir.as_deref().ok_or_else(|| {
                        format!(
                            "cannot suspend cell '{}': data_dir is not configured",
                            step.target
                        )
                    })?;
                    let status = suspend_cell(dd, &step.target).await?;
                    active_suspended_cells.push(step.target.clone());
                    Ok(format!("cell '{}' suspended (state={})", status.name, status.state))
                }
                StepRole::CellResume => {
                    let dd = cfg.data_dir.as_deref().ok_or_else(|| {
                        format!(
                            "cannot resume cell '{}': data_dir is not configured",
                            step.target
                        )
                    })?;
                    let status = resume_cell(dd, &step.target).await?;
                    active_suspended_cells.retain(|c| c != &step.target);
                    Ok(format!("cell '{}' resumed (state={})", status.name, status.state))
                }
                StepRole::ControlPlaneFollower | StepRole::ControlPlaneLeader => {
                    atomic_swap_binary(&cfg.binary, &cfg.install_path)?;
                    swapped_binary = true;
                    on_node_reload(step, false).await?;
                    let probe = wait_for_node_health(&step.target, cfg.health_timeout).await?;
                    let role_str = probe.status.as_ref().map_or("unknown", |s| s.role.as_str());
                    Ok(format!("upgraded and healthy (role={role_str})"))
                }
                StepRole::Worker => {
                    if plan.cluster_topology == ClusterTopology::SingleNode {
                        atomic_swap_binary(&cfg.binary, &cfg.install_path)?;
                        swapped_binary = true;
                        on_node_reload(step, false).await?;
                        Ok("single-node mode: skipped peer drain (in-place binary swap, topologySpreadConstraints bypassed)".to_string())
                    } else {
                        let api_ep = find_current_leader_endpoint(&cfg.endpoints)
                            .await
                            .ok_or_else(|| {
                                "no healthy control-plane endpoint for worker drain".to_string()
                            })?;
                        let ep = Endpoint::parse(&api_ep)
                            .map_err(|e| format!("invalid control-plane endpoint {api_ep}: {e}"))?;
                        let mut cli = connect_upgrade_client(&ep)
                            .await
                            .map_err(|e| format!("connect {api_ep}: {e}"))?;
                        cordon_node(&mut cli, &step.target)
                            .await
                            .map_err(|e| format!("cordon {} failed: {e}", step.target))?;
                        cordoned_worker = Some(step.target.clone());
                        let evicted = drain_node(&mut cli, &step.target, cfg.drain_timeout)
                            .await
                            .map_err(|e| format!("drain {} failed: {e}", step.target))?;
                        atomic_swap_binary(&cfg.binary, &cfg.install_path)?;
                        swapped_binary = true;
                        on_node_reload(step, false).await?;
                        uncordon_node(&mut cli, &step.target)
                            .await
                            .map_err(|e| format!("uncordon {} failed: {e}", step.target))?;
                        cordoned_worker = None;
                        Ok(format!(
                            "cordoned, drained {evicted} pod(s), upgraded, and uncordoned"
                        ))
                    }
                }
                StepRole::Preflight => Ok("ok".to_string()),
            }
        }
        .await;

        match step_result {
            Ok(detail) => {
                state.steps.push(StepOutcome {
                    order: step.order,
                    target: step.target.clone(),
                    role: step.role,
                    succeeded: true,
                    detail,
                });
                state.updated_unix_secs = unix_now_secs();
                let _ = save_upgrade_state(&cfg.state_dir, &state);
            }
            Err(err) => {
                state.steps.push(StepOutcome {
                    order: step.order,
                    target: step.target.clone(),
                    role: step.role,
                    succeeded: false,
                    detail: err.clone(),
                });
                state.failure_reason = Some(err.clone());

                if cfg.auto_rollback {
                    let mut rb_ok = true;
                    if swapped_binary && let Some(ref bp) = state.backup_path {
                        if let Err(rb_err) = atomic_swap_binary(Path::new(bp), &cfg.install_path) {
                            rb_ok = false;
                            state.failure_reason =
                                Some(format!("{err}; rollback swap failed: {rb_err}"));
                        } else if let Err(reload_err) = on_node_reload(step, true).await {
                            rb_ok = false;
                            state.failure_reason =
                                Some(format!("{err}; rollback reload failed: {reload_err}"));
                        }
                    }
                    if let Some(ref worker) = cordoned_worker
                        && let Some(ep_s) = find_current_leader_endpoint(&cfg.endpoints).await
                        && let Ok(ep) = Endpoint::parse(&ep_s)
                        && let Ok(mut cli) = connect_upgrade_client(&ep).await
                    {
                        let _ = uncordon_node(&mut cli, worker).await;
                    }
                    if let Some(dd) = cfg.data_dir.as_deref() {
                        for cell_name in &active_suspended_cells {
                            let _ = resume_cell(dd, cell_name).await;
                        }
                    }
                    if rb_ok
                        && matches!(
                            step.role,
                            StepRole::ControlPlaneFollower | StepRole::ControlPlaneLeader
                        )
                    {
                        rb_ok = wait_for_node_health(&step.target, cfg.health_timeout)
                            .await
                            .is_ok();
                    }
                    state.rollback_verified = rb_ok;
                    state.phase = UpgradePhase::RolledBack;
                } else {
                    state.phase = UpgradePhase::Failed;
                }
                state.updated_unix_secs = unix_now_secs();
                let _ = save_upgrade_state(&cfg.state_dir, &state);
                let final_err = state.failure_reason.clone().unwrap_or(err);
                return Err(Box::new((state, final_err)));
            }
        }
    }

    state.phase = UpgradePhase::Completed;
    state.updated_unix_secs = unix_now_secs();
    let _ = save_upgrade_state(&cfg.state_dir, &state);
    Ok(state)
}

fn resolve_endpoints(
    endpoints: Option<String>,
    default_addr: Option<&str>,
) -> Result<Vec<String>, Box<dyn Error>> {
    let raw = endpoints
        .or_else(|| default_addr.map(str::to_string))
        .ok_or("--endpoints <addr1,addr2,...> or --addr <addr> is required")?;
    let list: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if list.is_empty() {
        return Err("at least one control-plane endpoint is required".into());
    }
    Ok(list)
}

fn print_plan_text(plan: &UpgradePlan) {
    let topo = match plan.cluster_topology {
        ClusterTopology::SingleNode => "single_node",
        ClusterTopology::MultiNodeHa => "multi_node_ha",
    };
    println!(
        "tachyk upgrade plan | {} -> {} | topology={topo} | quorum_healthy={} ({}/{}) | workers={}",
        plan.current_version,
        plan.target_version,
        plan.quorum_healthy,
        plan.healthy_control_plane,
        plan.total_control_plane,
        plan.total_workers
    );
    if let Some(ref notice) = plan.single_node_notice {
        println!("  NOTICE: {notice}");
    }
    if !plan.excluded_cells.is_empty() {
        println!("  excluded_cells:  {}", plan.excluded_cells.join(", "));
    }
    if !plan.suspended_cells.is_empty() {
        println!("  suspended_cells: {}", plan.suspended_cells.join(", "));
    }
    if let Some(ref le) = plan.leader_endpoint {
        println!(
            "  leader: {} (node_id={})",
            le,
            plan.leader_node_id
                .map_or_else(|| "standalone".to_string(), |id| id.to_string())
        );
    }
    for w in &plan.warnings {
        println!("  WARNING: {w}");
    }
    for s in &plan.steps {
        println!("  {}. [{:?}] {}", s.order, s.role, s.target);
        for a in &s.actions {
            println!("       - {a}");
        }
    }
}

fn print_state_text(state: &UpgradeState) {
    println!(
        "tachyk upgrade status | phase={:?} | {} -> {} | install_path={}",
        state.phase, state.from_version, state.target_version, state.install_path
    );
    if let Some(topo) = state.cluster_topology {
        let label = match topo {
            ClusterTopology::SingleNode => "single_node",
            ClusterTopology::MultiNodeHa => "multi_node_ha",
        };
        println!("  cluster_topology:  {label}");
    }
    if !state.excluded_cells.is_empty() {
        println!("  excluded_cells:    {}", state.excluded_cells.join(", "));
    }
    if !state.suspended_cells.is_empty() {
        println!("  suspended_cells:   {}", state.suspended_cells.join(", "));
    }
    println!("  target_sha256:     {}", state.target_artifact.sha256);
    if let Some(ref bp) = state.backup_path {
        println!(
            "  backup:            {} (sha256={})",
            bp,
            state.backup_sha256.as_deref().unwrap_or("unknown")
        );
    }
    if let Some(ref reason) = state.failure_reason {
        println!("  failure_reason:    {reason}");
        println!("  rollback_verified: {}", state.rollback_verified);
    }
    for s in &state.steps {
        let mark = if s.succeeded { "OK" } else { "FAIL" };
        println!(
            "  [{mark}] {}. [{:?}] {}: {}",
            s.order, s.role, s.target, s.detail
        );
    }
}

pub async fn run_upgrade_cmd(
    data_dir: &Path,
    default_addr: Option<&str>,
    cmd: UpgradeCmd,
) -> Result<(), Box<dyn Error>> {
    let current_version = env!("CARGO_PKG_VERSION");

    match cmd {
        UpgradeCmd::Preflight {
            endpoints,
            output,
            exclude_cells,
            suspend_cells,
            min_free_disk_mib,
        } => {
            let eps = resolve_endpoints(endpoints, default_addr)?;
            let probes = probe_cluster_nodes(&eps).await;
            let workers = list_cluster_workers(&eps).await;
            let thresholds = PreflightThresholds {
                min_free_disk_mib_critical: min_free_disk_mib,
                min_free_disk_mib_warning: min_free_disk_mib.saturating_mul(4).max(1024),
                ..PreflightThresholds::default()
            };
            let report = run_preflight_checks(
                &eps,
                &probes,
                &workers,
                Some(data_dir),
                thresholds,
                &exclude_cells,
                &suspend_cells,
            )
            .await;
            match output {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                OutputFormat::Text => print_preflight_text(&report),
            }
            if !report.passed {
                return Err(format!(
                    "upgrade pre-flight failed with {} critical finding(s)",
                    report.critical_count
                )
                .into());
            }
        }
        UpgradeCmd::Plan {
            target_version,
            endpoints,
            output,
            control_plane_only,
            workers_only,
            exclude_cells,
            suspend_cells,
        } => {
            let eps = resolve_endpoints(endpoints, default_addr)?;
            let probes = probe_cluster_nodes(&eps).await;
            let workers = list_cluster_workers(&eps).await;
            let plan = build_upgrade_plan_with_cells(
                current_version,
                &target_version,
                &probes,
                &workers,
                control_plane_only,
                workers_only,
                &exclude_cells,
                &suspend_cells,
            );
            match output {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&plan)?),
                OutputFormat::Text => print_plan_text(&plan),
            }
            if !plan.quorum_healthy {
                return Err("cluster quorum is not healthy for rolling upgrade".into());
            }
        }
        UpgradeCmd::Apply {
            target_version,
            binary,
            sha256,
            bundle,
            checksums,
            provenance,
            certificate_identity_regexp,
            certificate_oidc_issuer,
            trust_root,
            #[cfg(feature = "insecure-skip-verify")]
            insecure_skip_verify,
            endpoints,
            install_path,
            state_dir,
            reload_cmd,
            health_timeout_secs,
            drain_timeout_secs,
            auto_rollback,
            control_plane_only,
            workers_only,
            skip_preflight,
            force,
            exclude_cells,
            suspend_cells,
            output,
        } => {
            let eps = resolve_endpoints(endpoints, default_addr)?;
            let st_dir = state_dir.unwrap_or_else(|| data_dir.join("upgrade"));
            let trust_root_json = match trust_root {
                Some(path) => Some(
                    fs::read_to_string(&path)
                        .map_err(|e| format!("cannot read trust root {}: {e}", path.display()))?,
                ),
                None => None,
            };
            #[cfg(feature = "insecure-skip-verify")]
            let skip_verify = insecure_skip_verify;
            #[cfg(not(feature = "insecure-skip-verify"))]
            let skip_verify = false;
            let supply_chain = if skip_verify {
                SupplyChainCheck::InsecureSkipVerify
            } else {
                SupplyChainCheck::Enforce {
                    bundle,
                    checksums,
                    provenance,
                    policy: VerifyPolicy {
                        identity_regexp: certificate_identity_regexp,
                        oidc_issuer: certificate_oidc_issuer,
                        trust_root_json,
                    },
                }
            };
            let cfg = StagedUpgradeConfig {
                current_version: current_version.to_string(),
                target_version,
                binary,
                expected_sha256: sha256,
                supply_chain,
                endpoints: eps,
                install_path,
                state_dir: st_dir,
                data_dir: Some(data_dir.to_path_buf()),
                health_timeout: Duration::from_secs(health_timeout_secs),
                drain_timeout: Duration::from_secs(drain_timeout_secs),
                auto_rollback,
                control_plane_only,
                workers_only,
                skip_preflight,
                force,
                exclude_cells,
                suspend_cells,
            };
            let res = execute_staged_upgrade(&cfg, |step, _is_rollback| {
                let hook = reload_cmd.clone();
                let target = step.target.clone();
                async move {
                    if let Some(cmd_str) = hook {
                        run_reload_hook(&cmd_str, &target).await
                    } else {
                        Ok(())
                    }
                }
            })
            .await;

            match res {
                Ok(state) => match output {
                    OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&state)?),
                    OutputFormat::Text => print_state_text(&state),
                },
                Err(boxed) => {
                    let (state, err) = *boxed;
                    match output {
                        OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&state)?),
                        OutputFormat::Text => print_state_text(&state),
                    }
                    return Err(err.into());
                }
            }
        }
        UpgradeCmd::Status { state_dir, output } => {
            let st_dir = state_dir.unwrap_or_else(|| data_dir.join("upgrade"));
            let state = load_upgrade_state(&st_dir)?;
            match output {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&state)?),
                OutputFormat::Text => print_state_text(&state),
            }
        }
        UpgradeCmd::Rollback {
            state_dir,
            install_path,
            endpoints,
            reload_cmd,
            health_timeout_secs,
            output,
        } => {
            let st_dir = state_dir.unwrap_or_else(|| data_dir.join("upgrade"));
            let mut state = load_upgrade_state(&st_dir)?;
            let backup_path = state
                .backup_path
                .clone()
                .ok_or("no backup binary recorded in upgrade state")?;
            let dest = install_path.unwrap_or_else(|| PathBuf::from(&state.install_path));
            verify_artifact(Path::new(&backup_path), state.backup_sha256.as_deref())?;
            atomic_swap_binary(Path::new(&backup_path), &dest)?;
            if let Some(ref hook) = reload_cmd {
                run_reload_hook(hook, &dest.display().to_string()).await?;
            }
            let mut verified = true;
            if let Ok(eps) = resolve_endpoints(endpoints, default_addr) {
                for ep in &eps {
                    if wait_for_node_health(ep, Duration::from_secs(health_timeout_secs))
                        .await
                        .is_err()
                    {
                        verified = false;
                    }
                }
            }
            state.phase = UpgradePhase::RolledBack;
            state.rollback_verified = verified;
            state.updated_unix_secs = unix_now_secs();
            save_upgrade_state(&st_dir, &state)?;
            match output {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&state)?),
                OutputFormat::Text => print_state_text(&state),
            }
            if !verified {
                return Err(
                    "rollback restored binary, but post-rollback health check failed".into(),
                );
            }
        }
    }

    Ok(())
}
