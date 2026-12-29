//! `tachyk doctor --baseline` and `tachyk doctor --compare`: before/after cluster
//! health snapshots, a pre-existing failure allowlist, and a Pod Continuity Report.

use crate::doctor_cli::{self, CheckStatus, DoctorOptions};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Schema version of the baseline snapshot format.
pub const BASELINE_SCHEMA_VERSION: u32 = 1;
/// Value of the `kind` field in every baseline snapshot.
pub const BASELINE_KIND: &str = "tachyk.doctor.baseline";

/// Options for baseline capture and comparison.
#[derive(Debug, Clone, Default)]
pub struct BaselineOptions {
    pub baseline: Option<PathBuf>,
    pub compare: Option<PathBuf>,
    pub allowlist: Option<PathBuf>,
    pub output: Option<String>,
}

/// One health problem with a stable, machine-matchable identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub section: String,
    pub severity: String,
    pub message: String,
    /// True when the finding records that a cluster query or probe itself failed.
    /// Such findings can never be excused by the allowlist or the baseline.
    #[serde(default)]
    pub query_failure: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSnapshot {
    pub name: String,
    pub ready: bool,
    pub unschedulable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodSnapshot {
    /// `<namespace>/<name>`.
    pub pod: String,
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub uid: Option<String>,
    pub phase: String,
    #[serde(default)]
    pub start_time: Option<String>,
    #[serde(default)]
    pub node_name: Option<String>,
    #[serde(default)]
    pub restart_count: u64,
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub container_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reachable: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeSnapshot {
    /// `pvc` or `pv`.
    pub kind: String,
    /// `<namespace>/<name>` for claims, `<name>` for persistent volumes.
    pub volume: String,
    pub phase: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellSnapshot {
    pub name: String,
    pub host_namespace: String,
    /// `running` or `stopped`.
    pub state: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPlaneSnapshot {
    pub api_configured: bool,
    #[serde(default)]
    pub healthz: Option<u16>,
    #[serde(default)]
    pub readyz: Option<u16>,
    /// `healthy`, `degraded`, `unknown`, or `not_checked`.
    pub raft: String,
    #[serde(default)]
    pub raft_detail: String,
}

/// Deterministic JSON snapshot written by `tachyk doctor --baseline`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineSnapshot {
    pub schema_version: u32,
    pub kind: String,
    /// Capture time, UTC RFC 3339.
    pub captured_at: String,
    pub tachyk_version: String,
    pub control_plane: ControlPlaneSnapshot,
    pub nodes: Vec<NodeSnapshot>,
    pub pods: Vec<PodSnapshot>,
    pub volumes: Vec<VolumeSnapshot>,
    pub cells: Vec<CellSnapshot>,
    pub checks: Vec<Value>,
    pub findings: Vec<Finding>,
}

fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    doctor_cli::format_unix_utc(secs)
}

fn finding(id: String, section: &str, severity: &str, message: String) -> Finding {
    Finding {
        id,
        section: section.to_string(),
        severity: severity.to_string(),
        message,
        query_failure: false,
    }
}

fn query_failure(section: &str, message: String) -> Finding {
    Finding {
        id: format!("query/{section}:Failed"),
        section: section.to_string(),
        severity: "fail".to_string(),
        message,
        query_failure: true,
    }
}

fn str_at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = v;
    for p in path {
        cur = cur.get(p)?;
    }
    cur.as_str()
}

fn condition_true(status: &Value, kind: &str) -> Option<bool> {
    status
        .get("conditions")?
        .as_array()?
        .iter()
        .find(|c| c.get("type").and_then(Value::as_str) == Some(kind))
        .map(|c| c.get("status").and_then(Value::as_str) == Some("True"))
}

/// Parses a Kubernetes `NodeList` body.
pub fn parse_nodes(body: &str) -> Result<Vec<NodeSnapshot>, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("invalid NodeList JSON: {e}"))?;
    let items = v
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| "NodeList has no items array".to_string())?;
    let mut out = Vec::new();
    for item in items {
        let name = str_at(item, &["metadata", "name"])
            .unwrap_or_default()
            .to_string();
        let status = item.get("status").cloned().unwrap_or(Value::Null);
        let ready = condition_true(&status, "Ready").unwrap_or(false);
        let unschedulable = item
            .get("spec")
            .and_then(|s| s.get("unschedulable"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        out.push(NodeSnapshot {
            name,
            ready,
            unschedulable,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn restart_sum(status: &Value) -> u64 {
    ["containerStatuses", "initContainerStatuses"]
        .iter()
        .filter_map(|k| status.get(*k).and_then(Value::as_array))
        .flatten()
        .filter_map(|c| c.get("restartCount").and_then(Value::as_u64))
        .sum()
}

/// Parses a Kubernetes `PodList` body.
pub fn parse_pods(body: &str) -> Result<Vec<PodSnapshot>, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("invalid PodList JSON: {e}"))?;
    let items = v
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| "PodList has no items array".to_string())?;
    let mut out = Vec::new();
    for item in items {
        let name = str_at(item, &["metadata", "name"])
            .unwrap_or_default()
            .to_string();
        let namespace = str_at(item, &["metadata", "namespace"])
            .unwrap_or("default")
            .to_string();
        let status = item.get("status").cloned().unwrap_or(Value::Null);
        let phase = status
            .get("phase")
            .and_then(Value::as_str)
            .unwrap_or("Unknown")
            .to_string();
        let ready = condition_true(&status, "Ready").unwrap_or(phase == "Succeeded");
        let pod_ip = status
            .get("podIP")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut ports_set = BTreeSet::new();
        if let Some(containers) = item
            .get("spec")
            .and_then(|s| s.get("containers"))
            .and_then(Value::as_array)
        {
            for c in containers {
                if let Some(ports) = c.get("ports").and_then(Value::as_array) {
                    for p in ports {
                        let proto = p.get("protocol").and_then(Value::as_str).unwrap_or("TCP");
                        if proto.eq_ignore_ascii_case("TCP")
                            && let Some(port) = p.get("containerPort").and_then(Value::as_u64)
                            && let Ok(port_u16) = u16::try_from(port)
                            && port_u16 > 0
                        {
                            ports_set.insert(port_u16);
                        }
                    }
                }
            }
        }
        out.push(PodSnapshot {
            pod: format!("{namespace}/{name}"),
            namespace,
            name,
            uid: str_at(item, &["metadata", "uid"]).map(str::to_string),
            phase,
            start_time: status
                .get("startTime")
                .and_then(Value::as_str)
                .or_else(|| str_at(item, &["metadata", "creationTimestamp"]))
                .map(str::to_string),
            node_name: item
                .get("spec")
                .and_then(|s| s.get("nodeName"))
                .and_then(Value::as_str)
                .map(str::to_string),
            restart_count: restart_sum(&status),
            ready,
            pod_ip,
            container_ports: ports_set.into_iter().collect(),
            reachable: None,
        });
    }
    out.sort_by(|a, b| a.pod.cmp(&b.pod));
    Ok(out)
}

/// Parses a `PersistentVolumeClaimList` or `PersistentVolumeList` body.
pub fn parse_volumes(body: &str, kind: &str) -> Result<Vec<VolumeSnapshot>, String> {
    let v: Value =
        serde_json::from_str(body).map_err(|e| format!("invalid volume list JSON: {e}"))?;
    let items = v
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| "volume list has no items array".to_string())?;
    let mut out = Vec::new();
    for item in items {
        let name = str_at(item, &["metadata", "name"]).unwrap_or_default();
        let volume = if kind == "pvc" {
            let ns = str_at(item, &["metadata", "namespace"]).unwrap_or("default");
            format!("{ns}/{name}")
        } else {
            name.to_string()
        };
        let phase = str_at(item, &["status", "phase"])
            .unwrap_or("Unknown")
            .to_string();
        out.push(VolumeSnapshot {
            kind: kind.to_string(),
            volume,
            phase,
        });
    }
    out.sort_by(|a, b| (&a.kind, &a.volume).cmp(&(&b.kind, &b.volume)));
    Ok(out)
}

fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: kill(pid, 0) checks process existence without delivering a signal.
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// Reads Cells stored under `<data-dir>/cells/<name>/cell.json`, when present.
pub fn collect_cells(data_dir: &Path) -> Vec<CellSnapshot> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(data_dir.join("cells")) else {
        return out;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        let Ok(raw) = fs::read_to_string(dir.join("cell.json")) else {
            continue;
        };
        let Ok(meta) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let name = meta
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| entry.file_name().to_string_lossy().into_owned());
        let host_namespace = meta
            .get("host_namespace")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let running = fs::read_to_string(dir.join("daemon.json"))
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|d| d.get("pid").and_then(Value::as_u64))
            .is_some_and(|pid| pid_alive(pid as u32));
        out.push(CellSnapshot {
            name,
            host_namespace,
            state: if running { "running" } else { "stopped" }.to_string(),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

async fn fetch_list(client: &reqwest::Client, base: &str, path: &str) -> Result<String, String> {
    match doctor_cli::http_get(client, &format!("{base}{path}")).await {
        Ok((status, body)) if (200..300).contains(&status) => Ok(body),
        Ok((status, _)) => Err(format!("GET {path} returned HTTP {status}")),
        Err(e) => Err(format!("GET {path} failed: {e}")),
    }
}

async fn probe_pod_reachability(pods: &mut [PodSnapshot]) {
    let probe_timeout = Duration::from_millis(1000);
    let mut handles = Vec::new();
    for (idx, p) in pods.iter().enumerate() {
        if p.phase != "Running" || p.container_ports.is_empty() {
            continue;
        }
        let Some(ip) = p.pod_ip.clone() else {
            continue;
        };
        let ports = p.container_ports.clone();
        handles.push(tokio::spawn(async move {
            let mut all_ok = true;
            for port in ports {
                let target = format!("{ip}:{port}");
                let ok = matches!(
                    tokio::time::timeout(probe_timeout, tokio::net::TcpStream::connect(&target))
                        .await,
                    Ok(Ok(_))
                );
                if !ok {
                    all_ok = false;
                    break;
                }
            }
            (idx, all_ok)
        }));
    }
    for h in handles {
        if let Ok((idx, ok)) = h.await {
            pods[idx].reachable = Some(ok);
        }
    }
}

/// Captures the current cluster health snapshot.
pub async fn capture(opts: &DoctorOptions) -> BaselineSnapshot {
    let report = doctor_cli::run_checks(opts).await;
    let mut findings: Vec<Finding> = Vec::new();
    for c in &report.checks {
        let severity = match c.status {
            CheckStatus::Warn => "warn",
            CheckStatus::Fail => "fail",
            _ => continue,
        };
        let label = if c.status == CheckStatus::Warn {
            "Warn"
        } else {
            "Fail"
        };
        let mut f = finding(
            format!("check/{}:{label}", c.id),
            &c.category,
            severity,
            c.summary.clone(),
        );
        // A failed API endpoint probe means the control plane query itself failed.
        if c.status == CheckStatus::Fail
            && (c.id.starts_with("api.") || c.id == "cluster.raft_quorum")
        {
            f.query_failure = true;
        }
        findings.push(f);
    }

    let mut control_plane = ControlPlaneSnapshot {
        api_configured: opts.api.is_some(),
        raft: "not_checked".to_string(),
        ..Default::default()
    };
    if let Some(c) = report.checks.iter().find(|c| c.id == "cluster.raft_quorum") {
        control_plane.raft = match c.status {
            CheckStatus::Pass => "healthy",
            CheckStatus::Fail => "degraded",
            _ => "unknown",
        }
        .to_string();
        control_plane.raft_detail = c.summary.clone();
    }

    let mut nodes = Vec::new();
    let mut pods = Vec::new();
    let mut volumes = Vec::new();

    if let Some(api) = &opts.api {
        let base = doctor_cli::normalize_api_url(api);
        match doctor_cli::build_http_client(opts) {
            Err(e) => findings.push(query_failure("api", e)),
            Ok(client) => {
                for (path, slot) in [("/healthz", 0usize), ("/readyz", 1usize)] {
                    if let Ok((status, _)) =
                        doctor_cli::http_get(&client, &format!("{base}{path}")).await
                    {
                        if slot == 0 {
                            control_plane.healthz = Some(status);
                        } else {
                            control_plane.readyz = Some(status);
                        }
                    }
                }
                match fetch_list(&client, &base, "/api/v1/nodes")
                    .await
                    .and_then(|b| parse_nodes(&b))
                {
                    Ok(n) => nodes = n,
                    Err(e) => findings.push(query_failure("nodes", e)),
                }
                match fetch_list(&client, &base, "/api/v1/pods")
                    .await
                    .and_then(|b| parse_pods(&b))
                {
                    Ok(mut p) => {
                        probe_pod_reachability(&mut p).await;
                        pods = p;
                    }
                    Err(e) => findings.push(query_failure("pods", e)),
                }
                match fetch_list(&client, &base, "/api/v1/persistentvolumeclaims")
                    .await
                    .and_then(|b| parse_volumes(&b, "pvc"))
                {
                    Ok(v) => volumes.extend(v),
                    Err(e) => findings.push(query_failure("pvcs", e)),
                }
                match fetch_list(&client, &base, "/api/v1/persistentvolumes")
                    .await
                    .and_then(|b| parse_volumes(&b, "pv"))
                {
                    Ok(v) => volumes.extend(v),
                    Err(e) => findings.push(query_failure("pvs", e)),
                }
            }
        }
    }

    for n in &nodes {
        if !n.ready {
            findings.push(finding(
                format!("node/{}:NotReady", n.name),
                "nodes",
                "fail",
                format!("node {} is not Ready", n.name),
            ));
        }
    }
    for p in &pods {
        let reason = match p.phase.as_str() {
            "Failed" => Some("Failed"),
            "Pending" => Some("Pending"),
            "Unknown" => Some("Unknown"),
            "Succeeded" => None,
            _ if !p.ready => Some("NotReady"),
            _ => None,
        };
        if let Some(reason) = reason {
            findings.push(finding(
                format!("pod/{}:{reason}", p.pod),
                "pods",
                if reason == "Pending" { "warn" } else { "fail" },
                format!("pod {} is {reason} (phase {})", p.pod, p.phase),
            ));
        } else if p.reachable == Some(false) {
            let ports = p
                .container_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let ip = p.pod_ip.as_deref().unwrap_or("<unknown>");
            findings.push(finding(
                format!("pod/{}:Unreachable", p.pod),
                "pods",
                "fail",
                format!(
                    "pod {} is Running in API but container port(s) {ports} on {ip} are unreachable",
                    p.pod
                ),
            ));
        }
    }
    for v in &volumes {
        let bad = match v.kind.as_str() {
            "pvc" => matches!(v.phase.as_str(), "Pending" | "Lost"),
            _ => matches!(v.phase.as_str(), "Failed"),
        };
        if bad {
            findings.push(finding(
                format!("{}/{}:{}", v.kind, v.volume, v.phase),
                "volumes",
                if v.phase == "Pending" { "warn" } else { "fail" },
                format!("{} {} is {}", v.kind, v.volume, v.phase),
            ));
        }
    }
    let cells = opts
        .data_dir
        .as_deref()
        .map(collect_cells)
        .unwrap_or_default();

    findings.sort_by(|a, b| a.id.cmp(&b.id));
    findings.dedup_by(|a, b| a.id == b.id);
    volumes.sort_by(|a, b| (&a.kind, &a.volume).cmp(&(&b.kind, &b.volume)));

    BaselineSnapshot {
        schema_version: BASELINE_SCHEMA_VERSION,
        kind: BASELINE_KIND.to_string(),
        captured_at: now_rfc3339(),
        tachyk_version: report.tachyk_version,
        control_plane,
        nodes,
        pods,
        volumes,
        cells,
        checks: report
            .checks
            .iter()
            .map(|c| serde_json::to_value(c).unwrap_or(Value::Null))
            .collect(),
        findings,
    }
}

/// Writes `contents` to `path` atomically (temporary file in the same directory, then rename).
pub fn write_atomic(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("invalid baseline path {}", path.display()))?
        .to_string_lossy()
        .into_owned();
    let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let result = (|| {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
        f.write_all(contents)
            .map_err(|e| format!("write {}: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync {}: {e}", tmp.display()))?;
        fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Loads and validates a baseline snapshot file.
pub fn load_baseline(path: &Path) -> Result<BaselineSnapshot, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("read baseline {}: {e}", path.display()))?;
    let snap: BaselineSnapshot = serde_json::from_str(&raw)
        .map_err(|e| format!("parse baseline {}: {e}", path.display()))?;
    if snap.kind != BASELINE_KIND {
        return Err(format!(
            "{} is not a tachyk doctor baseline (kind '{}')",
            path.display(),
            snap.kind
        ));
    }
    if snap.schema_version > BASELINE_SCHEMA_VERSION {
        return Err(format!(
            "baseline {} uses schema version {} which is newer than supported version {BASELINE_SCHEMA_VERSION}",
            path.display(),
            snap.schema_version
        ));
    }
    Ok(snap)
}

/// One compiled allowlist entry.
#[derive(Debug)]
pub struct AllowRule {
    pub pattern: String,
    regex: Regex,
}

/// Parses an allowlist: one regular expression per line; empty lines and `#` comments are ignored.
/// Any invalid regular expression rejects the whole file (fail closed).
pub fn parse_allowlist(text: &str) -> Result<Vec<AllowRule>, String> {
    let mut rules = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match Regex::new(line) {
            Ok(regex) => rules.push(AllowRule {
                pattern: line.to_string(),
                regex,
            }),
            Err(e) => {
                return Err(format!(
                    "invalid allowlist regular expression on line {}: {line}: {e}",
                    idx + 1
                ));
            }
        }
    }
    Ok(rules)
}

fn load_allowlist(path: &Path) -> Result<Vec<AllowRule>, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("read allowlist {}: {e}", path.display()))?;
    parse_allowlist(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// A current finding classified as allowed, with the reason it was allowed.
#[derive(Debug, Clone, Serialize)]
pub struct AllowedFinding {
    #[serde(flatten)]
    pub finding: Finding,
    /// `baseline` or `allowlist`.
    pub allowed_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowlist_pattern: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct FindingClasses {
    pub new_regression: Vec<Finding>,
    pub allowed_preexisting: Vec<AllowedFinding>,
    pub resolved: Vec<Finding>,
}

/// Classifies current findings against the baseline and the allowlist.
pub fn classify(
    baseline: &[Finding],
    current: &[Finding],
    allowlist: &[AllowRule],
) -> FindingClasses {
    let base_ids: BTreeSet<&str> = baseline.iter().map(|f| f.id.as_str()).collect();
    let cur_ids: BTreeSet<&str> = current.iter().map(|f| f.id.as_str()).collect();
    let mut out = FindingClasses::default();
    for f in current {
        let matched = allowlist.iter().find(|r| r.regex.is_match(&f.id));
        if f.query_failure {
            out.new_regression.push(f.clone());
        } else if let Some(rule) = matched {
            out.allowed_preexisting.push(AllowedFinding {
                finding: f.clone(),
                allowed_by: "allowlist".to_string(),
                allowlist_pattern: Some(rule.pattern.clone()),
            });
        } else if base_ids.contains(f.id.as_str()) {
            out.allowed_preexisting.push(AllowedFinding {
                finding: f.clone(),
                allowed_by: "baseline".to_string(),
                allowlist_pattern: None,
            });
        } else {
            out.new_regression.push(f.clone());
        }
    }
    for f in baseline {
        if !cur_ids.contains(f.id.as_str()) {
            out.resolved.push(f.clone());
        }
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct PodContinuityEntry {
    pub pod: String,
    pub namespace: String,
    /// `kept`, `replaced`, `added`, or `removed`.
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_start_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_start_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before_restart_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after_restart_count: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ContinuityCounts {
    pub kept: usize,
    pub replaced: usize,
    pub added: usize,
    pub removed: usize,
    #[serde(default)]
    pub unreachable: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct PodContinuityReport {
    pub summary: ContinuityCounts,
    pub namespaces: BTreeMap<String, ContinuityCounts>,
    pub pods: Vec<PodContinuityEntry>,
}

fn bump(c: &mut ContinuityCounts, status: &str) {
    match status {
        "kept" => c.kept += 1,
        "replaced" => c.replaced += 1,
        "added" => c.added += 1,
        "unreachable" => c.unreachable += 1,
        _ => c.removed += 1,
    }
}

/// Compares baseline pods with current pods by `namespace/name`, `start_time`, and `uid`.
pub fn pod_continuity(before: &[PodSnapshot], after: &[PodSnapshot]) -> PodContinuityReport {
    let b: BTreeMap<&str, &PodSnapshot> = before.iter().map(|p| (p.pod.as_str(), p)).collect();
    let a: BTreeMap<&str, &PodSnapshot> = after.iter().map(|p| (p.pod.as_str(), p)).collect();
    let keys: BTreeSet<&str> = b.keys().chain(a.keys()).copied().collect();
    let mut pods = Vec::new();
    for key in keys {
        let entry = match (b.get(key), a.get(key)) {
            (Some(x), Some(y)) => {
                let mut status = "kept";
                let mut reason = None;
                if y.reachable == Some(false) {
                    status = "unreachable";
                    let ports = y
                        .container_ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                    reason = Some(if ports.is_empty() {
                        "pod is unreachable".to_string()
                    } else {
                        format!("container port(s) {ports} unreachable")
                    });
                } else if x.phase == "Running"
                    && x.ready
                    && (!y.ready || (y.phase != "Running" && y.phase != "Succeeded"))
                {
                    status = "unreachable";
                    reason = Some(format!("pod no longer Ready (phase {})", y.phase));
                } else if let (Some(u1), Some(u2)) = (&x.uid, &y.uid)
                    && u1 != u2
                {
                    status = "replaced";
                    reason = Some("uid changed".to_string());
                } else if x.start_time != y.start_time {
                    status = "replaced";
                    reason = Some("start_time changed".to_string());
                } else if y.restart_count > x.restart_count {
                    status = "replaced";
                    reason = Some(format!(
                        "restart_count increased from {} to {}",
                        x.restart_count, y.restart_count
                    ));
                }
                PodContinuityEntry {
                    pod: key.to_string(),
                    namespace: y.namespace.clone(),
                    status: status.to_string(),
                    reason,
                    before_start_time: x.start_time.clone(),
                    after_start_time: y.start_time.clone(),
                    before_restart_count: Some(x.restart_count),
                    after_restart_count: Some(y.restart_count),
                }
            }
            (Some(x), None) => PodContinuityEntry {
                pod: key.to_string(),
                namespace: x.namespace.clone(),
                status: "removed".to_string(),
                reason: None,
                before_start_time: x.start_time.clone(),
                after_start_time: None,
                before_restart_count: Some(x.restart_count),
                after_restart_count: None,
            },
            (None, Some(y)) => PodContinuityEntry {
                pod: key.to_string(),
                namespace: y.namespace.clone(),
                status: "added".to_string(),
                reason: None,
                before_start_time: None,
                after_start_time: y.start_time.clone(),
                before_restart_count: None,
                after_restart_count: Some(y.restart_count),
            },
            (None, None) => continue,
        };
        pods.push(entry);
    }
    let mut summary = ContinuityCounts::default();
    let mut namespaces: BTreeMap<String, ContinuityCounts> = BTreeMap::new();
    for p in &pods {
        bump(&mut summary, &p.status);
        bump(
            namespaces.entry(p.namespace.clone()).or_default(),
            &p.status,
        );
    }
    PodContinuityReport {
        summary,
        namespaces,
        pods,
    }
}

/// Full comparison result.
#[derive(Debug, Clone, Serialize)]
pub struct CompareReport {
    pub schema_version: u32,
    pub baseline_path: String,
    pub baseline_captured_at: String,
    pub baseline_tachyk_version: String,
    pub compared_at: String,
    pub tachyk_version: String,
    pub ok: bool,
    pub result: String,
    pub findings: FindingClasses,
    pub query_failures: Vec<Finding>,
    pub pod_continuity: PodContinuityReport,
    pub current: BaselineSnapshot,
}

/// Builds the comparison report from a baseline and the current snapshot.
pub fn compare(
    baseline_path: &Path,
    baseline: &BaselineSnapshot,
    current: BaselineSnapshot,
    allowlist: &[AllowRule],
) -> CompareReport {
    let mut current = current;
    // The baseline recorded API resources, but this run did not query the API.
    if baseline.control_plane.api_configured && !current.control_plane.api_configured {
        current.findings.push(query_failure(
            "api",
            "baseline was captured with --api, but --compare ran without --api".to_string(),
        ));
    }
    let pod_continuity = pod_continuity(&baseline.pods, &current.pods);
    for entry in &pod_continuity.pods {
        if entry.status == "unreachable" {
            let prefix = format!("pod/{}:", entry.pod);
            let already_reported = current
                .findings
                .iter()
                .any(|f| f.id.starts_with(&prefix) && f.severity == "fail");
            if !already_reported {
                let detail = entry
                    .reason
                    .as_deref()
                    .unwrap_or("pod workload is unreachable");
                current.findings.push(finding(
                    format!("pod/{}:Unreachable", entry.pod),
                    "pods",
                    "fail",
                    format!("pod {} is unreachable: {detail}", entry.pod),
                ));
            }
        }
    }
    let classes = classify(&baseline.findings, &current.findings, allowlist);
    let query_failures: Vec<Finding> = classes
        .new_regression
        .iter()
        .filter(|f| f.query_failure)
        .cloned()
        .collect();
    let allowed = classes.allowed_preexisting.len();
    let regressions = classes.new_regression.len();
    let ok = regressions == 0;
    let result = if ok {
        if allowed > 0 {
            format!("OK (allowed pre-existing: {allowed})")
        } else {
            "OK".to_string()
        }
    } else if !query_failures.is_empty() {
        format!(
            "FAILED (new regressions: {regressions}, query failures: {})",
            query_failures.len()
        )
    } else {
        format!("FAILED (new regressions: {regressions})")
    };
    CompareReport {
        schema_version: 1,
        baseline_path: baseline_path.display().to_string(),
        baseline_captured_at: baseline.captured_at.clone(),
        baseline_tachyk_version: baseline.tachyk_version.clone(),
        compared_at: current.captured_at.clone(),
        tachyk_version: current.tachyk_version.clone(),
        ok,
        result,
        findings: classes,
        query_failures,
        pod_continuity,
        current,
    }
}

/// Renders a comparison report as text.
pub fn render_compare_text(r: &CompareReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "tachyk doctor compare {} - baseline {} (captured {}, tachyk {})\n\n",
        r.tachyk_version, r.baseline_path, r.baseline_captured_at, r.baseline_tachyk_version
    ));
    let line = |out: &mut String, label: &str, f: &Finding, extra: &str| {
        out.push_str(&format!(
            "{label:<16}  {:<44}  [{}] {}{extra}\n",
            f.id, f.section, f.message
        ));
    };
    for f in &r.findings.new_regression {
        let label = if f.query_failure {
            "QUERY FAILED"
        } else {
            "NEW REGRESSION"
        };
        line(&mut out, label, f, "");
    }
    for a in &r.findings.allowed_preexisting {
        let extra = match &a.allowlist_pattern {
            Some(p) => format!(" (allowed by allowlist: {p})"),
            None => " (present in baseline)".to_string(),
        };
        line(&mut out, "ALLOWED", &a.finding, &extra);
    }
    for f in &r.findings.resolved {
        line(&mut out, "RESOLVED", f, "");
    }
    if r.findings.new_regression.is_empty()
        && r.findings.allowed_preexisting.is_empty()
        && r.findings.resolved.is_empty()
    {
        out.push_str("no findings before or after\n");
    }
    out.push_str(&format!(
        "\nFindings: {} new regression(s), {} allowed pre-existing, {} resolved\n",
        r.findings.new_regression.len(),
        r.findings.allowed_preexisting.len(),
        r.findings.resolved.len()
    ));

    let pc = &r.pod_continuity;
    if pc.summary.unreachable > 0 {
        out.push_str(&format!(
            "\nPod Continuity Report: {} kept, {} replaced, {} added, {} removed, {} unreachable\n",
            pc.summary.kept,
            pc.summary.replaced,
            pc.summary.added,
            pc.summary.removed,
            pc.summary.unreachable
        ));
    } else {
        out.push_str(&format!(
            "\nPod Continuity Report: {} kept, {} replaced, {} added, {} removed\n",
            pc.summary.kept, pc.summary.replaced, pc.summary.added, pc.summary.removed
        ));
    }
    for (ns, c) in &pc.namespaces {
        if c.unreachable > 0 {
            out.push_str(&format!(
                "  namespace {ns}: {} kept, {} replaced, {} added, {} removed, {} unreachable\n",
                c.kept, c.replaced, c.added, c.removed, c.unreachable
            ));
        } else {
            out.push_str(&format!(
                "  namespace {ns}: {} kept, {} replaced, {} added, {} removed\n",
                c.kept, c.replaced, c.added, c.removed
            ));
        }
    }
    for p in pc.pods.iter().filter(|p| p.status != "kept") {
        let reason = p
            .reason
            .as_deref()
            .map(|r| format!(" ({r})"))
            .unwrap_or_default();
        out.push_str(&format!("  {:<9} {}{reason}\n", p.status, p.pod));
    }
    out.push_str(&format!("\nResult: {}\n", r.result));
    out
}

fn fail(msg: String) -> Box<dyn std::error::Error> {
    msg.into()
}

/// Entry point for `tachyk doctor --baseline` / `--compare`.
/// Returns the process exit code.
pub async fn run(
    opts: &DoctorOptions,
    b: &BaselineOptions,
) -> Result<i32, Box<dyn std::error::Error>> {
    if b.baseline.is_some() && b.compare.is_some() {
        return Err(fail(
            "--baseline and --compare are mutually exclusive".to_string(),
        ));
    }
    if b.compare.is_none() && (b.allowlist.is_some() || b.output.is_some()) {
        return Err(fail(
            "--allowlist and --output are only valid together with --compare".to_string(),
        ));
    }
    if let Some(path) = &b.baseline {
        let snap = capture(opts).await;
        let mut json = serde_json::to_string_pretty(&snap)?;
        json.push('\n');
        write_atomic(path, json.as_bytes()).map_err(fail)?;
        let failures = snap.findings.iter().filter(|f| f.query_failure).count();
        if opts.format == "json" {
            println!("{}", json.trim_end());
        } else {
            println!(
                "baseline written to {} ({} nodes, {} pods, {} volumes, {} cells, {} findings)",
                path.display(),
                snap.nodes.len(),
                snap.pods.len(),
                snap.volumes.len(),
                snap.cells.len(),
                snap.findings.len()
            );
        }
        if failures > 0 {
            eprintln!(
                "baseline is incomplete: {failures} cluster query or probe failure(s) recorded"
            );
            return Ok(1);
        }
        return Ok(0);
    }
    let Some(path) = &b.compare else {
        return Err(fail(
            "neither --baseline nor --compare was given".to_string(),
        ));
    };
    let output = b.output.clone().unwrap_or_else(|| {
        if opts.format == "json" {
            "json".to_string()
        } else {
            "text".to_string()
        }
    });
    if output != "text" && output != "json" {
        return Err(fail(format!(
            "unsupported --output '{output}' (expected 'text' or 'json')"
        )));
    }
    let baseline = load_baseline(path).map_err(fail)?;
    // Validate the allowlist before touching the cluster so invalid input fails closed.
    let allowlist = match &b.allowlist {
        Some(p) => load_allowlist(p).map_err(fail)?,
        None => Vec::new(),
    };
    let current = capture(opts).await;
    let report = compare(path, &baseline, current, &allowlist);
    if output == "json" {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_compare_text(&report));
    }
    Ok(if report.ok { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(pod: &str, uid: &str, start: &str, restarts: u64) -> PodSnapshot {
        let (ns, name) = pod.split_once('/').unwrap();
        PodSnapshot {
            pod: pod.to_string(),
            namespace: ns.to_string(),
            name: name.to_string(),
            uid: Some(uid.to_string()),
            phase: "Running".to_string(),
            start_time: Some(start.to_string()),
            node_name: None,
            restart_count: restarts,
            ready: true,
            pod_ip: None,
            container_ports: Vec::new(),
            reachable: None,
        }
    }

    fn f(id: &str) -> Finding {
        finding(id.to_string(), "pods", "fail", id.to_string())
    }

    #[test]
    fn parses_cluster_lists() {
        let nodes = parse_nodes(
            r#"{"items":[{"metadata":{"name":"b"},"status":{"conditions":[{"type":"Ready","status":"False"}]}},{"metadata":{"name":"a"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}"#,
        )
        .unwrap();
        assert_eq!(nodes[0].name, "a");
        assert!(nodes[0].ready);
        assert!(!nodes[1].ready);

        let pods = parse_pods(
            r#"{"items":[{"metadata":{"name":"web-0","namespace":"default","uid":"u1"},"spec":{"nodeName":"worker-1"},"status":{"phase":"Running","startTime":"2026-12-28T10:00:00Z","conditions":[{"type":"Ready","status":"False"}],"containerStatuses":[{"restartCount":2}],"initContainerStatuses":[{"restartCount":1}]}}]}"#,
        )
        .unwrap();
        assert_eq!(pods[0].pod, "default/web-0");
        assert_eq!(pods[0].restart_count, 3);
        assert!(!pods[0].ready);
        assert_eq!(pods[0].node_name.as_deref(), Some("worker-1"));
        assert!(parse_pods("{}").is_err());

        let pvcs = parse_volumes(
            r#"{"items":[{"metadata":{"name":"data","namespace":"db"},"status":{"phase":"Pending"}}]}"#,
            "pvc",
        )
        .unwrap();
        assert_eq!(pvcs[0].volume, "db/data");
    }

    #[test]
    fn allowlist_ignores_comments_and_rejects_invalid_regex() {
        let rules =
            parse_allowlist("# known\n\n  ^pod/default/web-0:NotReady$  \npod/kube-.*:Pending\n")
                .unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].pattern, "^pod/default/web-0:NotReady$");
        let err = parse_allowlist("ok\n(unclosed\n").unwrap_err();
        assert!(err.contains("line 2"), "{err}");
    }

    #[test]
    fn classifies_findings() {
        let baseline = vec![f("pod/default/a:NotReady"), f("node/n1:NotReady")];
        let current = vec![
            f("pod/default/a:NotReady"),
            f("pod/default/b:Failed"),
            f("pod/kube-system/dns:Pending"),
        ];
        let allow = parse_allowlist("^pod/kube-system/").unwrap();
        let c = classify(&baseline, &current, &allow);
        assert_eq!(c.new_regression.len(), 1);
        assert_eq!(c.new_regression[0].id, "pod/default/b:Failed");
        assert_eq!(c.allowed_preexisting.len(), 2);
        assert_eq!(c.resolved.len(), 1);
        assert_eq!(c.resolved[0].id, "node/n1:NotReady");
    }

    #[test]
    fn query_failures_ignore_allowlist_and_baseline() {
        let q = query_failure("pods", "GET /api/v1/pods failed".to_string());
        let allow = parse_allowlist(".*").unwrap();
        let c = classify(std::slice::from_ref(&q), std::slice::from_ref(&q), &allow);
        assert_eq!(c.new_regression.len(), 1);
        assert!(c.allowed_preexisting.is_empty());
    }

    #[test]
    fn pod_continuity_classes() {
        let before = vec![
            pod("default/kept", "u1", "t1", 0),
            pod("default/restarted", "u2", "t1", 0),
            pod("apps/recreated", "u3", "t1", 0),
            pod("apps/newuid", "u4", "t1", 0),
            pod("apps/gone", "u5", "t1", 0),
        ];
        let after = vec![
            pod("default/kept", "u1", "t1", 0),
            pod("default/restarted", "u2", "t1", 1),
            pod("apps/recreated", "u3", "t2", 0),
            pod("apps/newuid", "u9", "t1", 0),
            pod("apps/fresh", "u6", "t3", 0),
        ];
        let r = pod_continuity(&before, &after);
        assert_eq!(
            r.summary,
            ContinuityCounts {
                kept: 1,
                replaced: 3,
                added: 1,
                removed: 1,
                unreachable: 0,
            }
        );
        assert_eq!(r.namespaces["default"].kept, 1);
        assert_eq!(r.namespaces["default"].replaced, 1);
        assert_eq!(r.namespaces["apps"].replaced, 2);
        assert_eq!(r.namespaces["apps"].added, 1);
        assert_eq!(r.namespaces["apps"].removed, 1);
    }

    #[test]
    fn pod_continuity_flags_kept_but_unreachable_pod_as_failure() {
        let mut before_pod = pod("default/web-0", "u1", "t1", 0);
        before_pod.pod_ip = Some("127.0.0.1".to_string());
        before_pod.container_ports = vec![8080];
        before_pod.reachable = Some(true);

        let mut after_pod = before_pod.clone();
        after_pod.reachable = Some(false);

        let continuity = pod_continuity(&[before_pod.clone()], &[after_pod.clone()]);
        assert_eq!(continuity.summary.kept, 0);
        assert_eq!(continuity.summary.unreachable, 1);
        assert_eq!(continuity.pods[0].status, "unreachable");

        let baseline = BaselineSnapshot {
            schema_version: BASELINE_SCHEMA_VERSION,
            kind: BASELINE_KIND.to_string(),
            captured_at: "2026-12-29T00:00:00Z".to_string(),
            tachyk_version: "0.5.0".to_string(),
            control_plane: ControlPlaneSnapshot::default(),
            nodes: Vec::new(),
            pods: vec![before_pod],
            volumes: Vec::new(),
            cells: Vec::new(),
            checks: Vec::new(),
            findings: Vec::new(),
        };
        let mut current = baseline.clone();
        current.pods = vec![after_pod];

        let report = compare(Path::new("baseline.json"), &baseline, current, &[]);
        assert!(!report.ok, "unreachable kept pod must fail compare");
        assert!(report.result.starts_with("FAILED"), "{}", report.result);
        assert_eq!(report.pod_continuity.summary.unreachable, 1);
        let text = render_compare_text(&report);
        assert!(text.contains("1 unreachable"), "{text}");
    }

    #[test]
    fn atomic_write_replaces_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("baseline.json");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
    }
}
