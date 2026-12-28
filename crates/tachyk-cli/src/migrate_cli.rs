//! Live workload and state migration commands (`tachyk migrate node` and `tachyk migrate cluster`).

use crate::sec_cli::ClientTlsOpts;
use bytes::Bytes;
use clap::Subcommand;
use crc32fast::Hasher as Crc32Hasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tachyk_api::{Client, Endpoint};
use tachyk_scheduler::{
    NODES_PREFIX, Node, PODS_PREFIX, Pod, PodPhase, Taint, TaintEffect, node_key, now_ns,
};
use tachyk_store::{
    Entry, MigrationOptions, MigrationPlan, MigrationReport, MigrationStatus, Store, StoreConfig,
};

pub const UNSCHEDULABLE_TAINT_KEY: &str = "node.kubernetes.io/unschedulable";
const MIGRATION_MARKER_PREFIX: &str = "_tachyk/migrations/";

#[derive(Subcommand, Debug)]
pub enum MigrateCmd {
    /// Live-migrate workloads from one node to another (cordon, drain, reschedule, verify readiness, rollback on failure).
    Node {
        /// Source node name to cordon and drain.
        #[arg(long)]
        from: String,
        /// Optional target node name (if omitted, pods are rescheduled across eligible Ready nodes).
        #[arg(long)]
        to: Option<String>,
        /// Optional namespace filter (only migrate pods in this namespace).
        #[arg(long)]
        namespace: Option<String>,
        /// Readiness verification timeout in seconds.
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
        /// Poll interval in milliseconds while waiting for rescheduling and readiness.
        #[arg(long, default_value_t = 100)]
        poll_interval_ms: u64,
        /// Require migrated pods to reach the Running phase (default accepts Scheduled, Starting, or Running).
        #[arg(long)]
        require_running: bool,
        /// Plan the migration and validate capacity/constraints without mutating cluster state.
        #[arg(long)]
        dry_run: bool,
        /// Keep the source node cordoned if a rollback occurs after a failure.
        #[arg(long)]
        keep_cordoned: bool,
        /// Output format: table | json.
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Migrate namespace or full cluster state between two tachyk clusters or data directories.
    Cluster {
        /// Source cluster endpoint (e.g. 127.0.0.1:7443, unix:///tmp/src.sock, or file:///path/to/data-dir).
        #[arg(long)]
        from: String,
        /// Destination cluster endpoint (e.g. 127.0.0.1:7444, unix:///tmp/dst.sock, or file:///path/to/data-dir).
        #[arg(long)]
        to: String,
        /// Optional namespace filter (migrates namespaced resources for this namespace).
        #[arg(long)]
        namespace: Option<String>,
        /// Optional key prefix filter (migrates keys matching this prefix).
        #[arg(long)]
        prefix: Option<String>,
        /// Preview the migration plan, key diff, and checksums without writing to destination.
        #[arg(long)]
        dry_run: bool,
        /// Skip post-transfer SHA-256 and CRC32 readback verification on destination.
        #[arg(long)]
        no_verify_checksum: bool,
        /// Perform a two-phase atomic cutover with destination pre-snapshot, rollback on error, and cutover marker.
        #[arg(long)]
        atomic_cutover: bool,
        /// Remove migrated keys from source after verified --atomic-cutover completion.
        #[arg(long)]
        cutover_drain_source: bool,
        /// Optional path to export a JSON migration manifest with per-key SHA-256 and CRC32 checksums.
        #[arg(long)]
        export_bundle: Option<PathBuf>,
        /// Output format: table | json.
        #[arg(long, default_value = "table")]
        format: String,
    },
    /// Run numbered, idempotent, resumable Raft store schema migrations with automatic rollback snapshots.
    Schema {
        #[command(subcommand)]
        cmd: SchemaMigrateCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum SchemaMigrateCmd {
    /// Show the persisted schema version counter, applied history, and pending migrations.
    Status {
        /// Output JSON instead of a formatted table.
        #[arg(long)]
        json: bool,
    },
    /// Preview pending store migrations up to the target version without mutating state.
    Plan {
        /// Optional target schema version (defaults to latest built-in version).
        #[arg(long)]
        target: Option<u64>,
        /// Output JSON instead of a formatted table.
        #[arg(long)]
        json: bool,
    },
    /// Apply pending numbered migrations strictly in order, capturing an automatic safety snapshot first.
    Apply {
        /// Optional target schema version (defaults to latest built-in version).
        #[arg(long)]
        target: Option<u64>,
        /// Preview pending migrations without creating a snapshot or mutating state.
        #[arg(long)]
        dry_run: bool,
        /// Skip creating the automatic pre-migration rollback snapshot.
        #[arg(long)]
        no_snapshot: bool,
        /// Optional upgrade label used to name the safety snapshot `pre-upgrade-<label>`.
        #[arg(long)]
        label: Option<String>,
        /// Output JSON instead of a formatted table.
        #[arg(long)]
        json: bool,
    },
}

/// Abstracts a local `Store` or remote `Client` so migration logic works identically for both.
enum ClusterConn {
    Remote(Client),
    Local(Box<Store>),
}

impl ClusterConn {
    async fn open(
        target: Option<&str>,
        fallback_data_dir: &Path,
        tls: &ClientTlsOpts,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        match target {
            Some(spec) => Self::open_spec(spec, tls).await,
            None => Ok(Self::Local(Box::new(Store::open(
                fallback_data_dir,
                StoreConfig::default(),
            )?))),
        }
    }

    async fn open_spec(
        spec: &str,
        tls: &ClientTlsOpts,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        if let Some(dir) = spec.strip_prefix("file://") {
            let store = Store::open(Path::new(dir), StoreConfig::default())?;
            Ok(Self::Local(Box::new(store)))
        } else {
            let ep = Endpoint::parse(spec)?;
            let client = tls.connect(&ep).await?;
            Ok(Self::Remote(client))
        }
    }

    async fn get(&mut self, key: &[u8]) -> Result<Option<Entry>, Box<dyn std::error::Error>> {
        match self {
            Self::Remote(c) => Ok(c.get(key).await?),
            Self::Local(s) => Ok(s.get(key)),
        }
    }

    async fn put(
        &mut self,
        key: Bytes,
        value: Bytes,
        durable: bool,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        match self {
            Self::Remote(c) => {
                let (rev, _) = c.put(&key, &value, durable).await?;
                Ok(rev)
            }
            Self::Local(s) => {
                let receipt = s.put(key, value)?;
                if durable {
                    s.wait_durable(receipt.revision).await?;
                }
                Ok(receipt.revision)
            }
        }
    }

    async fn delete(
        &mut self,
        key: Bytes,
        durable: bool,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        match self {
            Self::Remote(c) => {
                let rev = c.delete(&key, durable).await?.map_or(0, |(r, _)| r);
                Ok(rev)
            }
            Self::Local(s) => {
                let receipt = s.delete(&key)?;
                if let Some(r) = receipt {
                    if durable {
                        s.wait_durable(r.revision).await?;
                    }
                    Ok(r.revision)
                } else {
                    Ok(0)
                }
            }
        }
    }

    async fn list_prefix(
        &mut self,
        prefix: &[u8],
    ) -> Result<Vec<Entry>, Box<dyn std::error::Error>> {
        match self {
            Self::Remote(c) => Ok(c.list_prefix(prefix).await?),
            Self::Local(s) => Ok(s.list_prefix(prefix)),
        }
    }

    async fn snapshot(&mut self) -> Result<u64, Box<dyn std::error::Error>> {
        match self {
            Self::Remote(c) => Ok(c.snapshot().await?.snapshot_rev),
            Self::Local(s) => Ok(s.snapshot()?.snapshot_rev),
        }
    }

    async fn current_revision(&mut self) -> Result<u64, Box<dyn std::error::Error>> {
        match self {
            Self::Remote(c) => Ok(c.status().await?.revision),
            Self::Local(s) => Ok(s.current_revision()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodMigrationItem {
    pub namespace: String,
    pub name: String,
    pub from_node: String,
    pub to_node: Option<String>,
    pub phase_before: String,
    pub phase_after: String,
    pub cpu_millis: u64,
    pub mem_mib: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeMigrationReport {
    pub from_node: String,
    pub to_node: Option<String>,
    pub namespace: Option<String>,
    pub dry_run: bool,
    pub cordoned: bool,
    pub migrated_pods: usize,
    pub rolled_back: bool,
    pub duration_ms: u64,
    pub pods: Vec<PodMigrationItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyTransferDigest {
    pub key: String,
    pub bytes: usize,
    pub source_rev: u64,
    pub sha256: String,
    pub crc32: u32,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterMigrationReport {
    pub migration_id: String,
    pub from: String,
    pub to: String,
    pub namespace: Option<String>,
    pub prefix: Option<String>,
    pub dry_run: bool,
    pub atomic_cutover: bool,
    pub verify_checksum: bool,
    pub cutover_drain_source: bool,
    pub source_revision: u64,
    pub dest_pre_snapshot_rev: Option<u64>,
    pub dest_final_revision: u64,
    pub total_keys: usize,
    pub new_keys: usize,
    pub overwritten_keys: usize,
    pub unchanged_keys: usize,
    pub total_bytes: usize,
    pub aggregate_sha256: String,
    pub checksums_verified: usize,
    pub cutover_marker_key: Option<String>,
    pub source_keys_drained: usize,
    pub exported_bundle_path: Option<String>,
    pub duration_ms: u64,
    pub keys: Vec<KeyTransferDigest>,
}

pub async fn run_migrate(
    cmd: MigrateCmd,
    data_dir: &Path,
    addr: Option<&str>,
    tls: &ClientTlsOpts,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        MigrateCmd::Node {
            from,
            to,
            namespace,
            timeout_secs,
            poll_interval_ms,
            require_running,
            dry_run,
            keep_cordoned,
            format,
        } => {
            validate_format(&format)?;
            let mut conn = ClusterConn::open(addr, data_dir, tls).await?;
            let report = migrate_node(
                &mut conn,
                NodeMigrateParams {
                    from,
                    to,
                    namespace,
                    timeout: Duration::from_secs(timeout_secs.max(1)),
                    poll_interval: Duration::from_millis(poll_interval_ms.max(10)),
                    require_running,
                    dry_run,
                    keep_cordoned,
                },
            )
            .await?;
            if format == "json" {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_node_migration_table(&report));
            }
            Ok(())
        }
        MigrateCmd::Cluster {
            from,
            to,
            namespace,
            prefix,
            dry_run,
            no_verify_checksum,
            atomic_cutover,
            cutover_drain_source,
            export_bundle,
            format,
        } => {
            validate_format(&format)?;
            if cutover_drain_source && !atomic_cutover {
                return Err("--cutover-drain-source requires --atomic-cutover".into());
            }
            if from == to {
                return Err("source (--from) and destination (--to) must be different".into());
            }
            let mut src_conn = ClusterConn::open_spec(&from, tls).await?;
            let mut dst_conn = ClusterConn::open_spec(&to, tls).await?;
            let report = migrate_cluster(
                &mut src_conn,
                &mut dst_conn,
                ClusterMigrateParams {
                    from,
                    to,
                    namespace,
                    prefix,
                    dry_run,
                    verify_checksum: !no_verify_checksum,
                    atomic_cutover,
                    cutover_drain_source,
                    export_bundle,
                },
            )
            .await?;
            if format == "json" {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_cluster_migration_table(&report));
            }
            Ok(())
        }
        MigrateCmd::Schema { cmd } => run_schema_migrate(cmd, data_dir, addr),
    }
}

fn run_schema_migrate(
    cmd: SchemaMigrateCmd,
    data_dir: &Path,
    addr: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if addr.is_some() {
        return Err(
            "schema migrations operate directly on --data-dir; stop the daemon or omit --addr"
                .into(),
        );
    }
    let store = Store::open(data_dir, StoreConfig::default())?;
    match cmd {
        SchemaMigrateCmd::Status { json } => {
            let status = store.migration_status()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                print!("{}", format_schema_status_table(&status));
            }
        }
        SchemaMigrateCmd::Plan { target, json } => {
            let plan = store.plan_migrations(target)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                print!("{}", format_schema_plan_table(&plan));
            }
        }
        SchemaMigrateCmd::Apply {
            target,
            dry_run,
            no_snapshot,
            label,
            json,
        } => {
            let report = store.run_migrations(MigrationOptions {
                target_version: target,
                dry_run,
                no_snapshot,
                snapshot_label: label,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_schema_report_table(&report));
            }
        }
    }
    Ok(())
}

fn format_schema_status_table(status: &MigrationStatus) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Schema version: v{} / v{} ({})",
        status.current_version,
        status.latest_version,
        if status.up_to_date {
            "up to date"
        } else {
            "migrations pending"
        }
    );
    if !status.applied.is_empty() {
        let _ = writeln!(out, "\nApplied migrations ({}):", status.applied.len());
        let _ = writeln!(
            out,
            "  {:<4} {:<36} {:<10} DETAILS",
            "ID", "NAME", "UPDATED"
        );
        for rec in &status.applied {
            let _ = writeln!(
                out,
                "  {:<4} {:<36} {:<10} {}",
                rec.id, rec.name, rec.keys_updated, rec.details
            );
        }
    }
    if !status.pending.is_empty() {
        let _ = writeln!(out, "\nPending migrations ({}):", status.pending.len());
        let _ = writeln!(out, "  {:<4} {:<36} DESCRIPTION", "ID", "NAME");
        for m in &status.pending {
            let _ = writeln!(out, "  {:<4} {:<36} {}", m.id, m.name, m.description);
        }
    }
    out
}

fn format_schema_plan_table(plan: &MigrationPlan) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Schema migration plan: v{} -> v{} (latest v{})",
        plan.current_version, plan.target_version, plan.latest_version
    );
    if plan.up_to_date {
        let _ = writeln!(out, "  Status: already up to date (no migrations to run)");
        return out;
    }
    let _ = writeln!(
        out,
        "  Safety snapshot: {}",
        if plan.will_create_snapshot {
            "will be captured automatically before applying"
        } else {
            "disabled"
        }
    );
    let _ = writeln!(out, "  Pending migrations ({}):", plan.pending.len());
    for m in &plan.pending {
        let _ = writeln!(out, "    #{}: {} — {}", m.id, m.name, m.description);
    }
    out
}

fn format_schema_report_table(report: &MigrationReport) -> String {
    let mut out = String::new();
    let elapsed_ms = report.elapsed_us as f64 / 1000.0;
    if report.already_up_to_date {
        let _ = writeln!(
            out,
            "UP-TO-DATE schema=v{} (target=v{}, 0 migrations run, {elapsed_ms:.3} ms)",
            report.version_after, report.target_version
        );
        return out;
    }
    if report.dry_run {
        let _ = writeln!(
            out,
            "DRY-RUN schema migration v{} -> v{} ({} pending, {elapsed_ms:.3} ms)",
            report.version_before,
            report.target_version,
            report.pending.len()
        );
        for m in &report.pending {
            let _ = writeln!(out, "  would run #{}: {} — {}", m.id, m.name, m.description);
        }
        return out;
    }
    let _ = writeln!(
        out,
        "APPLIED schema migrations v{} -> v{} ({} step(s), {elapsed_ms:.3} ms)",
        report.version_before,
        report.version_after,
        report.applied.len()
    );
    if let Some(snap) = &report.snapshot_name {
        let _ = writeln!(
            out,
            "  safety_snapshot={snap} (restore via: tachyk rollback apply {snap})"
        );
    }
    for rec in &report.applied {
        let _ = writeln!(
            out,
            "  #{}: {} (scanned={}, updated={}) — {}",
            rec.id, rec.name, rec.keys_scanned, rec.keys_updated, rec.details
        );
    }
    out
}

struct NodeMigrateParams {
    from: String,
    to: Option<String>,
    namespace: Option<String>,
    timeout: Duration,
    poll_interval: Duration,
    require_running: bool,
    dry_run: bool,
    keep_cordoned: bool,
}

struct NodeCapacityTracker {
    node: Node,
    used_cpu: u64,
    used_mem: u64,
    used_ext: BTreeMap<String, u64>,
}

impl NodeCapacityTracker {
    fn fits(&self, pod: &Pod) -> Result<(), String> {
        if !self.node.ready {
            return Err(format!("node '{}' is NotReady", self.node.name));
        }
        if self.used_cpu.saturating_add(pod.cpu_millis) > self.node.cpu_allocatable_millis {
            return Err(format!(
                "insufficient CPU on node '{}' (need {}m, available {}m)",
                self.node.name,
                pod.cpu_millis,
                self.node
                    .cpu_allocatable_millis
                    .saturating_sub(self.used_cpu)
            ));
        }
        if self.used_mem.saturating_add(pod.mem_mib) > self.node.mem_allocatable_mib {
            return Err(format!(
                "insufficient memory on node '{}' (need {}Mi, available {}Mi)",
                self.node.name,
                pod.mem_mib,
                self.node.mem_allocatable_mib.saturating_sub(self.used_mem)
            ));
        }
        for (res, &req) in &pod.extended_resources {
            let alloc = self
                .node
                .extended_allocatable
                .get(res)
                .copied()
                .unwrap_or(0);
            let used = self.used_ext.get(res).copied().unwrap_or(0);
            if used.saturating_add(req) > alloc {
                return Err(format!(
                    "insufficient extended resource '{}' on node '{}' (need {}, available {})",
                    res,
                    self.node.name,
                    req,
                    alloc.saturating_sub(used)
                ));
            }
        }
        for (k, v) in &pod.node_selector {
            if self.node.labels.get(k) != Some(v) {
                return Err(format!(
                    "node '{}' does not match pod selector {k}={v}",
                    self.node.name
                ));
            }
        }
        for taint in &self.node.taints {
            if taint.effect != TaintEffect::PreferNoSchedule && !pod.tolerates_taint(taint) {
                return Err(format!(
                    "pod '{}/{}' does not tolerate taint '{}' on node '{}'",
                    pod.namespace, pod.name, taint.key, self.node.name
                ));
            }
        }
        if let Some(ref na) = pod.node_affinity
            && !na.matches_required(&self.node.labels)
        {
            return Err(format!(
                "node '{}' does not satisfy required node affinity of pod '{}/{}'",
                self.node.name, pod.namespace, pod.name
            ));
        }
        Ok(())
    }

    fn reserve(&mut self, pod: &Pod) {
        self.used_cpu = self.used_cpu.saturating_add(pod.cpu_millis);
        self.used_mem = self.used_mem.saturating_add(pod.mem_mib);
        for (res, &req) in &pod.extended_resources {
            *self.used_ext.entry(res.clone()).or_insert(0) += req;
        }
    }
}

async fn migrate_node(
    conn: &mut ClusterConn,
    params: NodeMigrateParams,
) -> Result<NodeMigrationReport, Box<dyn std::error::Error>> {
    let started = Instant::now();
    if params.to.as_deref() == Some(params.from.as_str()) {
        return Err("--from and --to must refer to different nodes".into());
    }

    // 1. Load all nodes and pods.
    let node_entries = conn.list_prefix(NODES_PREFIX).await?;
    let mut nodes: BTreeMap<String, Node> = BTreeMap::new();
    for e in node_entries {
        if let Ok(n) = Node::decode(&e.value) {
            nodes.insert(n.name.clone(), n);
        }
    }

    let source_node = nodes
        .get(&params.from)
        .cloned()
        .ok_or_else(|| format!("source node '{}' not found", params.from))?;

    if let Some(ref to_name) = params.to {
        let target = nodes
            .get(to_name)
            .ok_or_else(|| format!("target node '{to_name}' not found"))?;
        if !target.ready {
            return Err(format!("target node '{to_name}' is NotReady").into());
        }
        if is_node_cordoned(target) {
            return Err(format!("target node '{to_name}' is cordoned (unschedulable)").into());
        }
    }

    let pod_entries = conn.list_prefix(PODS_PREFIX).await?;
    let mut all_pods: Vec<(String, Bytes, Pod)> = Vec::new();
    for e in pod_entries {
        if let Ok(p) = Pod::decode(&e.value) {
            let key = String::from_utf8_lossy(&e.key).into_owned();
            all_pods.push((key, e.value, p));
        }
    }

    // Build capacity trackers for candidate destination nodes.
    let mut trackers: BTreeMap<String, NodeCapacityTracker> = BTreeMap::new();
    for (name, node) in &nodes {
        if name == &params.from {
            continue;
        }
        trackers.insert(
            name.clone(),
            NodeCapacityTracker {
                node: node.clone(),
                used_cpu: 0,
                used_mem: 0,
                used_ext: BTreeMap::new(),
            },
        );
    }
    for (_, _, pod) in &all_pods {
        if pod.is_bound()
            && let Some(ref node_name) = pod.node_name
            && let Some(tracker) = trackers.get_mut(node_name)
        {
            tracker.reserve(pod);
        }
    }

    // Select active pods on source node matching optional namespace filter.
    let mut pods_to_migrate: Vec<(String, Bytes, Pod)> = Vec::new();
    for (key, raw, pod) in all_pods {
        if pod.node_name.as_deref() != Some(params.from.as_str()) {
            continue;
        }
        if matches!(pod.phase, PodPhase::Succeeded | PodPhase::Failed) {
            continue;
        }
        if let Some(ref ns) = params.namespace
            && &pod.namespace != ns
        {
            continue;
        }
        pods_to_migrate.push((key, raw, pod));
    }
    pods_to_migrate.sort_by(|a, b| a.0.cmp(&b.0));

    // Pre-flight capacity & constraint check before mutating anything.
    let mut planned: Vec<PodMigrationItem> = Vec::with_capacity(pods_to_migrate.len());
    for (_, _, pod) in &pods_to_migrate {
        let planned_target = if let Some(ref to_name) = params.to {
            let tracker = trackers
                .get_mut(to_name)
                .ok_or_else(|| format!("target node '{to_name}' not found"))?;
            tracker.fits(pod)?;
            tracker.reserve(pod);
            Some(to_name.clone())
        } else {
            // Find any eligible Ready, uncordoned node that fits this pod.
            let candidate = trackers
                .iter()
                .filter(|(_, t)| t.fits(pod).is_ok())
                .max_by_key(|(_, t)| {
                    t.node.cpu_allocatable_millis.saturating_sub(t.used_cpu)
                        + t.node.mem_allocatable_mib.saturating_sub(t.used_mem)
                })
                .map(|(name, _)| name.clone());
            let chosen = candidate.ok_or_else(|| {
                format!(
                    "no eligible target node has capacity/constraints to host pod '{}/{}'",
                    pod.namespace, pod.name
                )
            })?;
            trackers.get_mut(&chosen).unwrap().reserve(pod);
            Some(chosen)
        };

        planned.push(PodMigrationItem {
            namespace: pod.namespace.clone(),
            name: pod.name.clone(),
            from_node: params.from.clone(),
            to_node: planned_target,
            phase_before: format!("{:?}", pod.phase),
            phase_after: if params.dry_run {
                "Planned".to_string()
            } else {
                "Pending".to_string()
            },
            cpu_millis: pod.cpu_millis,
            mem_mib: pod.mem_mib,
        });
    }

    if params.dry_run {
        return Ok(NodeMigrationReport {
            from_node: params.from,
            to_node: params.to,
            namespace: params.namespace,
            dry_run: true,
            cordoned: is_node_cordoned(&source_node),
            migrated_pods: planned.len(),
            rolled_back: false,
            duration_ms: started.elapsed().as_millis() as u64,
            pods: planned,
        });
    }

    // Save rollback state before any mutation.
    let original_source_node_bytes = source_node.encode();
    let already_cordoned = is_node_cordoned(&source_node);
    let mut mutated_pods: Vec<(String, Bytes)> = Vec::new();

    // 2. Cordon source node.
    let mut cordoned_now = false;
    if !already_cordoned {
        let mut cordoned_node = source_node.clone();
        cordoned_node.taints.push(Taint {
            key: UNSCHEDULABLE_TAINT_KEY.to_string(),
            value: "true".to_string(),
            effect: TaintEffect::NoSchedule,
        });
        conn.put(
            Bytes::from(node_key(&params.from)),
            cordoned_node.encode(),
            true,
        )
        .await?;
        cordoned_now = true;
    }

    // 3. Drain & reschedule pods, rolling back on any failure.
    let exec_result: Result<Vec<PodMigrationItem>, String> = async {
        for (key, orig_bytes, pod) in &pods_to_migrate {
            let mut updated = pod.clone();
            if let Some(ref to_name) = params.to {
                updated.node_name = Some(to_name.clone());
                updated.phase = PodPhase::Scheduled;
                updated.scheduled_at_ns = now_ns();
            } else {
                updated.node_name = None;
                updated.phase = PodPhase::Pending;
                updated.scheduled_at_ns = 0;
            }
            mutated_pods.push((key.clone(), orig_bytes.clone()));
            conn.put(Bytes::from(key.clone()), updated.encode(), true)
                .await
                .map_err(|e| format!("failed to reschedule pod '{}': {e}", key))?;
        }

        // 4. Readiness verification loop.
        let deadline = Instant::now() + params.timeout;
        let mut final_items: Vec<PodMigrationItem> = Vec::with_capacity(pods_to_migrate.len());

        loop {
            // Verify target node(s) remain Ready.
            let latest_nodes: HashMap<String, Node> = conn
                .list_prefix(NODES_PREFIX)
                .await
                .map_err(|e| format!("failed to refresh nodes during readiness check: {e}"))?
                .into_iter()
                .filter_map(|e| Node::decode(&e.value).ok())
                .map(|n| (n.name.clone(), n))
                .collect();

            final_items.clear();
            let mut all_ready = true;
            let mut waiting_reason = String::new();

            for (key, _, orig_pod) in &pods_to_migrate {
                let entry = conn
                    .get(key.as_bytes())
                    .await
                    .map_err(|e| format!("failed to read pod '{key}' during readiness check: {e}"))?
                    .ok_or_else(|| format!("pod '{key}' disappeared during migration"))?;
                let cur = Pod::decode(&entry.value)
                    .map_err(|e| format!("failed to decode pod '{key}': {e}"))?;

                let target_ok = match &cur.node_name {
                    Some(n) if n != &params.from => {
                        if let Some(ref req_to) = params.to
                            && n != req_to
                        {
                            all_ready = false;
                            waiting_reason =
                                format!("pod '{key}' bound to '{n}' instead of '{req_to}'");
                            false
                        } else if latest_nodes.get(n).is_some_and(|node| node.ready) {
                            true
                        } else {
                            all_ready = false;
                            waiting_reason = format!("target node '{n}' is NotReady");
                            false
                        }
                    }
                    _ => {
                        all_ready = false;
                        waiting_reason =
                            format!("pod '{key}' not yet scheduled off '{}'", params.from);
                        false
                    }
                };

                let phase_ok = if params.require_running {
                    cur.phase == PodPhase::Running
                } else {
                    matches!(
                        cur.phase,
                        PodPhase::Scheduled | PodPhase::Starting | PodPhase::Running
                    )
                };
                if target_ok && !phase_ok {
                    all_ready = false;
                    waiting_reason = format!(
                        "pod '{key}' is in phase {:?} (waiting for readiness)",
                        cur.phase
                    );
                }

                final_items.push(PodMigrationItem {
                    namespace: cur.namespace,
                    name: cur.name,
                    from_node: params.from.clone(),
                    to_node: cur.node_name,
                    phase_before: format!("{:?}", orig_pod.phase),
                    phase_after: format!("{:?}", cur.phase),
                    cpu_millis: cur.cpu_millis,
                    mem_mib: cur.mem_mib,
                });
            }

            if all_ready {
                return Ok(final_items);
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "readiness verification timed out after {}s: {}",
                    params.timeout.as_secs(),
                    waiting_reason
                ));
            }
            tokio::time::sleep(params.poll_interval).await;
        }
    }
    .await;

    match exec_result {
        Ok(items) => Ok(NodeMigrationReport {
            from_node: params.from,
            to_node: params.to,
            namespace: params.namespace,
            dry_run: false,
            cordoned: true,
            migrated_pods: items.len(),
            rolled_back: false,
            duration_ms: started.elapsed().as_millis() as u64,
            pods: items,
        }),
        Err(reason) => {
            // Rollback every mutated pod and uncordon source node (unless --keep-cordoned).
            let mut restored_pods = 0usize;
            for (key, orig_bytes) in mutated_pods.into_iter().rev() {
                if conn.put(Bytes::from(key), orig_bytes, true).await.is_ok() {
                    restored_pods += 1;
                }
            }
            let mut uncordoned = false;
            if cordoned_now
                && !params.keep_cordoned
                && conn
                    .put(
                        Bytes::from(node_key(&params.from)),
                        original_source_node_bytes,
                        true,
                    )
                    .await
                    .is_ok()
            {
                uncordoned = true;
            }
            Err(format!(
                "node migration failed ({reason}); rollback restored {restored_pods} pod(s) and {}",
                if uncordoned {
                    format!("uncordoned node '{}'", params.from)
                } else {
                    format!("left node '{}' cordoned", params.from)
                }
            )
            .into())
        }
    }
}

struct ClusterMigrateParams {
    from: String,
    to: String,
    namespace: Option<String>,
    prefix: Option<String>,
    dry_run: bool,
    verify_checksum: bool,
    atomic_cutover: bool,
    cutover_drain_source: bool,
    export_bundle: Option<PathBuf>,
}

async fn migrate_cluster(
    src: &mut ClusterConn,
    dst: &mut ClusterConn,
    params: ClusterMigrateParams,
) -> Result<ClusterMigrationReport, Box<dyn std::error::Error>> {
    let started = Instant::now();
    let migration_id = format!(
        "mig-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis())
    );

    let source_revision = src.current_revision().await?;
    let list_pfx = params.prefix.as_deref().unwrap_or("");
    let raw_entries = src.list_prefix(list_pfx.as_bytes()).await?;

    let mut selected: Vec<Entry> = raw_entries
        .into_iter()
        .filter(|e| {
            let k = String::from_utf8_lossy(&e.key);
            if k.starts_with(MIGRATION_MARKER_PREFIX) {
                return false;
            }
            match &params.namespace {
                Some(ns) => key_matches_namespace(&k, ns),
                None => true,
            }
        })
        .collect();
    selected.sort_by(|a, b| a.key.cmp(&b.key));

    // Inspect destination for diff and rollback capture.
    let mut new_keys = 0usize;
    let mut overwritten_keys = 0usize;
    let mut unchanged_keys = 0usize;
    let mut total_bytes = 0usize;
    let mut agg_hasher = Sha256::new();
    let mut digests: Vec<KeyTransferDigest> = Vec::with_capacity(selected.len());
    let mut prev_dst_values: Vec<(Bytes, Option<Bytes>)> = Vec::with_capacity(selected.len());

    for entry in &selected {
        let key_str = String::from_utf8_lossy(&entry.key).into_owned();
        let sha = sha256_hex(&entry.value);
        let crc = crc32_bytes(&entry.value);
        total_bytes = total_bytes.saturating_add(entry.value.len());
        agg_hasher.update(entry.key.as_ref());
        agg_hasher.update([0u8]);
        agg_hasher.update(entry.value.as_ref());
        agg_hasher.update([0xffu8]);

        let existing = dst.get(&entry.key).await?;
        let action = match existing {
            None => {
                new_keys += 1;
                prev_dst_values.push((entry.key.clone(), None));
                "create"
            }
            Some(ref old) if old.value == entry.value => {
                unchanged_keys += 1;
                prev_dst_values.push((entry.key.clone(), Some(old.value.clone())));
                "unchanged"
            }
            Some(ref old) => {
                overwritten_keys += 1;
                prev_dst_values.push((entry.key.clone(), Some(old.value.clone())));
                "overwrite"
            }
        };

        digests.push(KeyTransferDigest {
            key: key_str,
            bytes: entry.value.len(),
            source_rev: entry.mod_revision,
            sha256: sha,
            crc32: crc,
            action: action.to_string(),
        });
    }

    let aggregate_sha256 = hex_encode(&agg_hasher.finalize());

    if params.dry_run {
        let dest_rev = dst.current_revision().await?;
        let report = ClusterMigrationReport {
            migration_id,
            from: params.from,
            to: params.to,
            namespace: params.namespace,
            prefix: params.prefix,
            dry_run: true,
            atomic_cutover: params.atomic_cutover,
            verify_checksum: params.verify_checksum,
            cutover_drain_source: params.cutover_drain_source,
            source_revision,
            dest_pre_snapshot_rev: None,
            dest_final_revision: dest_rev,
            total_keys: digests.len(),
            new_keys,
            overwritten_keys,
            unchanged_keys,
            total_bytes,
            aggregate_sha256,
            checksums_verified: 0,
            cutover_marker_key: None,
            source_keys_drained: 0,
            exported_bundle_path: None,
            duration_ms: started.elapsed().as_millis() as u64,
            keys: digests,
        };
        if let Some(ref bundle_path) = params.export_bundle {
            write_migration_bundle(bundle_path, &report)?;
        }
        return Ok(report);
    }

    // Optional pre-migration safety snapshot on destination for atomic cutover.
    let dest_pre_snapshot_rev = if params.atomic_cutover {
        Some(dst.snapshot().await?)
    } else {
        None
    };

    let mut applied_indices: Vec<usize> = Vec::with_capacity(selected.len());
    let transfer_result: Result<(usize, Option<String>), String> = async {
        for (idx, entry) in selected.iter().enumerate() {
            dst.put(entry.key.clone(), entry.value.clone(), true)
                .await
                .map_err(|e| {
                    format!(
                        "failed to write key '{}' to destination: {e}",
                        String::from_utf8_lossy(&entry.key)
                    )
                })?;
            applied_indices.push(idx);
        }

        let mut verified = 0usize;
        if params.verify_checksum || params.atomic_cutover {
            for (entry, expected) in selected.iter().zip(digests.iter()) {
                let got = dst
                    .get(&entry.key)
                    .await
                    .map_err(|e| format!("checksum readback failed for '{}': {e}", expected.key))?
                    .ok_or_else(|| {
                        format!(
                            "checksum readback missing key '{}' on destination",
                            expected.key
                        )
                    })?;
                let actual_sha = sha256_hex(&got.value);
                let actual_crc = crc32_bytes(&got.value);
                if actual_sha != expected.sha256 || actual_crc != expected.crc32 {
                    return Err(format!(
                        "checksum mismatch for '{}': expected sha256={} crc32={:#010x}, got sha256={} crc32={:#010x}",
                        expected.key, expected.sha256, expected.crc32, actual_sha, actual_crc
                    ));
                }
                verified += 1;
            }
        }

        let marker_key = if params.atomic_cutover {
            let key = format!("{MIGRATION_MARKER_PREFIX}{migration_id}");
            let payload = serde_json::json!({
                "migration_id": migration_id,
                "from": params.from,
                "to": params.to,
                "source_revision": source_revision,
                "total_keys": selected.len(),
                "aggregate_sha256": aggregate_sha256,
            });
            dst.put(
                Bytes::from(key.clone()),
                Bytes::from(serde_json::to_vec(&payload).map_err(|e| e.to_string())?),
                true,
            )
            .await
            .map_err(|e| format!("failed to write atomic cutover marker: {e}"))?;
            Some(key)
        } else {
            None
        };

        Ok((verified, marker_key))
    }
    .await;

    let (checksums_verified, cutover_marker_key) = match transfer_result {
        Ok(res) => res,
        Err(reason) => {
            if params.atomic_cutover {
                let mut rolled_back = 0usize;
                for idx in applied_indices.into_iter().rev() {
                    let (ref key, ref prev) = prev_dst_values[idx];
                    let ok = match prev {
                        Some(old_val) => dst.put(key.clone(), old_val.clone(), true).await.is_ok(),
                        None => dst.delete(key.clone(), true).await.is_ok(),
                    };
                    if ok {
                        rolled_back += 1;
                    }
                }
                return Err(format!(
                    "cluster migration failed ({reason}); atomic cutover rolled back {rolled_back} key(s) on destination"
                )
                .into());
            }
            return Err(format!("cluster migration failed: {reason}").into());
        }
    };

    // Optional post-cutover source drain (only after verified cutover marker succeeded).
    let mut source_keys_drained = 0usize;
    if params.atomic_cutover && params.cutover_drain_source {
        for entry in &selected {
            src.delete(entry.key.clone(), true).await?;
            source_keys_drained += 1;
        }
    }

    let dest_final_revision = dst.current_revision().await?;
    let mut report = ClusterMigrationReport {
        migration_id,
        from: params.from,
        to: params.to,
        namespace: params.namespace,
        prefix: params.prefix,
        dry_run: false,
        atomic_cutover: params.atomic_cutover,
        verify_checksum: params.verify_checksum || params.atomic_cutover,
        cutover_drain_source: params.cutover_drain_source,
        source_revision,
        dest_pre_snapshot_rev,
        dest_final_revision,
        total_keys: digests.len(),
        new_keys,
        overwritten_keys,
        unchanged_keys,
        total_bytes,
        aggregate_sha256,
        checksums_verified,
        cutover_marker_key,
        source_keys_drained,
        exported_bundle_path: None,
        duration_ms: started.elapsed().as_millis() as u64,
        keys: digests,
    };

    if let Some(ref bundle_path) = params.export_bundle {
        write_migration_bundle(bundle_path, &report)?;
        report.exported_bundle_path = Some(bundle_path.display().to_string());
    }

    Ok(report)
}

fn key_matches_namespace(key: &str, ns: &str) -> bool {
    let needle = format!("/{ns}/");
    if key.contains(&needle) {
        return true;
    }
    // Also match keys like `namespaces/<ns>`
    key == format!("namespaces/{ns}")
}

fn is_node_cordoned(node: &Node) -> bool {
    node.taints
        .iter()
        .any(|t| t.key == UNSCHEDULABLE_TAINT_KEY && t.effect == TaintEffect::NoSchedule)
}

fn validate_format(format: &str) -> Result<(), Box<dyn std::error::Error>> {
    match format {
        "table" | "json" => Ok(()),
        other => Err(format!("unsupported --format '{other}' (expected 'table' or 'json')").into()),
    }
}

fn crc32_bytes(data: &[u8]) -> u32 {
    let mut h = Crc32Hasher::new();
    h.update(data);
    h.finalize()
}

fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&Sha256::digest(data))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn write_migration_bundle(
    dest: &Path,
    report: &ClusterMigrationReport,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension("bundle.tmp");
    let json = serde_json::to_vec_pretty(report)?;
    fs::write(&tmp, json)?;
    fs::rename(&tmp, dest)?;
    Ok(())
}

fn format_node_migration_table(r: &NodeMigrationReport) -> String {
    let mut out = String::new();
    let mode = if r.dry_run { "DRY-RUN" } else { "COMPLETED" };
    let _ = writeln!(
        &mut out,
        "Node Migration [{mode}] from={} to={} pods={} cordoned={} duration={}ms",
        r.from_node,
        r.to_node.as_deref().unwrap_or("<scheduler>"),
        r.migrated_pods,
        r.cordoned,
        r.duration_ms
    );
    let _ = writeln!(
        &mut out,
        "{:<16} {:<24} {:<14} {:<14} {:<12} AFTER",
        "NAMESPACE", "POD", "FROM", "TO", "BEFORE"
    );
    let _ = writeln!(&mut out, "{}", "-".repeat(92));
    for p in &r.pods {
        let _ = writeln!(
            &mut out,
            "{:<16} {:<24} {:<14} {:<14} {:<12} {}",
            p.namespace,
            p.name,
            p.from_node,
            p.to_node.as_deref().unwrap_or("-"),
            p.phase_before,
            p.phase_after
        );
    }
    out
}

fn format_cluster_migration_table(r: &ClusterMigrationReport) -> String {
    let mut out = String::new();
    let mode = if r.dry_run { "DRY-RUN" } else { "COMPLETED" };
    let _ = writeln!(
        &mut out,
        "Cluster Migration [{mode}] id={} from={} to={}",
        r.migration_id, r.from, r.to
    );
    let _ = writeln!(
        &mut out,
        "  keys={} (new={}, overwrite={}, unchanged={}) | bytes={} | verified={} | atomic_cutover={} | duration={}ms",
        r.total_keys,
        r.new_keys,
        r.overwritten_keys,
        r.unchanged_keys,
        r.total_bytes,
        r.checksums_verified,
        r.atomic_cutover,
        r.duration_ms
    );
    let _ = writeln!(&mut out, "  aggregate_sha256={}", r.aggregate_sha256);
    if let Some(ref marker) = r.cutover_marker_key {
        let _ = writeln!(
            &mut out,
            "  cutover_marker={} | source_drained={}",
            marker, r.source_keys_drained
        );
    }
    let _ = writeln!(
        &mut out,
        "{:<10} {:<40} {:<8} {:<10} SHA256",
        "ACTION", "KEY", "BYTES", "CRC32"
    );
    let _ = writeln!(&mut out, "{}", "-".repeat(96));
    for k in &r.keys {
        let short_sha = &k.sha256[..k.sha256.len().min(16)];
        let _ = writeln!(
            &mut out,
            "{:<10} {:<40} {:<8} {:#010x} {}...",
            k.action, k.key, k.bytes, k.crc32, short_sha
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tachyk_scheduler::pod_key;
    use tempfile::TempDir;

    fn make_node(name: &str, cpu: u64, mem: u64, ready: bool) -> Node {
        Node {
            name: name.to_string(),
            cpu_capacity_millis: cpu,
            mem_capacity_mib: mem,
            cpu_allocatable_millis: cpu,
            mem_allocatable_mib: mem,
            ready,
            ..Default::default()
        }
    }

    fn make_pod(ns: &str, name: &str, node: &str, cpu: u64, mem: u64, phase: PodPhase) -> Pod {
        Pod {
            namespace: ns.to_string(),
            name: name.to_string(),
            cpu_millis: cpu,
            mem_mib: mem,
            phase,
            node_name: Some(node.to_string()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn node_migration_dry_run_and_live_move_and_rollback_on_timeout() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreConfig::default()).unwrap();
        store
            .put(
                Bytes::from(node_key("node-a")),
                make_node("node-a", 4000, 4096, true).encode(),
            )
            .unwrap();
        store
            .put(
                Bytes::from(node_key("node-b")),
                make_node("node-b", 4000, 4096, true).encode(),
            )
            .unwrap();
        let r = store
            .put(
                Bytes::from(pod_key("default", "web-1")),
                make_pod("default", "web-1", "node-a", 500, 512, PodPhase::Running).encode(),
            )
            .unwrap();
        store.wait_durable(r.revision).await.unwrap();
        drop(store);

        // 1. Dry run leaves cluster completely untouched.
        let mut conn = ClusterConn::Local(Box::new(
            Store::open(dir.path(), StoreConfig::default()).unwrap(),
        ));
        let dry = migrate_node(
            &mut conn,
            NodeMigrateParams {
                from: "node-a".into(),
                to: Some("node-b".into()),
                namespace: None,
                timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(20),
                require_running: false,
                dry_run: true,
                keep_cordoned: false,
            },
        )
        .await
        .unwrap();
        assert!(dry.dry_run);
        assert_eq!(dry.migrated_pods, 1);
        let node_a = Node::decode(
            &conn
                .get(node_key("node-a").as_bytes())
                .await
                .unwrap()
                .unwrap()
                .value,
        )
        .unwrap();
        assert!(!is_node_cordoned(&node_a));

        // 2. Rollback on readiness timeout (--require-running when no agent transitions Scheduled -> Running).
        let err = migrate_node(
            &mut conn,
            NodeMigrateParams {
                from: "node-a".into(),
                to: Some("node-b".into()),
                namespace: None,
                timeout: Duration::from_millis(120),
                poll_interval: Duration::from_millis(20),
                require_running: true,
                dry_run: false,
                keep_cordoned: false,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("rollback restored 1 pod(s) and uncordoned node 'node-a'")
        );
        let node_a_after = Node::decode(
            &conn
                .get(node_key("node-a").as_bytes())
                .await
                .unwrap()
                .unwrap()
                .value,
        )
        .unwrap();
        assert!(!is_node_cordoned(&node_a_after));
        let pod_after = Pod::decode(
            &conn
                .get(pod_key("default", "web-1").as_bytes())
                .await
                .unwrap()
                .unwrap()
                .value,
        )
        .unwrap();
        assert_eq!(pod_after.node_name.as_deref(), Some("node-a"));
        assert_eq!(pod_after.phase, PodPhase::Running);

        // 3. Live node migration succeeds, cordons node-a, and moves web-1 to node-b.
        let report = migrate_node(
            &mut conn,
            NodeMigrateParams {
                from: "node-a".into(),
                to: Some("node-b".into()),
                namespace: None,
                timeout: Duration::from_secs(5),
                poll_interval: Duration::from_millis(20),
                require_running: false,
                dry_run: false,
                keep_cordoned: false,
            },
        )
        .await
        .unwrap();
        assert_eq!(report.migrated_pods, 1);
        assert!(report.cordoned);
        let node_a_final = Node::decode(
            &conn
                .get(node_key("node-a").as_bytes())
                .await
                .unwrap()
                .unwrap()
                .value,
        )
        .unwrap();
        assert!(is_node_cordoned(&node_a_final));
        let pod_final = Pod::decode(
            &conn
                .get(pod_key("default", "web-1").as_bytes())
                .await
                .unwrap()
                .unwrap()
                .value,
        )
        .unwrap();
        assert_eq!(pod_final.node_name.as_deref(), Some("node-b"));
        assert_eq!(pod_final.phase, PodPhase::Scheduled);
    }

    #[tokio::test]
    async fn cluster_migration_namespace_filter_checksums_and_atomic_cutover() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let bundle_dir = TempDir::new().unwrap();

        {
            let s = Store::open(src_dir.path(), StoreConfig::default()).unwrap();
            s.put(
                Bytes::from_static(b"pods/prod/api-1"),
                Bytes::from_static(b"pod-data-1"),
            )
            .unwrap();
            s.put(
                Bytes::from_static(b"configmaps/prod/cfg"),
                Bytes::from_static(b"k=v"),
            )
            .unwrap();
            let r = s
                .put(
                    Bytes::from_static(b"pods/dev/tmp-1"),
                    Bytes::from_static(b"dev-only"),
                )
                .unwrap();
            s.wait_durable(r.revision).await.unwrap();
        }

        let mut src = ClusterConn::Local(Box::new(
            Store::open(src_dir.path(), StoreConfig::default()).unwrap(),
        ));
        let mut dst = ClusterConn::Local(Box::new(
            Store::open(dst_dir.path(), StoreConfig::default()).unwrap(),
        ));

        let bundle_path = bundle_dir.path().join("migration.json");
        let report = migrate_cluster(
            &mut src,
            &mut dst,
            ClusterMigrateParams {
                from: format!("file://{}", src_dir.path().display()),
                to: format!("file://{}", dst_dir.path().display()),
                namespace: Some("prod".into()),
                prefix: None,
                dry_run: false,
                verify_checksum: true,
                atomic_cutover: true,
                cutover_drain_source: true,
                export_bundle: Some(bundle_path.clone()),
            },
        )
        .await
        .unwrap();

        assert_eq!(report.total_keys, 2);
        assert_eq!(report.new_keys, 2);
        assert_eq!(report.checksums_verified, 2);
        assert_eq!(report.source_keys_drained, 2);
        assert!(report.cutover_marker_key.is_some());
        assert!(bundle_path.is_file());

        // Destination has prod keys, not dev keys.
        assert_eq!(
            dst.get(b"pods/prod/api-1").await.unwrap().unwrap().value,
            Bytes::from_static(b"pod-data-1")
        );
        assert!(dst.get(b"pods/dev/tmp-1").await.unwrap().is_none());

        // Source prod keys were drained, dev key untouched.
        assert!(src.get(b"pods/prod/api-1").await.unwrap().is_none());
        assert!(src.get(b"pods/dev/tmp-1").await.unwrap().is_some());
    }

    #[test]
    fn schema_migrate_cli_status_plan_apply_and_rejects_remote_addr() {
        let dir = TempDir::new().unwrap();

        // Reject --addr for offline schema migrations.
        let err = run_schema_migrate(
            SchemaMigrateCmd::Status { json: false },
            dir.path(),
            Some("127.0.0.1:7443"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("--data-dir"));

        // Plan & Status on fresh store.
        run_schema_migrate(SchemaMigrateCmd::Status { json: true }, dir.path(), None).unwrap();
        run_schema_migrate(
            SchemaMigrateCmd::Plan {
                target: None,
                json: false,
            },
            dir.path(),
            None,
        )
        .unwrap();

        // Dry-run does not advance schema version.
        run_schema_migrate(
            SchemaMigrateCmd::Apply {
                target: None,
                dry_run: true,
                no_snapshot: false,
                label: None,
                json: false,
            },
            dir.path(),
            None,
        )
        .unwrap();
        {
            let s = Store::open(dir.path(), StoreConfig::default()).unwrap();
            assert_eq!(s.schema_version().unwrap(), 0);
        }

        // Real apply advances to latest and creates a named safety snapshot.
        run_schema_migrate(
            SchemaMigrateCmd::Apply {
                target: None,
                dry_run: false,
                no_snapshot: false,
                label: Some("v0.6.0".into()),
                json: false,
            },
            dir.path(),
            None,
        )
        .unwrap();
        {
            let s = Store::open(dir.path(), StoreConfig::default()).unwrap();
            assert_eq!(s.schema_version().unwrap(), 3);
            assert!(s.inspect_named_snapshot("pre-upgrade-v0.6.0").is_ok());
        }
    }
}
