use clap::Subcommand;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tachyk_api::{Client, Endpoint};
use tachyk_scheduler::{
    DEPLOYMENTS_PREFIX, Deployment, NODES_PREFIX, Node, PODS_PREFIX, Pod, PodPhase, PodRuntimeSpec,
    PodTemplate, RestartPolicy, Scheduler, SchedulerConfig, Taint, TaintEffect, Toleration,
    deployment_key, node_key, now_ns, pod_key, verify_no_overcommit,
};
use tachyk_store::{Store, StoreConfig};
use tokio::sync::oneshot;

#[derive(Subcommand, Debug)]
pub enum NodeCmd {
    /// Register or update a Node.
    Add {
        name: String,
        #[arg(long, default_value_t = 64_000)]
        cpu: u64,
        #[arg(long, default_value_t = 131_072)]
        mem: u64,
        /// Label in key=value format (repeatable).
        #[arg(long = "label")]
        labels: Vec<String>,
        /// Taint in key=value:NoSchedule or key=value:NoExecute format (repeatable).
        #[arg(long = "taint")]
        taints: Vec<String>,
        #[arg(long)]
        not_ready: bool,
    },
    /// List all registered Nodes.
    List,
    /// Mark a Node Ready (true) or NotReady (false).
    SetReady {
        name: String,
        #[arg(action = clap::ArgAction::Set)]
        ready: bool,
    },
    /// Inspect built-in Node Problem Detector health reports and active NodeConditions.
    Health {
        /// Optional specific node name to inspect (defaults to all nodes).
        #[arg(long)]
        node: Option<String>,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run or dry-run automatic node remediation (cordon -> drain -> self-heal -> replace).
    Remediate {
        /// Target node name (omit with --all to evaluate all unhealthy nodes).
        name: Option<String>,
        /// Evaluate all registered nodes.
        #[arg(long)]
        all: bool,
        /// Plan remediation without mutating cluster state or invoking external webhooks.
        #[arg(long)]
        dry_run: bool,
        /// Cap escalation at stage: cordon | drain | self-heal | replace.
        #[arg(long)]
        max_stage: Option<String>,
        /// Cluster-wide max-unavailable ceiling (count or percentage, e.g. 1 or 25%).
        #[arg(long, default_value = "1")]
        max_unavailable: String,
        /// Per-node remediation cooldown duration (e.g. 0s, 10m).
        #[arg(long, default_value = "0s")]
        cooldown: String,
        /// Replacement provider: none | webhook | hetzner | scaleway | fly | bare-metal-ipxe.
        #[arg(long, default_value = "none")]
        provider: String,
        /// Optional webhook URL for node replacement hooks.
        #[arg(long)]
        webhook: Option<String>,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect automatic node remediation controller status and audit trail.
    Remediation {
        #[command(subcommand)]
        cmd: NodeRemediationCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum NodeRemediationCmd {
    /// Show per-node remediation states and recent audit trail.
    Status {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Maximum number of recent audit entries to display.
        #[arg(long, default_value_t = 20)]
        audit_limit: usize,
    },
}

#[derive(Subcommand, Debug)]
pub enum PodCmd {
    /// Create a Pending Pod.
    Create {
        name: String,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value_t = 250)]
        cpu: u64,
        #[arg(long, default_value_t = 256)]
        mem: u64,
        #[arg(long, default_value_t = 0)]
        priority: i32,
        #[arg(long = "selector")]
        selectors: Vec<String>,
        #[arg(long = "toleration")]
        tolerations: Vec<String>,
        /// Command binary to run on the Node-Agent.
        #[arg(long = "cmd")]
        cmd: Option<String>,
        /// Arguments for --cmd (repeatable).
        #[arg(long = "arg")]
        args: Vec<String>,
        /// Environment variables K=V (repeatable).
        #[arg(long = "env")]
        env: Vec<String>,
        /// Restart policy: never | on-failure | always.
        #[arg(long, default_value = "never")]
        restart: String,
    },
    /// List Pods (optionally filtered by namespace).
    List {
        #[arg(default_value = "")]
        namespace: String,
    },
    /// Delete a Pod.
    Delete {
        name: String,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum DeployCmd {
    /// Create or update a Deployment.
    Apply {
        name: String,
        #[arg(long)]
        replicas: u32,
        #[arg(long, default_value = "default")]
        namespace: String,
        #[arg(long, default_value_t = 250)]
        cpu: u64,
        #[arg(long, default_value_t = 256)]
        mem: u64,
        #[arg(long, default_value_t = 0)]
        priority: i32,
    },
    /// Scale an existing Deployment to N replicas.
    Scale {
        name: String,
        #[arg(long)]
        replicas: u32,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
    /// List Deployments (optionally filtered by namespace).
    List {
        #[arg(default_value = "")]
        namespace: String,
    },
    /// Delete a Deployment.
    Delete {
        name: String,
        #[arg(long, default_value = "default")]
        namespace: String,
    },
}

fn parse_kv(items: &[String]) -> Result<BTreeMap<String, String>, Box<dyn std::error::Error>> {
    let mut map = BTreeMap::new();
    for s in items {
        let Some((k, v)) = s.split_once('=') else {
            return Err(format!("expected key=value, got '{s}'").into());
        };
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

fn parse_taints(items: &[String]) -> Result<Vec<Taint>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    for s in items {
        let Some((kv, eff)) = s.rsplit_once(':') else {
            return Err(format!("expected key=value:Effect, got '{s}'").into());
        };
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let effect = match eff {
            "NoSchedule" => TaintEffect::NoSchedule,
            "NoExecute" => TaintEffect::NoExecute,
            other => return Err(format!("unknown taint effect '{other}'").into()),
        };
        out.push(Taint {
            key: k.to_string(),
            value: v.to_string(),
            effect,
        });
    }
    Ok(out)
}

fn parse_tolerations(items: &[String]) -> Result<Vec<Toleration>, Box<dyn std::error::Error>> {
    let mut out = Vec::new();
    for s in items {
        let (kv, eff_opt) = match s.rsplit_once(':') {
            Some((a, b)) => (a, Some(b)),
            None => (s.as_str(), None),
        };
        let (k, v_opt) = match kv.split_once('=') {
            Some((a, b)) => (a, Some(b.to_string())),
            None => (kv, None),
        };
        let effect = match eff_opt {
            None | Some("") => None,
            Some("NoSchedule") => Some(TaintEffect::NoSchedule),
            Some("NoExecute") => Some(TaintEffect::NoExecute),
            Some(other) => return Err(format!("unknown toleration effect '{other}'").into()),
        };
        out.push(Toleration {
            key: k.to_string(),
            value: v_opt,
            effect,
        });
    }
    Ok(out)
}

async fn kv_put(
    data_dir: &Path,
    addr: Option<&str>,
    key: &str,
    val: &[u8],
) -> Result<u64, Box<dyn std::error::Error>> {
    if let Some(a) = addr {
        let mut c = Client::connect(&Endpoint::parse(a)?).await?;
        let (rev, _) = c.put(key.as_bytes(), val, true).await?;
        Ok(rev)
    } else {
        let store = Store::open(data_dir, StoreConfig::default())?;
        let r = store.put(key.to_string(), val.to_vec())?;
        store.wait_durable_blocking(r.revision)?;
        Ok(r.revision)
    }
}

async fn kv_get(
    data_dir: &Path,
    addr: Option<&str>,
    key: &str,
) -> Result<Option<bytes::Bytes>, Box<dyn std::error::Error>> {
    if let Some(a) = addr {
        let mut c = Client::connect(&Endpoint::parse(a)?).await?;
        Ok(c.get(key.as_bytes()).await?.map(|e| e.value))
    } else {
        let store = Store::open(data_dir, StoreConfig::default())?;
        Ok(store.get(key.as_bytes()).map(|e| e.value))
    }
}

async fn kv_delete(
    data_dir: &Path,
    addr: Option<&str>,
    key: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    if let Some(a) = addr {
        let mut c = Client::connect(&Endpoint::parse(a)?).await?;
        Ok(c.delete(key.as_bytes(), true).await?.is_some())
    } else {
        let store = Store::open(data_dir, StoreConfig::default())?;
        if let Some(r) = store.delete(key.as_bytes())? {
            store.wait_durable_blocking(r.revision)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

async fn kv_list(
    data_dir: &Path,
    addr: Option<&str>,
    prefix: &[u8],
) -> Result<Vec<tachyk_store::Entry>, Box<dyn std::error::Error>> {
    if let Some(a) = addr {
        let mut c = Client::connect(&Endpoint::parse(a)?).await?;
        Ok(c.list_prefix(prefix).await?)
    } else {
        let store = Store::open(data_dir, StoreConfig::default())?;
        Ok(store.list_prefix(prefix))
    }
}

pub async fn run_node_cmd(
    data_dir: &Path,
    addr: Option<&str>,
    cmd: NodeCmd,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        NodeCmd::Add {
            name,
            cpu,
            mem,
            labels,
            taints,
            not_ready,
        } => {
            let node = Node {
                name: name.clone(),
                cpu_capacity_millis: cpu,
                mem_capacity_mib: mem,
                cpu_allocatable_millis: cpu,
                mem_allocatable_mib: mem,
                labels: parse_kv(&labels)?,
                taints: parse_taints(&taints)?,
                ready: !not_ready,
                extended_allocatable: Default::default(),
            };
            let rev = kv_put(data_dir, addr, &node_key(&name), &node.encode()).await?;
            println!(
                "NODE_OK name={name} cpu={cpu}m mem={mem}MiB ready={} rev={rev}",
                node.ready
            );
        }
        NodeCmd::List => {
            let entries = kv_list(data_dir, addr, NODES_PREFIX).await?;
            for e in &entries {
                if let Ok(n) = Node::decode(&e.value) {
                    println!(
                        "{}\tready={}\tcpu={}m\tmem={}MiB\tlabels={:?}\ttaints={}",
                        n.name,
                        n.ready,
                        n.cpu_allocatable_millis,
                        n.mem_allocatable_mib,
                        n.labels,
                        n.taints.len()
                    );
                }
            }
            println!("--- {} nodes ---", entries.len());
        }
        NodeCmd::SetReady { name, ready } => {
            let k = node_key(&name);
            let Some(raw) = kv_get(data_dir, addr, &k).await? else {
                return Err(format!("node '{name}' not found").into());
            };
            let mut node = Node::decode(&raw)?;
            node.ready = ready;
            let rev = kv_put(data_dir, addr, &k, &node.encode()).await?;
            println!("NODE_READY name={name} ready={ready} rev={rev}");
        }
        NodeCmd::Health { node, json } => {
            let store = Store::open(data_dir, StoreConfig::default())?;
            let mut reports = tachyk_compat::node_remediation::list_node_health_reports(&store);
            if let Some(ref target) = node {
                reports.retain(|r| &r.node_name == target);
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&reports)?);
            } else if reports.is_empty() {
                println!("No Node Problem Detector health reports recorded yet.");
            } else {
                for rep in &reports {
                    let active: Vec<&str> = rep
                        .conditions
                        .iter()
                        .filter(|c| c.status == "True")
                        .map(|c| c.condition_type.as_str())
                        .collect();
                    let status = if rep.healthy { "Healthy" } else { "Unhealthy" };
                    let probs = if active.is_empty() {
                        "none".to_string()
                    } else {
                        active.join(",")
                    };
                    println!(
                        "{}\tstatus={status}\tactive_problems={probs}\ttimestamp_ms={}",
                        rep.node_name, rep.timestamp_ms
                    );
                }
            }
        }
        NodeCmd::Remediate {
            name,
            all,
            dry_run,
            max_stage,
            max_unavailable,
            cooldown,
            provider,
            webhook,
            json,
        } => {
            let store = Store::open(data_dir, StoreConfig::default())?;
            let cfg = tachyk_compat::node_remediation::NodeRemediationConfig {
                enabled: true,
                max_unavailable: tachyk_compat::node_remediation::MaxUnavailable::parse(
                    &max_unavailable,
                )?,
                cooldown: tachyk_compat::node_remediation::parse_duration_str(&cooldown)?,
                provider: tachyk_compat::node_remediation::RemediationProviderKind::parse(
                    &provider,
                )?,
                webhook_url: webhook,
                dry_run,
                ..Default::default()
            };
            let cap = match max_stage {
                Some(ref s) => Some(tachyk_compat::node_remediation::RemediationStage::parse(s)?),
                None => None,
            };
            let ctrl = tachyk_compat::node_remediation::NodeRemediationController::new(cfg);
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64);
            let ts = tachyk_compat::node_remediation::now_rfc3339();
            let outcomes = if all || name.is_none() {
                ctrl.reconcile_all_at(&store, now_ms, &ts)
            } else {
                let target = name.as_deref().unwrap_or_default();
                ctrl.reconcile_node_at(&store, target, cap, dry_run, now_ms, &ts)
                    .into_iter()
                    .collect()
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&outcomes)?);
            } else if outcomes.is_empty() {
                println!("All targeted nodes are healthy; no remediation required.");
            } else {
                for o in &outcomes {
                    let blocked = o.blocked_by.map(|b| b.as_str()).unwrap_or("none");
                    println!(
                        "{}\tstage={}->{}\tdry_run={}\tblocked={blocked}\tmsg={}",
                        o.node_name,
                        o.previous_stage.as_str(),
                        o.current_stage.as_str(),
                        o.dry_run,
                        o.message
                    );
                }
            }
        }
        NodeCmd::Remediation { cmd } => match cmd {
            NodeRemediationCmd::Status { json, audit_limit } => {
                let store = Store::open(data_dir, StoreConfig::default())?;
                let states = tachyk_compat::node_remediation::list_remediation_states(&store);
                let audit =
                    tachyk_compat::node_remediation::list_remediation_audit(&store, audit_limit);
                let brake = tachyk_compat::node_remediation::load_brake_state(&store);
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "nodes": states,
                            "audit": audit,
                            "brake": brake,
                        }))?
                    );
                } else {
                    match &brake {
                        Some(b) => println!(
                            "safety brake: {} (RemediationPaused={}, reason={}, unhealthy={}/{})",
                            if b.paused { "paused" } else { "active" },
                            b.status,
                            b.reason,
                            b.unhealthy_nodes,
                            b.total_nodes
                        ),
                        None => println!("safety brake: not evaluated"),
                    }
                    if states.is_empty() {
                        println!("No active node remediation states.");
                    } else {
                        for st in &states {
                            println!(
                                "{}\tstage={}\tattempts={}\tproblems={}\tmsg={}",
                                st.node_name,
                                st.stage.as_str(),
                                st.remediation_attempts,
                                if st.active_problems.is_empty() {
                                    "none".to_string()
                                } else {
                                    st.active_problems.join(",")
                                },
                                st.last_message
                            );
                        }
                    }
                    if !audit.is_empty() {
                        println!("--- recent audit ({}) ---", audit.len());
                        for a in &audit {
                            println!(
                                "{}\t{}\tstage={}\tdry_run={}\toutcome={}\t{}",
                                a.timestamp_ms,
                                a.node_name,
                                a.stage.as_str(),
                                a.dry_run,
                                a.outcome,
                                a.message
                            );
                        }
                    }
                }
            }
        },
    }
    Ok(())
}

pub async fn run_pod_cmd(
    data_dir: &Path,
    addr: Option<&str>,
    cmd: PodCmd,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        PodCmd::Create {
            name,
            namespace,
            cpu,
            mem,
            priority,
            selectors,
            tolerations,
            cmd,
            args,
            env,
            restart,
        } => {
            let restart_policy = match restart.to_ascii_lowercase().as_str() {
                "never" => RestartPolicy::Never,
                "on-failure" | "onfailure" => RestartPolicy::OnFailure,
                "always" => RestartPolicy::Always,
                other => return Err(format!("unknown restart policy '{other}'").into()),
            };
            let pod = Pod {
                namespace: namespace.clone(),
                name: name.clone(),
                owner_deployment: None,
                cpu_millis: cpu,
                mem_mib: mem,
                priority,
                node_selector: parse_kv(&selectors)?,
                tolerations: parse_tolerations(&tolerations)?,
                phase: PodPhase::Pending,
                node_name: None,
                created_at_ns: now_ns(),
                scheduled_at_ns: 0,
                runtime_spec: PodRuntimeSpec {
                    command: cmd.into_iter().collect(),
                    args,
                    env: parse_kv(&env)?,
                    restart_policy,
                },
                ..Pod::default()
            };
            let rev = kv_put(data_dir, addr, &pod.key(), &pod.encode()).await?;
            println!("POD_CREATED {namespace}/{name} cpu={cpu}m mem={mem}MiB rev={rev}");
        }
        PodCmd::List { namespace } => {
            let prefix = if namespace.is_empty() {
                PODS_PREFIX.to_vec()
            } else {
                format!("pods/{namespace}/").into_bytes()
            };
            let entries = kv_list(data_dir, addr, &prefix).await?;
            for e in &entries {
                if let Ok(p) = Pod::decode(&e.value) {
                    println!(
                        "{}/{}\tphase={:?}\tnode={}\tcpu={}m\tmem={}MiB\tprio={}",
                        p.namespace,
                        p.name,
                        p.phase,
                        p.node_name.as_deref().unwrap_or("<none>"),
                        p.cpu_millis,
                        p.mem_mib,
                        p.priority
                    );
                }
            }
            println!("--- {} pods ---", entries.len());
        }
        PodCmd::Delete { name, namespace } => {
            let k = pod_key(&namespace, &name);
            if kv_delete(data_dir, addr, &k).await? {
                println!("POD_DELETED {namespace}/{name}");
            } else {
                println!("NOT_FOUND {namespace}/{name}");
            }
        }
    }
    Ok(())
}

pub async fn run_deploy_cmd(
    data_dir: &Path,
    addr: Option<&str>,
    cmd: DeployCmd,
) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        DeployCmd::Apply {
            name,
            replicas,
            namespace,
            cpu,
            mem,
            priority,
        } => {
            let d = Deployment {
                namespace: namespace.clone(),
                name: name.clone(),
                desired_replicas: replicas,
                template: PodTemplate {
                    cpu_millis: cpu,
                    mem_mib: mem,
                    priority,
                    node_selector: BTreeMap::new(),
                    tolerations: Vec::new(),
                },
            };
            let rev = kv_put(data_dir, addr, &d.key(), &d.encode()).await?;
            println!("DEPLOY_APPLIED {namespace}/{name} replicas={replicas} rev={rev}");
        }
        DeployCmd::Scale {
            name,
            replicas,
            namespace,
        } => {
            let k = deployment_key(&namespace, &name);
            let Some(raw) = kv_get(data_dir, addr, &k).await? else {
                return Err(format!("deployment '{namespace}/{name}' not found").into());
            };
            let mut d = Deployment::decode(&raw)?;
            d.desired_replicas = replicas;
            let rev = kv_put(data_dir, addr, &k, &d.encode()).await?;
            println!("DEPLOY_SCALED {namespace}/{name} replicas={replicas} rev={rev}");
        }
        DeployCmd::List { namespace } => {
            let prefix = if namespace.is_empty() {
                DEPLOYMENTS_PREFIX.to_vec()
            } else {
                format!("deployments/{namespace}/").into_bytes()
            };
            let entries = kv_list(data_dir, addr, &prefix).await?;
            for e in &entries {
                if let Ok(d) = Deployment::decode(&e.value) {
                    println!(
                        "{}/{}\treplicas={}\tcpu={}m\tmem={}MiB",
                        d.namespace,
                        d.name,
                        d.desired_replicas,
                        d.template.cpu_millis,
                        d.template.mem_mib
                    );
                }
            }
            println!("--- {} deployments ---", entries.len());
        }
        DeployCmd::Delete { name, namespace } => {
            let k = deployment_key(&namespace, &name);
            if kv_delete(data_dir, addr, &k).await? {
                println!("DEPLOY_DELETED {namespace}/{name}");
            } else {
                println!("NOT_FOUND {namespace}/{name}");
            }
        }
    }
    Ok(())
}

pub async fn run_bench_scheduler(
    addr: Option<&str>,
    nodes: usize,
    pods: usize,
    durable: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(a) = addr {
        run_remote_sched_bench(&Endpoint::parse(a)?, nodes, pods, durable).await
    } else {
        run_local_sched_bench(nodes, pods, durable).await
    }
}

fn print_sched_metrics(
    label: &str,
    nodes: usize,
    pods: usize,
    elapsed: Duration,
    mut lats_ns: Vec<u64>,
) {
    lats_ns.sort_unstable();
    let n = lats_ns.len().max(1);
    let pct = |p: f64| -> f64 {
        let idx = (((n - 1) as f64) * p).round() as usize;
        lats_ns[idx.min(n - 1)] as f64 / 1_000.0
    };
    let secs = elapsed.as_secs_f64();
    let pods_per_sec = pods as f64 / secs;
    println!(
        "{label} | nodes={nodes} pods={pods} | throughput={pods_per_sec:.0} pods/s | p50={:.2} µs | p95={:.2} µs | p99={:.2} µs | total={:.3}s",
        pct(0.50),
        pct(0.95),
        pct(0.99),
        secs
    );
}

async fn run_local_sched_bench(
    nodes: usize,
    pods: usize,
    durable: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::TempDir::new()?;
    let store = Arc::new(Store::open(
        tmp.path(),
        StoreConfig {
            keep_history: false,
            watch_capacity: 32_768,
            ..StoreConfig::default()
        },
    )?);

    for i in 0..nodes {
        let n = Node {
            name: format!("node-{i:03}"),
            cpu_capacity_millis: 64_000,
            mem_capacity_mib: 131_072,
            cpu_allocatable_millis: 64_000,
            mem_allocatable_mib: 131_072,
            labels: BTreeMap::new(),
            taints: Vec::new(),
            ready: true,
            extended_allocatable: Default::default(),
        };
        store.put(node_key(&n.name), n.encode())?;
    }
    store.flush()?;

    let (tx, rx) = oneshot::channel::<()>();
    let h = tokio::spawn(
        Scheduler::new(
            Arc::clone(&store),
            SchedulerConfig {
                durable_bindings: durable,
            },
        )
        .run(async {
            let _ = rx.await;
        }),
    );

    // Subscribe to pods/ watch to measure exact end-to-end completion without polling
    let mut done_watch = store.watch(PODS_PREFIX);
    tokio::task::yield_now().await;

    let t0 = Instant::now();
    for i in 0..pods {
        let p = Pod {
            namespace: "bench".into(),
            name: format!("pod-{i:05}"),
            owner_deployment: None,
            cpu_millis: 250,
            mem_mib: 256,
            priority: 0,
            node_selector: BTreeMap::new(),
            tolerations: Vec::new(),
            phase: PodPhase::Pending,
            node_name: None,
            created_at_ns: now_ns(),
            scheduled_at_ns: 0,
            ..Pod::default()
        };
        store.put(p.key(), p.encode())?;
    }

    let mut scheduled = 0usize;
    let mut lats_ns = Vec::with_capacity(pods);
    while scheduled < pods {
        match done_watch.recv().await {
            Ok(ev) => {
                if let Some(val) = ev.value
                    && let Ok(p) = Pod::decode(&val)
                    && p.phase == PodPhase::Scheduled
                {
                    scheduled += 1;
                    lats_ns.push(p.scheduled_at_ns.saturating_sub(p.created_at_ns));
                }
            }
            Err(_) => {
                // Fallback rescan if watch lagged
                let entries = store.list_prefix(b"pods/bench/");
                let mut cnt = 0;
                lats_ns.clear();
                for e in &entries {
                    if let Ok(p) = Pod::decode(&e.value)
                        && p.phase == PodPhase::Scheduled
                    {
                        cnt += 1;
                        lats_ns.push(p.scheduled_at_ns.saturating_sub(p.created_at_ns));
                    }
                }
                scheduled = cnt;
                if scheduled < pods {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            }
        }
    }
    if durable {
        store.flush()?;
    }
    let elapsed = t0.elapsed();

    let summary = verify_no_overcommit(&store).map_err(|e| format!("invariant failed: {e}"))?;
    assert_eq!(summary.scheduled_pods, pods);
    let label = if durable {
        "tachyk_sched_inproc_durable"
    } else {
        "tachyk_sched_inproc_hot"
    };
    print_sched_metrics(label, nodes, pods, elapsed, lats_ns);

    let _ = tx.send(());
    h.await?;
    Ok(())
}

async fn run_remote_sched_bench(
    endpoint: &Endpoint,
    nodes: usize,
    pods: usize,
    durable: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // 1. Register N Ready Nodes
    {
        let mut cli = Client::connect(endpoint).await?;
        for i in 0..nodes {
            let n = Node {
                name: format!("node-{i:03}"),
                cpu_capacity_millis: 64_000,
                mem_capacity_mib: 131_072,
                cpu_allocatable_millis: 64_000,
                mem_allocatable_mib: 131_072,
                labels: BTreeMap::new(),
                taints: Vec::new(),
                ready: true,
                extended_allocatable: Default::default(),
            };
            cli.put(node_key(&n.name).as_bytes(), &n.encode(), false)
                .await?;
        }
        // Flush nodes durably before starting pod burst
        let n0 = Node {
            name: "node-000".into(),
            cpu_capacity_millis: 64_000,
            mem_capacity_mib: 131_072,
            cpu_allocatable_millis: 64_000,
            mem_allocatable_mib: 131_072,
            labels: BTreeMap::new(),
            taints: Vec::new(),
            ready: true,
            extended_allocatable: Default::default(),
        };
        cli.put(node_key(&n0.name).as_bytes(), &n0.encode(), true)
            .await?;
    }

    // 2. Open Watch stream before submitting pods so we observe exact scheduling completion
    let watch_cli = Client::connect(endpoint).await?;
    let mut watch = watch_cli.watch(b"pods/bench/").await?;

    let t0 = Instant::now();
    // Submit Pending Pods concurrently across 8 client connections
    let workers = 8usize.min(pods.max(1));
    let per = pods / workers;
    let mut submit_tasks = Vec::with_capacity(workers);
    for wid in 0..workers {
        let start = wid * per;
        let end = if wid + 1 == workers {
            pods
        } else {
            start + per
        };
        let ep = endpoint.clone();
        submit_tasks.push(tokio::spawn(async move {
            let mut cli = Client::connect(&ep).await.expect("connect");
            for i in start..end {
                let p = Pod {
                    namespace: "bench".into(),
                    name: format!("pod-{i:05}"),
                    owner_deployment: None,
                    cpu_millis: 250,
                    mem_mib: 256,
                    priority: 0,
                    node_selector: BTreeMap::new(),
                    tolerations: Vec::new(),
                    phase: PodPhase::Pending,
                    node_name: None,
                    created_at_ns: now_ns(),
                    scheduled_at_ns: 0,
                    ..Pod::default()
                };
                cli.put(p.key().as_bytes(), &p.encode(), durable)
                    .await
                    .expect("put pod");
            }
        }));
    }

    let mut scheduled = 0usize;
    let mut lats_ns = Vec::with_capacity(pods);
    while scheduled < pods {
        match watch.recv().await {
            Ok(ev) => {
                if let Some(val) = ev.value
                    && let Ok(p) = Pod::decode(&val)
                    && p.phase == PodPhase::Scheduled
                {
                    scheduled += 1;
                    lats_ns.push(p.scheduled_at_ns.saturating_sub(p.created_at_ns));
                }
            }
            Err(_) => {
                // Re-list if watch lagged
                let mut c = Client::connect(endpoint).await?;
                let entries = c.list_prefix(b"pods/bench/").await?;
                lats_ns.clear();
                let mut cnt = 0;
                for e in &entries {
                    if let Ok(p) = Pod::decode(&e.value)
                        && p.phase == PodPhase::Scheduled
                    {
                        cnt += 1;
                        lats_ns.push(p.scheduled_at_ns.saturating_sub(p.created_at_ns));
                    }
                }
                scheduled = cnt;
                if scheduled < pods {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        }
    }
    for t in submit_tasks {
        t.await?;
    }
    let elapsed = t0.elapsed();

    let label = if durable {
        "tachyk_sched_remote_durable"
    } else {
        "tachyk_sched_remote_hot"
    };
    print_sched_metrics(label, nodes, pods, elapsed, lats_ns);
    Ok(())
}
