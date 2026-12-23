use clap::Subcommand;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tachyk_api::{Client, Endpoint, Server, ServerSecurity};
use tachyk_compat::{K8sResource, parse_k8s_yaml};
use tachyk_security::{
    PolicyRule, RbacEngine, Role, RoleBinding, Verb, build_client_tls_config,
    build_server_tls_config, init_cluster_certs, issue_client_cert,
};
use tachyk_store::{Store, StoreConfig};
use tempfile::TempDir;
use tokio::sync::oneshot;

#[derive(Subcommand, Debug)]
pub enum CertCmd {
    /// Generate a self-contained cluster CA, server cert, and default admin/viewer client certs.
    Init {
        /// Output directory for generated PEM certificates and keys.
        #[arg(long)]
        out: PathBuf,
    },
    /// Issue a new client/node certificate signed by an existing cluster CA.
    Issue {
        /// Directory containing ca.crt and ca.key.
        #[arg(long)]
        ca_dir: PathBuf,
        /// Common Name (subject identity) for the issued certificate.
        #[arg(long)]
        cn: String,
        /// Optional organizational role tag (OU).
        #[arg(long)]
        role: Option<String>,
        /// Output directory for <cn>.crt and <cn>.key.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum RbacCmd {
    /// Check whether a subject is allowed to perform a verb on a resource key under default RBAC rules.
    Check {
        #[arg(long)]
        subject: String,
        #[arg(long)]
        verb: String,
        #[arg(long)]
        resource: String,
    },
    /// List built-in default RBAC roles and bindings.
    Roles,
}

#[derive(Debug, Clone, Default)]
pub struct ClientTlsOpts {
    pub ca: Option<PathBuf>,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub server_name: String,
}

impl ClientTlsOpts {
    pub async fn connect(&self, endpoint: &Endpoint) -> Result<Client, Box<dyn std::error::Error>> {
        if let (Some(ca), Some(cert), Some(key)) = (&self.ca, &self.cert, &self.key) {
            let cfg = build_client_tls_config(ca, cert, key)?;
            Ok(Client::connect_tls(endpoint, cfg, &self.server_name).await?)
        } else {
            Ok(Client::connect(endpoint).await?)
        }
    }
}

pub fn run_cert_cmd(cmd: CertCmd) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        CertCmd::Init { out } => {
            init_cluster_certs(&out)?;
            println!("initialized cluster PKI in {}", out.display());
            println!("  CA:     ca.crt, ca.key");
            println!("  Server: server.crt, server.key");
            println!("  Client: admin.crt/admin.key, viewer.crt/viewer.key");
        }
        CertCmd::Issue {
            ca_dir,
            cn,
            role,
            out,
        } => {
            issue_client_cert(&ca_dir, &cn, role.as_deref(), &out)?;
            println!(
                "issued client certificate for subject='{cn}' in {}",
                out.display()
            );
        }
    }
    Ok(())
}

pub fn run_rbac_cmd(cmd: RbacCmd) -> Result<(), Box<dyn std::error::Error>> {
    let eng = RbacEngine::with_default_roles();
    match cmd {
        RbacCmd::Check {
            subject,
            verb,
            resource,
        } => {
            let v = match verb.to_ascii_lowercase().as_str() {
                "get" => Verb::Get,
                "list" => Verb::List,
                "watch" => Verb::Watch,
                "put" => Verb::Put,
                "delete" => Verb::Delete,
                "cluster" => Verb::Cluster,
                _ => return Err(format!("unknown verb: {verb}").into()),
            };
            let ok = eng.authorize(&subject, v, &resource);
            println!(
                "subject={subject} verb={} resource={resource} decision={}",
                v.as_str(),
                if ok { "ALLOW" } else { "DENY" }
            );
            if !ok {
                std::process::exit(2);
            }
        }
        RbacCmd::Roles => {
            println!("Built-in RBAC roles:");
            println!(
                "  admin  -> verbs=[*] prefixes=[*] namespaces=[*] (bound to subject 'admin')"
            );
            println!(
                "  viewer -> verbs=[get,list,watch,cluster] prefixes=[*] namespaces=[*] (bound to subject 'viewer')"
            );
        }
    }
    Ok(())
}

pub async fn run_apply_cmd(
    data_dir: &Path,
    addr: Option<&str>,
    tls: &ClientTlsOpts,
    file: &Path,
    dry_run: bool,
    durable: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(file)?;
    let resources = parse_k8s_yaml(&raw)?;
    if dry_run {
        for r in &resources {
            println!("[dry-run] {} -> {}", r.kind_name(), r.store_key());
        }
        println!(
            "dry-run parsed {} Kubernetes resources cleanly",
            resources.len()
        );
        return Ok(());
    }

    if let Some(a) = addr {
        let ep = Endpoint::parse(a)?;
        let mut client = tls.connect(&ep).await?;
        for r in &resources {
            let key = r.store_key();
            let val = r.encode();
            let (rev, _) = client.put(key.as_bytes(), &val, durable).await?;
            println!("applied {} {} (rev={rev})", r.kind_name(), key);
        }
    } else {
        let store = Store::open(data_dir, StoreConfig::default())?;
        for r in &resources {
            let key = r.store_key();
            let val = r.encode();
            let rec = store.put(key.clone().into_bytes(), val)?;
            if durable {
                store.wait_durable(rec.revision).await?;
            }
            println!("applied {} {} (rev={})", r.kind_name(), key, rec.revision);
        }
    }
    Ok(())
}

fn percentile_us(sorted: &[u64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() as f64) * pct).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx] as f64 / 1000.0
}

struct BenchMetrics {
    ops_per_sec: f64,
    p50_us: f64,
    p99_us: f64,
}

async fn bench_endpoint_mode(
    mode_name: &str,
    tls_enabled: bool,
    rbac_enabled: bool,
    threads: usize,
    ops_per_thread: usize,
    durable_ops_per_thread: usize,
    cert_dir: &Path,
) -> Result<(BenchMetrics, BenchMetrics, BenchMetrics), Box<dyn std::error::Error>> {
    let data_dir = TempDir::new()?;
    let store = Arc::new(Store::open(
        data_dir.path(),
        StoreConfig {
            keep_history: false,
            ..StoreConfig::default()
        },
    )?);
    // Pre-seed read keys
    for i in 0..1024usize {
        store.put(format!("pods/default/seed-{i}"), vec![b'x'; 256])?;
    }

    let security = if tls_enabled || rbac_enabled {
        let tls_config = if tls_enabled {
            Some(build_server_tls_config(
                &cert_dir.join("server.crt"),
                &cert_dir.join("server.key"),
                &cert_dir.join("ca.crt"),
            )?)
        } else {
            None
        };
        let rbac = if rbac_enabled {
            Some(RbacEngine::with_default_roles())
        } else {
            None
        };
        Some(ServerSecurity {
            tls_config,
            rbac,
            audit: None,
        })
    } else {
        None
    };

    let ep = Endpoint::parse("127.0.0.1:0")?;
    let server = Server::bind_with_options(&ep, Arc::clone(&store), None, security).await?;
    let actual = server.local_endpoint()?;
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let _ = server
            .serve(async move {
                let _ = rx.await;
            })
            .await;
    });

    let client_tls = if tls_enabled {
        Some(build_client_tls_config(
            &cert_dir.join("ca.crt"),
            &cert_dir.join("admin.crt"),
            &cert_dir.join("admin.key"),
        )?)
    } else {
        None
    };

    // 1. Read 8T
    let read_m = run_worker_phase(&actual, client_tls.clone(), threads, ops_per_thread, 0).await?;
    // 2. Hot Write 8T
    let hot_m = run_worker_phase(&actual, client_tls.clone(), threads, ops_per_thread, 1).await?;
    // 3. Durable Write 8T
    let dur_m = run_worker_phase(&actual, client_tls, threads, durable_ops_per_thread, 2).await?;

    let _ = tx.send(());
    let _ = srv.await;

    println!(
        "[{mode_name}] Read {threads}T: {:.0} ops/s (p50={:.1}us p99={:.1}us) | HotWrite {threads}T: {:.0} ops/s (p50={:.1}us p99={:.1}us) | DurableWrite {threads}T: {:.0} ops/s (p50={:.1}us p99={:.1}us)",
        read_m.ops_per_sec,
        read_m.p50_us,
        read_m.p99_us,
        hot_m.ops_per_sec,
        hot_m.p50_us,
        hot_m.p99_us,
        dur_m.ops_per_sec,
        dur_m.p50_us,
        dur_m.p99_us
    );
    Ok((read_m, hot_m, dur_m))
}

async fn run_worker_phase(
    endpoint: &Endpoint,
    client_tls: Option<Arc<tachyk_api::rustls::ClientConfig>>,
    threads: usize,
    ops_per_thread: usize,
    kind: u8, // 0=read, 1=hot write, 2=durable write
) -> Result<BenchMetrics, Box<dyn std::error::Error>> {
    let start = Instant::now();
    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let ep = endpoint.clone();
        let tls = client_tls.clone();
        handles.push(tokio::spawn(async move {
            let mut client = if let Some(cfg) = tls {
                Client::connect_tls(&ep, cfg, "localhost").await.unwrap()
            } else {
                Client::connect(&ep).await.unwrap()
            };
            let val = vec![b'v'; 256];
            let mut lats = Vec::with_capacity(ops_per_thread);
            for i in 0..ops_per_thread {
                let op_t0 = Instant::now();
                match kind {
                    0 => {
                        let key = format!("pods/default/seed-{}", (t * 131 + i) & 1023);
                        let _ = client.get(key.as_bytes()).await.unwrap();
                    }
                    1 => {
                        let key = format!("pods/default/w-{t}-{i}");
                        let _ = client.put(key.as_bytes(), &val, false).await.unwrap();
                    }
                    _ => {
                        let key = format!("pods/default/dw-{t}-{i}");
                        let _ = client.put(key.as_bytes(), &val, true).await.unwrap();
                    }
                }
                lats.push(op_t0.elapsed().as_nanos() as u64);
            }
            lats
        }));
    }
    let mut all = Vec::with_capacity(threads * ops_per_thread);
    for h in handles {
        all.extend(h.await?);
    }
    let elapsed = start.elapsed().as_secs_f64();
    all.sort_unstable();
    Ok(BenchMetrics {
        ops_per_sec: (all.len() as f64) / elapsed,
        p50_us: percentile_us(&all, 0.50),
        p99_us: percentile_us(&all, 0.99),
    })
}

pub async fn run_bench_security(
    threads: usize,
    ops_per_thread: usize,
    durable_ops_per_thread: usize,
    manifests: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    let cert_dir = TempDir::new()?;
    let t0 = Instant::now();
    init_cluster_certs(cert_dir.path())?;
    let pki_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!("=== Module 7 Security & K8s Compat Release Benchmark ===");
    println!("PKI init (CA + server + admin + viewer): {pki_ms:.2} ms");

    // 1. Plaintext TCP vs mTLS TLS 1.3 vs mTLS + RBAC
    let (plain_r, plain_hw, plain_dw) = bench_endpoint_mode(
        "Plaintext TCP",
        false,
        false,
        threads,
        ops_per_thread,
        durable_ops_per_thread,
        cert_dir.path(),
    )
    .await?;
    let (tls_r, tls_hw, tls_dw) = bench_endpoint_mode(
        "mTLS TLS 1.3",
        true,
        false,
        threads,
        ops_per_thread,
        durable_ops_per_thread,
        cert_dir.path(),
    )
    .await?;
    let (rbac_r, rbac_hw, rbac_dw) = bench_endpoint_mode(
        "mTLS + RBAC",
        true,
        true,
        threads,
        ops_per_thread,
        durable_ops_per_thread,
        cert_dir.path(),
    )
    .await?;

    let pct_delta = |base: f64, cur: f64| ((cur - base) / base) * 100.0;
    println!(
        "mTLS Overhead vs Plaintext: Read={:+.1}%, HotWrite={:+.1}%, DurableWrite={:+.1}%",
        pct_delta(plain_r.ops_per_sec, tls_r.ops_per_sec),
        pct_delta(plain_hw.ops_per_sec, tls_hw.ops_per_sec),
        pct_delta(plain_dw.ops_per_sec, tls_dw.ops_per_sec)
    );
    println!(
        "RBAC Overhead vs mTLS-only: Read={:+.1}%, HotWrite={:+.1}%, DurableWrite={:+.1}%",
        pct_delta(tls_r.ops_per_sec, rbac_r.ops_per_sec),
        pct_delta(tls_hw.ops_per_sec, rbac_hw.ops_per_sec),
        pct_delta(tls_dw.ops_per_sec, rbac_dw.ops_per_sec)
    );

    // 2. Microbenchmark: In-memory RBAC evaluation across 100 rules
    let eng = RbacEngine::new();
    let mut rules = Vec::with_capacity(100);
    for i in 0..99 {
        rules.push(PolicyRule {
            verbs: vec![Verb::Get, Verb::List],
            resource_prefixes: vec![format!("pods/team-{i}/")],
            namespaces: vec![format!("team-{i}")],
        });
    }
    rules.push(PolicyRule {
        verbs: vec![Verb::Put, Verb::Get],
        resource_prefixes: vec!["pods/".to_string()],
        namespaces: vec!["team-target".to_string()],
    });
    eng.upsert_role(Role {
        name: "hundred-rules".to_string(),
        rules,
    });
    eng.bind(RoleBinding {
        subject: "bench-user".to_string(),
        role: "hundred-rules".to_string(),
    });
    let rbac_iters = 500_000usize;
    let t_rbac = Instant::now();
    let mut allowed_cnt = 0usize;
    for i in 0..rbac_iters {
        let key = if (i & 1) == 0 {
            "pods/team-target/web-0"
        } else {
            "pods/team-denied/web-0"
        };
        if eng.authorize("bench-user", Verb::Put, key) {
            allowed_cnt += 1;
        }
    }
    let rbac_ns = t_rbac.elapsed().as_nanos() as f64 / rbac_iters as f64;
    println!(
        "RBAC In-Memory Microbench (100 rules, {rbac_iters} evals, allowed={allowed_cnt}): {rbac_ns:.1} ns/op ({:.2}M evals/s)",
        1000.0 / rbac_ns
    );

    // 3. Bulk Kubernetes YAML parse + live apply (1,000 manifests)
    let mut yaml = String::with_capacity(manifests * 240);
    for i in 0..manifests {
        if i > 0 {
            yaml.push_str("---\n");
        }
        match i % 3 {
            0 => yaml.push_str(&format!(
                "apiVersion: v1\nkind: Pod\nmetadata:\n  name: web-{i}\n  namespace: prod\n  labels:\n    app: web\nspec:\n  containers:\n    - name: app\n      command: [/bin/true]\n      resources:\n        requests:\n          cpu: 100m\n          memory: 64Mi\n"
            )),
            1 => yaml.push_str(&format!(
                "apiVersion: v1\nkind: Service\nmetadata:\n  name: svc-{i}\n  namespace: prod\nspec:\n  selector:\n    app: web\n  ports:\n    - port: 80\n      targetPort: 8080\n"
            )),
            _ => yaml.push_str(&format!(
                "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: dep-{i}\n  namespace: prod\nspec:\n  replicas: 2\n  template:\n    spec:\n      containers:\n        - name: app\n          resources:\n            requests:\n              cpu: 200m\n              memory: 128Mi\n"
            )),
        }
    }
    let t_parse = Instant::now();
    let parsed: Vec<K8sResource> = parse_k8s_yaml(&yaml)?;
    let parse_ms = t_parse.elapsed().as_secs_f64() * 1000.0;

    let apply_dir = TempDir::new()?;
    let apply_store = Arc::new(Store::open(apply_dir.path(), StoreConfig::default())?);
    let apply_srv =
        Server::bind(&Endpoint::parse("127.0.0.1:0")?, Arc::clone(&apply_store)).await?;
    let apply_ep = apply_srv.local_endpoint()?;
    let (atx, arx) = oneshot::channel::<()>();
    let srv_h = tokio::spawn(async move {
        let _ = apply_srv
            .serve(async move {
                let _ = arx.await;
            })
            .await;
    });

    let t_apply = Instant::now();
    let mut client = Client::connect(&apply_ep).await?;
    for r in &parsed {
        let k = r.store_key();
        let v = r.encode();
        client.put(k.as_bytes(), &v, false).await?;
    }
    let apply_ms = t_apply.elapsed().as_secs_f64() * 1000.0;
    let total_ms = parse_ms + apply_ms;
    let _ = atx.send(());
    let _ = srv_h.await;

    println!(
        "K8s YAML Bulk Apply ({} manifests): parse={parse_ms:.2} ms ({:.0} manifests/s), live-apply={apply_ms:.2} ms ({:.0} manifests/s), total={total_ms:.2} ms ({:.0} manifests/s)",
        parsed.len(),
        parsed.len() as f64 / (parse_ms / 1000.0),
        parsed.len() as f64 / (apply_ms / 1000.0),
        parsed.len() as f64 / (total_ms / 1000.0)
    );
    Ok(())
}
