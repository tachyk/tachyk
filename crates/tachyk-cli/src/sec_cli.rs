use clap::Subcommand;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tachyk_api::{Client, Endpoint, Server, ServerSecurity};
use tachyk_compat::{K8sResource, parse_k8s_yaml};
use tachyk_security::{
    CipherSuite, PolicyRule, RbacEngine, Role, RoleBinding, SecretsEncryptor, Verb,
    build_client_tls_config, build_server_tls_config, generate_random_key, init_cluster_certs,
    issue_client_cert, write_key_file_0600,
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
pub enum SecretsCmd {
    /// Generate a new cryptographically random 256-bit KEK file with 0600 permissions.
    Keygen {
        /// Output path for the generated 256-bit base64 key file.
        #[arg(long)]
        out: PathBuf,
        /// AEAD cipher suite when writing an optional EncryptionConfiguration template.
        #[arg(long, default_value = "aes-256-gcm")]
        cipher: String,
        /// Key ID label to embed when writing an optional EncryptionConfiguration template.
        #[arg(long, default_value = "key-v1")]
        key_id: String,
        /// Optional path to also write a ready-to-use Kubernetes EncryptionConfiguration YAML.
        #[arg(long)]
        write_config: Option<PathBuf>,
    },
    /// Zero-downtime re-encryption of all stored Secret objects to the active primary key.
    Rotate {
        /// Path to Kubernetes EncryptionConfiguration YAML/JSON file.
        #[arg(long, env = "TACHYK_ENCRYPTION_PROVIDER_CONFIG")]
        encryption_provider_config: Option<PathBuf>,
        /// Path to a 256-bit local KEK file.
        #[arg(long, env = "TACHYK_SECRETS_ENCRYPTION_KEY_FILE")]
        secrets_encryption_key_file: Option<PathBuf>,
        /// Print machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Show active Secrets encryption provider, primary key ID, and encrypted vs plaintext counts.
    Status {
        /// Path to Kubernetes EncryptionConfiguration YAML/JSON file.
        #[arg(long, env = "TACHYK_ENCRYPTION_PROVIDER_CONFIG")]
        encryption_provider_config: Option<PathBuf>,
        /// Path to a 256-bit local KEK file.
        #[arg(long, env = "TACHYK_SECRETS_ENCRYPTION_KEY_FILE")]
        secrets_encryption_key_file: Option<PathBuf>,
        /// Print machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

pub fn run_secrets_cmd(data_dir: &Path, cmd: SecretsCmd) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        SecretsCmd::Keygen {
            out,
            cipher,
            key_id,
            write_config,
        } => {
            let suite = CipherSuite::parse(&cipher)?;
            let key = generate_random_key()?;
            write_key_file_0600(&out, &key)?;
            println!(
                "generated 256-bit KEK at {} (mode 0600, cipher={}, key_id={key_id})",
                out.display(),
                suite.as_str()
            );
            if let Some(cfg_path) = write_config {
                let provider_block = match suite {
                    CipherSuite::Aes256Gcm => "aesgcm",
                    CipherSuite::ChaCha20Poly1305 => "chacha20poly1305",
                };
                let yaml = format!(
                    "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n  - resources:\n      - secrets\n    providers:\n      - {provider_block}:\n          keys:\n            - name: {key_id}\n              secretFile: {}\n      - identity: {{}}\n",
                    out.display()
                );
                if let Some(parent) = cfg_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&cfg_path, yaml)?;
                println!("wrote EncryptionConfiguration to {}", cfg_path.display());
            }
        }
        SecretsCmd::Rotate {
            encryption_provider_config,
            secrets_encryption_key_file,
            json,
        } => {
            let encryptor = SecretsEncryptor::from_cli_opts(
                encryption_provider_config.as_deref(),
                secrets_encryption_key_file.as_deref(),
            )?
            .ok_or("secrets rotate requires --encryption-provider-config or --secrets-encryption-key-file")?;
            let store = Store::open(
                data_dir,
                StoreConfig {
                    secrets_encryptor: Some(Arc::new(encryptor)),
                    ..StoreConfig::default()
                },
            )?;
            let report = store.rotate_encrypted_count()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "rotated {} of {} secrets to provider={} key_id={} (already_current={}, remaining_plaintext={})",
                    report.rotated_count,
                    report.total_scanned,
                    report.primary_provider,
                    report.primary_key_id,
                    report.already_current_count,
                    report.remaining_plaintext
                );
            }
            if report.remaining_plaintext > 0 {
                return Err(format!(
                    "{} plaintext secrets still remain after rotation",
                    report.remaining_plaintext
                )
                .into());
            }
        }
        SecretsCmd::Status {
            encryption_provider_config,
            secrets_encryption_key_file,
            json,
        } => {
            let encryptor = SecretsEncryptor::from_cli_opts(
                encryption_provider_config.as_deref(),
                secrets_encryption_key_file.as_deref(),
            )?
            .map(Arc::new);
            let store = Store::open(
                data_dir,
                StoreConfig {
                    secrets_encryptor: encryptor,
                    ..StoreConfig::default()
                },
            )?;
            let status = store.secrets_encryption_status();
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
            } else {
                println!(
                    "secrets_encryption: {}",
                    if status.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    }
                );
                if let Some(p) = &status.provider {
                    println!("  provider:   {p}");
                }
                if let Some(k) = &status.primary_key_id {
                    println!("  primary_id: {k}");
                }
                if let Some(c) = &status.cipher {
                    println!("  cipher:     {c}");
                }
                if !status.configured_key_ids.is_empty() {
                    println!("  key_ids:    {}", status.configured_key_ids.join(", "));
                }
                println!(
                    "  secrets:    total={} encrypted={} plaintext={}",
                    status.total_count, status.encrypted_count, status.plaintext_count
                );
                for (kid, count) in &status.by_key_id {
                    println!("    key_id={kid}: {count}");
                }
            }
        }
    }
    Ok(())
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
            ..ServerSecurity::default()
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
    println!("Module 7 Security & K8s Compat Release Benchmark");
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

#[derive(Subcommand, Debug)]
pub enum SpiffeCmd {
    /// Inspect an issued SPIFFE X.509-SVID and JWT-SVID for a Kubernetes workload identity (never prints private keys or raw tokens).
    Inspect {
        /// Kubernetes namespace of the workload.
        #[arg(long)]
        namespace: String,
        /// Kubernetes ServiceAccount name of the workload.
        #[arg(long)]
        service_account: String,
        /// SPIFFE trust domain (default: cluster.local).
        #[arg(
            long,
            env = "TACHYK_SPIFFE_TRUST_DOMAIN",
            default_value = tachyk_security::DEFAULT_SPIFFE_TRUST_DOMAIN
        )]
        trust_domain: String,
        /// SVID lifetime to inspect (e.g. 30m, 1h, 24h).
        #[arg(long, env = "TACHYK_SPIFFE_SVID_TTL", default_value = "1h")]
        ttl: String,
        /// Optional SPIFFE CA directory (defaults to <data-dir>/spiffe).
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Optional JWT-SVID audience (defaults to spiffe://<trust-domain>).
        #[arg(long)]
        audience: Option<String>,
    },
    /// Export the cluster SPIFFE trust bundle (JWKS JSON or root CA PEM).
    Bundle {
        /// SPIFFE trust domain (default: cluster.local).
        #[arg(
            long,
            env = "TACHYK_SPIFFE_TRUST_DOMAIN",
            default_value = tachyk_security::DEFAULT_SPIFFE_TRUST_DOMAIN
        )]
        trust_domain: String,
        /// Optional SPIFFE CA directory (defaults to <data-dir>/spiffe).
        #[arg(long)]
        ca_dir: Option<PathBuf>,
        /// Output format: json (SPIFFE Trust Bundle JWKS) or pem (root CA bundle.crt).
        #[arg(long, default_value = "json")]
        format: String,
    },
}

pub fn run_spiffe_cmd(data_dir: &Path, cmd: SpiffeCmd) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        SpiffeCmd::Inspect {
            namespace,
            service_account,
            trust_domain,
            ttl,
            ca_dir,
            audience,
        } => {
            let ttl_dur = tachyk_security::parse_spiffe_duration(&ttl)?;
            let dir = ca_dir.unwrap_or_else(|| data_dir.join("spiffe"));
            let ca = tachyk_security::SpiffeCa::load_or_init(&dir, trust_domain, ttl_dur)?;
            let x509 = ca.issue_x509_svid(&namespace, &service_account, Some(ttl_dur))?;
            let auds = audience.map(|a| vec![a]).unwrap_or_default();
            let jwt = ca.issue_jwt_svid(&namespace, &service_account, &auds, Some(ttl_dur))?;
            let issued_secs = x509
                .issued_at
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let expires_secs = x509
                .expires_at
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let summary = serde_json::json!({
                "spiffe_id": x509.spiffe_id.uri(),
                "trust_domain": x509.spiffe_id.trust_domain(),
                "namespace": x509.spiffe_id.namespace(),
                "service_account": x509.spiffe_id.service_account(),
                "mount_path": tachyk_security::SPIFFE_MOUNT_PATH,
                "x509_svid": {
                    "uri_san": x509.spiffe_id.uri(),
                    "fingerprint_sha256": x509.fingerprint_sha256,
                    "issued_at_unix": issued_secs,
                    "expires_at_unix": expires_secs,
                    "key_algorithm": "ECDSA-P256",
                    "key_permissions": "0600",
                },
                "jwt_svid_claims": {
                    "sub": jwt.claims.sub,
                    "iss": jwt.claims.iss,
                    "aud": jwt.claims.aud,
                    "iat": jwt.claims.iat,
                    "exp": jwt.claims.exp,
                },
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        SpiffeCmd::Bundle {
            trust_domain,
            ca_dir,
            format,
        } => {
            let dir = ca_dir.unwrap_or_else(|| data_dir.join("spiffe"));
            let default_ttl =
                std::time::Duration::from_secs(tachyk_security::DEFAULT_SPIFFE_SVID_TTL_SECS);
            let ca = tachyk_security::SpiffeCa::load_or_init(&dir, trust_domain, default_ttl)?;
            let bundle = ca.trust_bundle();
            match format.to_ascii_lowercase().as_str() {
                "json" => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&bundle.to_spiffe_bundle_json())?
                    );
                }
                "pem" => {
                    let jwks_doc = bundle.to_spiffe_bundle_json();
                    let x5c_b64 = jwks_doc
                        .get("keys")
                        .and_then(serde_json::Value::as_array)
                        .and_then(|keys| {
                            keys.iter().find_map(|k| {
                                k.get("x5c")
                                    .and_then(serde_json::Value::as_array)
                                    .and_then(|arr| arr.first())
                                    .and_then(serde_json::Value::as_str)
                            })
                        })
                        .ok_or("SPIFFE trust bundle missing public x5c trust anchor")?;
                    let mut pem_lines = vec!["-----BEGIN CERTIFICATE-----".to_string()];
                    for chunk in x5c_b64.as_bytes().chunks(64) {
                        if let Ok(line) = std::str::from_utf8(chunk) {
                            pem_lines.push(line.to_string());
                        }
                    }
                    pem_lines.push("-----END CERTIFICATE-----".to_string());
                    println!("{}", pem_lines.join("\n"));
                }
                other => {
                    return Err(format!(
                        "unsupported --format '{other}' (expected 'json' or 'pem')"
                    )
                    .into());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod secrets_cli_tests {
    use super::*;

    #[test]
    fn cli_secrets_keygen_status_and_rotate_end_to_end() {
        let dir = TempDir::new().unwrap();
        let data_dir = dir.path().join("data");
        let key_v1 = dir.path().join("kek-v1.key");
        let key_v2 = dir.path().join("kek-v2.key");
        let cfg_v1 = dir.path().join("enc-v1.yaml");
        let cfg_v2 = dir.path().join("enc-v2.yaml");

        // 1. Keygen v1 + config
        run_secrets_cmd(
            &data_dir,
            SecretsCmd::Keygen {
                out: key_v1.clone(),
                cipher: "aes-256-gcm".into(),
                key_id: "key-v1".into(),
                write_config: Some(cfg_v1.clone()),
            },
        )
        .unwrap();
        assert!(key_v1.exists());
        assert!(cfg_v1.exists());

        // 2. Write a legacy plaintext secret into the store
        {
            let store = Store::open(&data_dir, StoreConfig::default()).unwrap();
            store
                .put(
                    b"k8s/v1/secrets/default/db-pass".as_slice(),
                    br#"{"kind":"Secret","data":{"pw":"Q0xJX1RFU1RfU0VDUkVU"}}"#.as_slice(),
                )
                .unwrap();
            store.flush().unwrap();
        }

        // 3. Status shows 1 plaintext secret before rotation
        run_secrets_cmd(
            &data_dir,
            SecretsCmd::Status {
                encryption_provider_config: Some(cfg_v1.clone()),
                secrets_encryption_key_file: None,
                json: true,
            },
        )
        .unwrap();

        // 4. Rotate plaintext -> key-v1
        run_secrets_cmd(
            &data_dir,
            SecretsCmd::Rotate {
                encryption_provider_config: Some(cfg_v1.clone()),
                secrets_encryption_key_file: None,
                json: false,
            },
        )
        .unwrap();

        // 5. Keygen v2 and build rotation config (key-v2 primary, key-v1 fallback)
        run_secrets_cmd(
            &data_dir,
            SecretsCmd::Keygen {
                out: key_v2.clone(),
                cipher: "aes-256-gcm".into(),
                key_id: "key-v2".into(),
                write_config: None,
            },
        )
        .unwrap();
        let yaml_v2 = format!(
            "apiVersion: apiserver.config.k8s.io/v1\nkind: EncryptionConfiguration\nresources:\n  - resources:\n      - secrets\n    providers:\n      - aesgcm:\n          keys:\n            - name: key-v2\n              secretFile: {}\n            - name: key-v1\n              secretFile: {}\n      - identity: {{}}\n",
            key_v2.display(),
            key_v1.display()
        );
        fs::write(&cfg_v2, yaml_v2).unwrap();

        // 6. Rotate key-v1 -> key-v2
        run_secrets_cmd(
            &data_dir,
            SecretsCmd::Rotate {
                encryption_provider_config: Some(cfg_v2.clone()),
                secrets_encryption_key_file: None,
                json: true,
            },
        )
        .unwrap();

        // 7. Verify secret reads back identically with key-v2 only
        let enc_v2_only =
            SecretsEncryptor::from_key_file(&key_v2, "key-v2", CipherSuite::Aes256Gcm).unwrap();
        let store = Store::open(
            &data_dir,
            StoreConfig {
                secrets_encryptor: Some(Arc::new(enc_v2_only)),
                ..StoreConfig::default()
            },
        )
        .unwrap();
        let got = store.get(b"k8s/v1/secrets/default/db-pass").unwrap();
        assert!(String::from_utf8_lossy(&got.value).contains("Q0xJX1RFU1RfU0VDUkVU"));
        let status = store.secrets_encryption_status();
        assert_eq!(status.encrypted_count, 1);
        assert_eq!(status.plaintext_count, 0);
        assert_eq!(status.by_key_id.get("key-v2"), Some(&1));
    }
}
