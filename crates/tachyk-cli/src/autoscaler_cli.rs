//! CLI subcommands for the pure-Rust cluster Node Autoscaler.

use clap::Subcommand;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tachyk_compat::autoscaler::{
    AutoscalerConfig, HttpClusterClient, NodeAutoscaler, build_providers_from_config,
    generate_cloud_init_user_data,
};

/// Manage automatic cloud worker node provisioning and scale-down.
#[derive(Subcommand, Debug)]
pub enum AutoscalerCmd {
    /// Run the active Node Autoscaler reconciliation loop against a cluster API.
    Run {
        /// Path to NodePool configuration file (JSON or YAML).
        #[arg(long)]
        config: PathBuf,
        /// Kubernetes HTTP/JSON API endpoint (e.g. http://127.0.0.1:8080).
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        api: String,
        /// Optional Kubernetes API bearer token (or set TACHYK_API_TOKEN).
        #[arg(long, env = "TACHYK_API_TOKEN")]
        token: Option<String>,
        /// Reconciliation interval in seconds.
        #[arg(long, default_value_t = 15)]
        interval_secs: u64,
        /// Evaluate scaling decisions without creating or deleting cloud VMs.
        #[arg(long)]
        dry_run: bool,
        /// Run a single reconciliation pass and exit.
        #[arg(long)]
        once: bool,
        /// Print Prometheus metrics after each pass.
        #[arg(long)]
        print_metrics: bool,
    },
    /// Generate the blank-OS #cloud-config bootstrap user-data for a node pool.
    CloudInit {
        /// Path to NodePool configuration file (JSON or YAML).
        #[arg(long)]
        config: PathBuf,
        /// Target worker node name (DNS label).
        #[arg(long)]
        node_name: String,
        /// Pool name to render when config defines multiple pools (defaults to first pool).
        #[arg(long)]
        pool: Option<String>,
    },
    /// Inspect configured node pools and (when credentials are set) live cloud instances.
    Status {
        /// Path to NodePool configuration file (JSON or YAML).
        #[arg(long)]
        config: PathBuf,
    },
}

pub async fn run_autoscaler_cmd(cmd: AutoscalerCmd) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        AutoscalerCmd::Run {
            config,
            api,
            token,
            interval_secs,
            dry_run,
            once,
            print_metrics,
        } => {
            let cfg = AutoscalerConfig::from_file(&config)?;
            let providers = build_providers_from_config(&cfg)?;
            let cluster = Arc::new(HttpClusterClient::new(api.clone(), token)?);
            let mut reconciler =
                NodeAutoscaler::new(cfg.pools.clone(), providers, cluster, dry_run)?;
            let interval = Duration::from_secs(interval_secs.max(1));

            println!(
                "tachyk node autoscaler started: pools={} api={api} interval={}s dry_run={dry_run}",
                cfg.pools.len(),
                interval.as_secs()
            );

            loop {
                let report = reconciler.reconcile_once().await;
                println!(
                    "autoscaler pass: managed={} provisioning={} scaled_up={} scaled_down={} errors={}",
                    report.managed_nodes,
                    report.provisioning_nodes,
                    report.scaled_up.len(),
                    report.scaled_down.len(),
                    report.errors.len()
                );
                for n in &report.scaled_up {
                    println!("  + provisioned node: {n}");
                }
                for n in &report.scaled_down {
                    println!("  - terminated idle node: {n}");
                }
                for err in &report.errors {
                    eprintln!("  ! error: {err}");
                }
                if print_metrics {
                    print!("{}", reconciler.metrics().render_prometheus());
                }
                if once {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = tokio::signal::ctrl_c() => {
                        println!("tachyk node autoscaler shutting down");
                        break;
                    }
                }
            }
            Ok(())
        }
        AutoscalerCmd::CloudInit {
            config,
            node_name,
            pool,
        } => {
            let cfg = AutoscalerConfig::from_file(&config)?;
            let selected = match pool {
                Some(ref name) => cfg.pools.iter().find(|p| p.name == *name).ok_or_else(|| {
                    format!("node pool '{name}' not found in {}", config.display())
                })?,
                None => &cfg.pools[0],
            };
            let tok = selected.resolve_join_token();
            let user_data = generate_cloud_init_user_data(selected, &node_name, tok.as_deref())?;
            print!("{user_data}");
            Ok(())
        }
        AutoscalerCmd::Status { config } => {
            let cfg = AutoscalerConfig::from_file(&config)?;
            let providers = build_providers_from_config(&cfg).ok();
            println!("Configured node pools ({}):", cfg.pools.len());
            for pool in &cfg.pools {
                println!(
                    "  pool={} provider={} server_type={} location={} image={} min={} max={} capacity={}m/{}MiB cooldown={}s runtime={} overlay={}",
                    pool.name,
                    pool.provider.as_str(),
                    pool.server_type,
                    pool.location,
                    pool.image,
                    pool.min_nodes,
                    pool.max_nodes,
                    pool.node_cpu_millis,
                    pool.node_memory_mib,
                    pool.scale_down_cooldown_secs,
                    pool.runtime,
                    pool.overlay_mode,
                );
                if let Some(ref map) = providers
                    && let Some(provider) = map.get(&pool.name)
                {
                    match provider.list_nodes(&pool.name).await {
                        Ok(instances) => {
                            println!("    cloud_instances={}", instances.len());
                            for inst in instances {
                                println!(
                                    "      id={} name={} status={} ipv4={}",
                                    inst.provider_id,
                                    inst.name,
                                    inst.status,
                                    inst.public_ipv4.as_deref().unwrap_or("-")
                                );
                            }
                        }
                        Err(e) => {
                            println!("    cloud_instances=unavailable ({e})");
                        }
                    }
                }
            }
            Ok(())
        }
    }
}
